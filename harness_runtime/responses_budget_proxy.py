#!/usr/bin/env python3
"""Transparent OpenAI proxy with per-episode token and request budgets.

Codex CLI speaks the OpenAI Responses protocol while ZCode's compatible
provider speaks Chat Completions.  Both run through this localhost proxy so
the iteration and output budgets are enforced at the actual model-call
boundary rather than only described in the task prompt.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import gzip
import json
import os
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


_ZSTD_CONTENTSIZE_ERROR = (1 << 64) - 1
_ZSTD_CONTENTSIZE_UNKNOWN = (1 << 64) - 2
_MAX_DECOMPRESSED_REQUEST_BYTES = 64 * 1024 * 1024


def _decompress_zstd(body: bytes) -> bytes:
    """Decode a single Zstandard frame using the host libzstd.

    Codex currently sends locally proxied Responses requests with zstd content
    encoding.  Keeping this tiny binding here avoids a new Python dependency in
    every harness virtual environment.  The proxy accepts only a bounded body
    because it is a benchmark control-plane service, not a general archive
    extractor.
    """
    library_name = ctypes.util.find_library("zstd") or "libzstd.so.1"
    try:
        library = ctypes.CDLL(library_name)
    except OSError as exc:
        raise ValueError("zstd content encoding is unsupported on this host") from exc
    library.ZSTD_getFrameContentSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    library.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
    library.ZSTD_decompressBound.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    library.ZSTD_decompressBound.restype = ctypes.c_size_t
    library.ZSTD_decompress.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    library.ZSTD_decompress.restype = ctypes.c_size_t
    library.ZSTD_isError.argtypes = [ctypes.c_size_t]
    library.ZSTD_isError.restype = ctypes.c_uint
    library.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
    library.ZSTD_getErrorName.restype = ctypes.c_char_p

    source = ctypes.create_string_buffer(body)
    source_size = len(body)
    declared = int(library.ZSTD_getFrameContentSize(source, source_size))
    bound = int(library.ZSTD_decompressBound(source, source_size))
    # Some Codex zstd frames intentionally omit frame content size.  The
    # library's decompression bound covers both that form and concatenated
    # frames, while a known content size is the tighter allocation when it is
    # trustworthy.
    if declared not in {_ZSTD_CONTENTSIZE_ERROR, _ZSTD_CONTENTSIZE_UNKNOWN}:
        capacity = declared
    else:
        capacity = bound
    if capacity <= 0 or capacity > _MAX_DECOMPRESSED_REQUEST_BYTES:
        raise ValueError("zstd request body exceeds the decompression limit")

    output = ctypes.create_string_buffer(capacity)
    decoded = int(library.ZSTD_decompress(output, capacity, source, source_size))
    if library.ZSTD_isError(decoded):
        error_name = library.ZSTD_getErrorName(decoded)
        message = error_name.decode("utf-8", errors="replace") if error_name else "unknown zstd error"
        raise ValueError(f"could not decode zstd request body: {message}")
    return output.raw[:decoded]


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _trajectory_value(body: bytes) -> object:
    """Keep JSON responses structured, while retaining non-JSON wire bodies."""
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return body.decode("utf-8", errors="replace")


def _record_trajectory(server: ThreadingHTTPServer, record: dict[str, object]) -> None:
    """Best-effort durable wire trace; never change the request outcome."""
    path = getattr(server, "trajectory_file", None)
    if path is None:
        return
    phase_file = getattr(server, "phase_file", None)
    phase = "coding"
    if phase_file is not None:
        try:
            candidate = phase_file.read_text(encoding="utf-8").strip()
            if candidate in {"coding", "finalizer"}:
                phase = candidate
        except OSError:
            pass
    payload = {"recorded_at": time.time(), "phase": phase, **record}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        with server.trajectory_lock:
            with path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()
    except Exception:  # noqa: BLE001
        # Diagnostics must never make a model call fail.
        return


def _write_usage(server: ThreadingHTTPServer) -> None:
    path = server.usage_file
    if path is None:
        return
    payload = {
        "unit": "model_api_request",
        "limit": server.max_requests,
        "accepted_requests": server.accepted_requests,
        "completed_requests": server.completed_requests,
        "rejected_requests": server.rejected_requests,
        "limit_reached": server.limit_reached,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def _reserve_request(server: ThreadingHTTPServer) -> bool:
    with server.usage_lock:
        if server.accepted_requests >= server.max_requests:
            server.rejected_requests += 1
            server.limit_reached = True
            _write_usage(server)
            return False
        server.accepted_requests += 1
        _write_usage(server)
        return True


def _complete_request(server: ThreadingHTTPServer) -> None:
    with server.usage_lock:
        server.completed_requests += 1
        _write_usage(server)


def _upstream_url(base_url: str, request_path: str) -> str:
    base = base_url.rstrip("/")
    split = urlsplit(request_path)
    if (
        base.endswith("/responses") and split.path.endswith("/responses")
    ) or (
        base.endswith("/chat/completions") and split.path.endswith("/chat/completions")
    ):
        url = base
    else:
        url = base + split.path
    if split.query:
        url += "?" + split.query
    return url


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GTResponsesBudgetProxy/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        stream = getattr(self.server, "log_stream", None)
        if stream is not None:
            stream.write((fmt % args) + "\n")
            stream.flush()

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json({"ok": True})
            return
        self.send_error(404)

    def do_POST(self) -> None:
        request_path = urlsplit(self.path).path.rstrip("/")
        if request_path.endswith("/responses"):
            output_token_field = "max_output_tokens"
        elif request_path.endswith("/chat/completions"):
            output_token_field = "max_tokens"
        else:
            self.send_error(404)
            return
        if not _reserve_request(self.server):
            self._send_json(
                {
                    "error": {
                        "message": "benchmark iteration limit reached",
                        "type": "invalid_request_error",
                        "code": "iteration_limit_reached",
                    }
                },
                status=400,
            )
            return

        try:
            length = int(self.headers.get("content-length") or "0")
            body = self.rfile.read(length)
            # Codex CLI may gzip custom-provider Responses requests.  Decode
            # before applying the benchmark budget so the proxy is protocol
            # transparent for both compressed and plain JSON payloads.
            content_encoding = str(self.headers.get("content-encoding") or "").lower()
            if "gzip" in content_encoding:
                body = gzip.decompress(body)
            elif "zstd" in content_encoding:
                body = _decompress_zstd(body)
            payload = json.loads(body.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            requested = payload.get(output_token_field)
            if not isinstance(requested, int) or requested <= 0:
                payload[output_token_field] = self.server.max_output_tokens
            else:
                payload[output_token_field] = min(requested, self.server.max_output_tokens)
            raw = _json_bytes(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            self._send_json({"error": {"message": str(exc), "type": "invalid_request_error"}}, status=400)
            return

        self.log_message(
            "request endpoint=%s model=%s %s=%s reasoning_effort=%s",
            request_path,
            payload.get("model"),
            output_token_field,
            payload.get(output_token_field),
            payload.get("reasoning_effort"),
        )
        _record_trajectory(
            self.server,
            {
                "kind": "request",
                "endpoint": request_path,
                "payload": payload,
            },
        )

        # ``raw`` is rebuilt from decoded JSON, so forwarding a client-side
        # content encoding would make the upstream try to decompress it again.
        excluded = {
            "accept-encoding",
            "connection",
            "content-encoding",
            "content-length",
            "host",
            "proxy-connection",
            "transfer-encoding",
        }
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in excluded
        }
        headers["Content-Type"] = self.headers.get("content-type", "application/json")
        for name, value in self.server.upstream_headers.items():
            headers[name] = value
        if self.server.bearer_token_env:
            token = os.environ.get(self.server.bearer_token_env, "")
            if token:
                headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(
            _upstream_url(self.server.upstream_base_url, self.path),
            data=raw,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.server.timeout_seconds) as response:
                body = response.read()
                status = response.status
                content_type = response.headers.get("Content-Type", "application/json")
                content_encoding = response.headers.get("Content-Encoding")
                cache_control = response.headers.get("Cache-Control")
                request_id = response.headers.get("X-Request-ID")
        except urllib.error.HTTPError as exc:
            error_body = exc.read()
            _record_trajectory(
                self.server,
                {
                    "kind": "response",
                    "endpoint": request_path,
                    "status": exc.code,
                    "body": _trajectory_value(error_body),
                },
            )
            self._send_raw(error_body, exc.code, exc.headers.get("Content-Type", "application/json"))
            return
        except Exception as exc:  # noqa: BLE001
            _record_trajectory(
                self.server,
                {
                    "kind": "response",
                    "endpoint": request_path,
                    "status": 502,
                    "error": str(exc),
                },
            )
            self._send_json({"error": {"message": str(exc), "type": "proxy_error"}}, status=502)
            return

        _complete_request(self.server)
        _record_trajectory(
            self.server,
            {
                "kind": "response",
                "endpoint": request_path,
                "status": status,
                "body": _trajectory_value(body),
            },
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if content_encoding:
            self.send_header("Content-Encoding", content_encoding)
        if cache_control:
            self.send_header("Cache-Control", cache_control)
        if request_id:
            self.send_header("X-Request-ID", request_id)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, value: object, status: int = 200) -> None:
        self._send_raw(_json_bytes(value), status, "application/json")

    def _send_raw(self, body: bytes, status: int, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--upstream-base-url", required=True)
    parser.add_argument("--max-output-tokens", type=int, required=True)
    parser.add_argument("--max-requests", type=int, required=True)
    parser.add_argument("--usage-file", type=Path, required=True)
    parser.add_argument("--upstream-header", action="append", default=[])
    parser.add_argument("--bearer-token-env", default="")
    parser.add_argument("--timeout-seconds", type=int, default=10800)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--trajectory-file", type=Path)
    parser.add_argument("--phase-file", type=Path)
    args = parser.parse_args()

    log_stream = None
    if args.log_file:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        log_stream = args.log_file.open("a", encoding="utf-8")
    server = ThreadingHTTPServer((args.host, args.port), ProxyHandler)
    server.upstream_base_url = args.upstream_base_url
    server.max_output_tokens = max(1, args.max_output_tokens)
    server.max_requests = max(1, args.max_requests)
    server.timeout_seconds = max(1, args.timeout_seconds)
    server.usage_file = args.usage_file
    headers: dict[str, str] = {}
    for item in args.upstream_header:
        name, separator, value = item.partition("=")
        if not separator or not name.strip():
            parser.error("--upstream-header must be NAME=VALUE")
        headers[name.strip()] = value.strip()
    server.upstream_headers = headers
    server.bearer_token_env = args.bearer_token_env.strip()
    server.usage_lock = threading.Lock()
    server.accepted_requests = 0
    server.completed_requests = 0
    server.rejected_requests = 0
    server.limit_reached = False
    server.log_stream = log_stream
    server.trajectory_file = args.trajectory_file
    server.phase_file = args.phase_file
    server.trajectory_lock = threading.Lock()
    _write_usage(server)
    args.port_file.parent.mkdir(parents=True, exist_ok=True)
    args.port_file.write_text(str(server.server_address[1]) + "\n", encoding="utf-8")
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if log_stream is not None:
            log_stream.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
