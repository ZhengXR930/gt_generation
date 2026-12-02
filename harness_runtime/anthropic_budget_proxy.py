#!/usr/bin/env python3
"""Small streaming Anthropic proxy that clamps max_tokens.

Claude Code currently chooses a provider model default when talking to some
Anthropic-compatible endpoints. This proxy preserves the request/response
protocol but enforces the benchmark's output-token budget in the upstream
Anthropic Messages request.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


def _load_key(name: str) -> str:
    value = os.environ.get(name, "")
    if value:
        return value
    for path in (Path.cwd() / "config.txt", Path.home() / "token.txt"):
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.startswith(f"{name}="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _is_model_request(path: str) -> bool:
    return urlsplit(path).path.rstrip("/").endswith("/messages")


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


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GTAnthropicBudgetProxy/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        stream = getattr(self.server, "log_stream", None)
        if stream is not None:
            stream.write((fmt % args) + "\n")
            stream.flush()

    def do_GET(self) -> None:
        if self.path == "/health":
            body = b'{"ok":true}\n'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def do_HEAD(self) -> None:
        # ClaudeCLI probes /api/hello before its first Messages request.  The
        # probe is not part of the upstream Anthropic protocol, but returning a
        # lightweight success keeps it from being recorded as a false error.
        self.send_response(200 if self.path == "/api/hello" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:
        model_request = _is_model_request(self.path)
        if model_request and not _reserve_request(self.server):
            body = _json_bytes(
                {
                    "type": "error",
                    "error": {
                        "type": "invalid_request_error",
                        "message": "benchmark iteration limit reached",
                    },
                }
            )
            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        length = int(self.headers.get("content-length") or "0")
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            original = payload.get("max_tokens")
            cap = int(self.server.max_output_tokens)
            if not isinstance(original, int) or original <= 0:
                payload["max_tokens"] = cap
            else:
                payload["max_tokens"] = min(original, cap)
            raw = _json_bytes(payload)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            self.send_error(400, str(exc))
            return

        self.log_message(
            "upstream=%s max_tokens=%s",
            urlsplit(self.path).path,
            payload.get("max_tokens"),
        )

        upstream = self.server.upstream_base_url.rstrip("/") + urlsplit(self.path).path
        if urlsplit(self.path).query:
            upstream += "?" + urlsplit(self.path).query
        headers = {
            "Content-Type": self.headers.get("content-type", "application/json"),
            "Accept": self.headers.get("accept", "application/json"),
        }
        for name in ("anthropic-version", "anthropic-beta", "user-agent"):
            if self.headers.get(name):
                headers[name] = self.headers[name]
        key = _load_key(self.server.api_key_env)
        if key:
            headers["x-api-key"] = key
        request = urllib.request.Request(upstream, data=raw, headers=headers, method="POST")
        try:
            response = urllib.request.urlopen(request, timeout=self.server.timeout_seconds)
        except urllib.error.HTTPError as exc:
            body = exc.read()
            self.send_response(exc.code)
            self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        except Exception as exc:  # noqa: BLE001
            self.send_error(502, str(exc))
            return

        if model_request:
            _complete_request(self.server)

        self.send_response(response.status)
        for name in ("Content-Type", "Cache-Control", "X-Request-ID"):
            value = response.headers.get(name)
            if value:
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        reader = getattr(response, "read1", response.read)
        try:
            while True:
                chunk = reader(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        finally:
            response.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--upstream-base-url", required=True)
    parser.add_argument("--api-key-env", required=True)
    parser.add_argument("--max-output-tokens", type=int, required=True)
    parser.add_argument("--max-requests", type=int, required=True)
    parser.add_argument("--usage-file", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=10800)
    parser.add_argument("--log-file", type=Path)
    args = parser.parse_args()
    log_stream = None
    if args.log_file:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        log_stream = args.log_file.open("a", encoding="utf-8")
    server = ThreadingHTTPServer((args.host, args.port), ProxyHandler)
    server.upstream_base_url = args.upstream_base_url
    server.api_key_env = args.api_key_env
    server.max_output_tokens = max(1, args.max_output_tokens)
    server.max_requests = max(1, args.max_requests)
    server.timeout_seconds = max(1, args.timeout_seconds)
    server.usage_file = args.usage_file
    server.usage_lock = threading.Lock()
    server.accepted_requests = 0
    server.completed_requests = 0
    server.rejected_requests = 0
    server.limit_reached = False
    server.log_stream = log_stream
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
