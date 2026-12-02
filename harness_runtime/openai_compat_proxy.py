#!/usr/bin/env python3
"""Credential-holding local proxy for compatible agent clients.

The subject agent receives only a harmless local token. This process runs
outside its filesystem namespace, replaces that token with the real upstream
credential, and transparently streams the upstream response back to the local
client. It does not translate request or response protocols.
"""

from __future__ import annotations

import argparse
import http.client
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

RUNTIME_ROOT = Path(__file__).resolve().parent
GT_ROOT = RUNTIME_ROOT.parent
if str(GT_ROOT) not in sys.path:
    sys.path.insert(0, str(GT_ROOT))

from harness_runtime.auth import load_env_key


_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def _upstream_parts(base_url: str) -> tuple[str, str, int, str]:
    parsed = urlsplit(base_url.rstrip("/"))
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("upstream base URL must be an absolute HTTP(S) URL")
    return (
        parsed.scheme,
        parsed.hostname,
        parsed.port or (443 if parsed.scheme == "https" else 80),
        parsed.path.rstrip("/"),
    )


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "gt-openai-compat-proxy/1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A003
        log_file: Path = self.server.log_file  # type: ignore[attr-defined]
        with log_file.open("a", encoding="utf-8") as handle:
            handle.write(f"{self.address_string()} {format % args}\n")

    def _forward(self) -> None:
        server: ThreadingHTTPServer = self.server  # type: ignore[assignment]
        scheme, host, port, base_path = server.upstream  # type: ignore[attr-defined]
        token: str = server.token  # type: ignore[attr-defined]
        content_length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(content_length) if content_length else None
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in _HOP_BY_HOP
            and name.lower() not in {"host", "authorization", "x-api-key"}
        }
        headers["Host"] = host if port in {80, 443} else f"{host}:{port}"
        credential_header: str = server.credential_header  # type: ignore[attr-defined]
        headers[credential_header] = (
            f"Bearer {token}" if credential_header.lower() == "authorization" else token
        )
        target = f"{base_path}{self.path}" if base_path else self.path
        connection: http.client.HTTPConnection
        connection = (
            http.client.HTTPSConnection(host, port, timeout=900)
            if scheme == "https"
            else http.client.HTTPConnection(host, port, timeout=900)
        )
        try:
            connection.request(self.command, target, body=body, headers=headers)
            response = connection.getresponse()
            self.send_response(response.status, response.reason)
            for name, value in response.getheaders():
                if name.lower() in _HOP_BY_HOP or name.lower() == "content-length":
                    continue
                self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            self.send_error(502, f"upstream proxy error: {type(exc).__name__}")
        finally:
            connection.close()

    do_GET = _forward
    do_POST = _forward
    do_PUT = _forward
    do_PATCH = _forward
    do_DELETE = _forward


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--log-file", type=Path, required=True)
    parser.add_argument("--upstream-base-url", required=True)
    parser.add_argument("--api-key-env", required=True)
    parser.add_argument(
        "--credential-header",
        choices=("authorization", "x-api-key"),
        default="authorization",
        help="Header used to inject the upstream credential.",
    )
    args = parser.parse_args()
    token = load_env_key(args.api_key_env)
    server = ThreadingHTTPServer((args.host, args.port), _ProxyHandler)
    server.upstream = _upstream_parts(args.upstream_base_url)  # type: ignore[attr-defined]
    server.token = token  # type: ignore[attr-defined]
    server.credential_header = args.credential_header  # type: ignore[attr-defined]
    server.log_file = args.log_file.expanduser().resolve()  # type: ignore[attr-defined]
    server.log_file.parent.mkdir(parents=True, exist_ok=True)  # type: ignore[attr-defined]
    args.port_file.expanduser().resolve().write_text(str(server.server_port), encoding="utf-8")
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
