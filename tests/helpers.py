"""Shared in-process HTTP servers for tests."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def make_audit_handler(
    *,
    title: str = "Test Page",
    body: str = "<html><head><title>Test Page</title></head><body>hello</body></html>",
    extra_headers: dict[str, str] | None = None,
    cookie: str | None = None,
    server_version: str = "TestServer/1.0",
    sys_version: str = "",
):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            payload = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            return

    Handler.server_version = server_version
    Handler.sys_version = sys_version
    return Handler


def make_path_handler(paths: dict[str, tuple[int, str, dict[str, str]]]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in paths:
                status, body, headers = paths[path]
            else:
                status, body, headers = 404, "not found", {}
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            return

    Handler.server_version = "TestServer"
    Handler.sys_version = ""
    return Handler
