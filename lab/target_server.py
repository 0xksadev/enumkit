#!/usr/bin/env python3
"""Intentionally misconfigured local target for enumkit demos and PoCs.

Bind to 127.0.0.1 only. It is NOT meant to be deployed anywhere and contains
no real secrets - every value below is a deliberate placeholder.
"""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGES = {
    "/": (
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>Acme Internal Wiki</title>"
        "<link rel='stylesheet' href='/static/bootstrap.min.css'></head>"
        "<body><h1>Acme Internal Wiki</h1><p>Lab target for enumkit.</p></body></html>",
    ),
    "/admin": (
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>Admin panel</title></head>"
        "<body><h1>Admin panel (lab)</h1><p>Deliberately exposed path.</p></body></html>",
    ),
    "/.env": (
        "text/plain; charset=utf-8",
        "APP_ENV=local\nAPP_DEBUG=true\nDB_PASSWORD=lab-only-not-a-real-secret\n"
        "EXTERNAL_API_KEY=lab-only-placeholder-value\n",
    ),
    "/.git/HEAD": ("text/plain; charset=utf-8", "ref: refs/heads/main\n"),
    "/server-status": (
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>Apache Server Status (lab)</title></head>"
        "<body><h1>Server Status</h1><p>Lab only.</p></body></html>",
    ),
    "/robots.txt": (
        "text/plain; charset=utf-8",
        "User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n"
        "Disallow: /.env\nDisallow: /server-status\n",
    ),
    "/backup.zip": ("application/zip", None),
}


class LabHandler(BaseHTTPRequestHandler):
    server_version = "LabServer/0.1"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        path = self.path.split("?", 1)[0]
        if path == "/backup.zip":
            body = b"PK\x03\x04lab-backup-placeholder"
            self._respond(200, "application/zip", body)
            return
        if path in PAGES:
            content_type, text = PAGES[path]
            self._respond(200, content_type, (text or "").encode("utf-8"))
            return
        self._respond(404, "text/html; charset=utf-8", b"<h1>404 Not Found</h1>")

    def _respond(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # Deliberate weaknesses for the audit demo:
        # - no CSP / X-Frame-Options / X-Content-Type-Options / Referrer-Policy
        # - version banner and X-Powered-By disclosure
        # - session cookie without Secure / HttpOnly / SameSite
        self.send_header("X-Powered-By", "PHP/7.4.3")
        if self.path == "/" or self.path.startswith("/?"):
            self.send_header("Set-Cookie", "session=lab-session-id; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the enumkit intentionally misconfigured lab target.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8888)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), LabHandler)
    print(f"enumkit lab target listening on http://{args.host}:{args.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
