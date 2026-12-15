import unittest

from enumkit.http_tools import audit_http
from tests.helpers import make_audit_handler, start_server

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class HttpAuditTests(unittest.TestCase):
    def test_flags_missing_headers_cookie_flags_and_disclosure(self):
        handler = make_audit_handler(
            body="<html><head><title>Acme  Wiki</title></head><body>wp-content</body></html>",
            cookie="session=abc123; Path=/",
        )
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        result = audit_http(base + "/")
        ids = {item["id"] for item in result["findings"]}

        self.assertEqual(result["status"], 200)
        self.assertEqual(result["title"], "Acme Wiki")
        self.assertIn("WordPress", result["technologies"])
        self.assertEqual(result["cookies"][0]["name"], "session")
        self.assertFalse(result["cookies"][0]["secure"])
        self.assertIn("headers.missing_content_security_policy", ids)
        self.assertIn("headers.missing_x_frame_options", ids)
        self.assertIn("headers.missing_x_content_type_options", ids)
        self.assertIn("headers.missing_referrer_policy", ids)
        self.assertIn("cookie.missing_secure", ids)
        self.assertIn("cookie.missing_httponly", ids)
        self.assertIn("cookie.missing_samesite", ids)
        self.assertIn("info.version_disclosure", ids)
        # HSTS absence is not reported for plain HTTP targets.
        self.assertNotIn("headers.missing_strict_transport_security", ids)
        # Cookie values must never be copied into findings.
        for item in result["findings"]:
            self.assertNotIn("abc123", item["evidence"])

    def test_hardened_target_has_no_findings(self):
        handler = make_audit_handler(
            extra_headers=SECURITY_HEADERS,
            cookie="sid=xyz; Secure; HttpOnly; SameSite=Lax",
            server_version="Hardened",
        )
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        result = audit_http(base + "/")
        self.assertEqual(result["findings"], [])

    def test_detects_weak_header_values(self):
        headers = dict(SECURITY_HEADERS)
        headers["X-Content-Type-Options"] = "sniff"
        headers["X-Frame-Options"] = "ALLOWALL"
        headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"
        handler = make_audit_handler(extra_headers=headers, server_version="Hardened")
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        ids = {item["id"] for item in audit_http(base + "/")["findings"]}
        self.assertIn("headers.weak_x_content_type_options", ids)
        self.assertIn("headers.weak_x_frame_options", ids)
        self.assertIn("headers.csp_unsafe_inline", ids)

    def test_version_disclosure_and_server_header_captured(self):
        handler = make_audit_handler(
            extra_headers={"X-Powered-By": "PHP/7.4.3", "Server": "LabServer/0.1"},
            server_version="LabServer/0.1",
        )
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        result = audit_http(base + "/")
        ids = {item["id"] for item in result["findings"]}
        self.assertIn("info.version_disclosure", ids)
        self.assertIn("PHP", result["technologies"])


if __name__ == "__main__":
    unittest.main()
