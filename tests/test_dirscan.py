import unittest
from http.server import BaseHTTPRequestHandler

from enumkit.dirscan import build_candidates, calibrate, probe_paths
from tests.helpers import make_path_handler, start_server


def make_soft_404_handler(real: dict[str, str], *, redirect_unknown: bool = False):
    """Server that never returns 404: unknown paths get 200 or a redirect to /login."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in real:
                self._send(200, real[path])
            elif redirect_unknown:
                self.send_response(302)
                self.send_header("Location", "/login?next=" + path)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send(200, f"<html>Sorry, {path} was not found on this site.</html>")

        def _send(self, status, body):
            payload = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            return

    return Handler


class BuildCandidatesTests(unittest.TestCase):
    def test_adds_extensions_without_duplicates(self):
        candidates = build_candidates(["admin", "/login", "# comment", "config.php"], [".php", "bak"])
        self.assertEqual(
            candidates,
            ["admin", "admin.php", "admin.bak", "login", "login.php", "login.bak", "config.php"],
        )

    def test_deduplicates_words(self):
        self.assertEqual(build_candidates(["admin", "admin", " admin "]), ["admin"])


class ProbePathsTests(unittest.TestCase):
    def test_returns_non_404_responses_with_metadata(self):
        handler = make_path_handler(
            {
                "/admin": (200, "admin page", {}),
                "/robots.txt": (200, "User-agent: *", {}),
                "/old": (301, "", {"Location": "/new"}),
                "/forbidden": (403, "denied", {}),
                "/error": (500, "boom", {}),
            }
        )
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        results = probe_paths(
            base,
            ["admin", "robots.txt", "old", "forbidden", "error", "missing"],
            workers=4,
            timeout=3.0,
        )
        by_path = {item["path"]: item for item in results}
        self.assertEqual(set(by_path), {"/admin", "/robots.txt", "/old", "/forbidden"})
        self.assertEqual(by_path["/admin"]["status"], 200)
        self.assertEqual(by_path["/old"]["status"], 301)
        self.assertEqual(by_path["/old"]["location"], "/new")
        self.assertEqual(by_path["/forbidden"]["status"], 403)
        self.assertNotIn("/error", by_path)
        self.assertNotIn("/missing", by_path)

    def test_extensions_expand_wordlist(self):
        handler = make_path_handler({"/backup.bak": (200, "backup", {})})
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        results = probe_paths(base, ["backup"], extensions=[".bak"], timeout=3.0)
        self.assertEqual([item["path"] for item in results], ["/backup.bak"])


class CalibrationTests(unittest.TestCase):
    def serve(self, handler):
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return base

    def test_soft_404_pages_are_filtered(self):
        base = self.serve(make_soft_404_handler({"/admin": "x" * 2000}))
        baselines = calibrate(base, timeout=3.0)
        self.assertTrue(baselines)
        self.assertTrue(all(item["status"] == 200 for item in baselines))

        results = probe_paths(base, ["admin", "missing", "nothing-here"], timeout=3.0, baselines=baselines)
        self.assertEqual([item["path"] for item in results], ["/admin"])

    def test_catch_all_redirect_is_filtered(self):
        base = self.serve(make_soft_404_handler({"/api": "ok"}, redirect_unknown=True))
        baselines = calibrate(base, timeout=3.0)
        results = probe_paths(base, ["api", "missing", "backup"], timeout=3.0, baselines=baselines)
        self.assertEqual([item["path"] for item in results], ["/api"])

    def test_without_baselines_soft_404_leaks_through(self):
        base = self.serve(make_soft_404_handler({}))
        results = probe_paths(base, ["missing"], timeout=3.0)
        self.assertEqual([item["path"] for item in results], ["/missing"])


if __name__ == "__main__":
    unittest.main()
