import unittest

from enumkit.dirscan import build_candidates, probe_paths
from tests.helpers import make_path_handler, start_server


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


if __name__ == "__main__":
    unittest.main()
