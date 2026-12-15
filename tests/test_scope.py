import tempfile
import unittest
from pathlib import Path

from enumkit.scope import Scope, ScopeError


class ScopeTests(unittest.TestCase):
    def test_domain_entry_matches_host_and_subdomains(self):
        scope = Scope(["example.com"])
        self.assertTrue(scope.allows_host("example.com"))
        self.assertTrue(scope.allows_host("api.example.com"))
        self.assertTrue(scope.allows_host("deep.api.example.com"))
        self.assertTrue(scope.allows_host("API.Example.COM."))
        self.assertFalse(scope.allows_host("notexample.com"))
        self.assertFalse(scope.allows_host("example.com.evil.net"))

    def test_wildcard_matches_only_subdomains(self):
        scope = Scope(["*.example.com"])
        self.assertTrue(scope.allows_host("api.example.com"))
        self.assertTrue(scope.allows_host("a.b.example.com"))
        self.assertFalse(scope.allows_host("example.com"))

    def test_ip_and_cidr_entries(self):
        scope = Scope(["203.0.113.10", "10.10.0.0/24", "2001:db8::/32"])
        self.assertTrue(scope.allows_host("203.0.113.10"))
        self.assertFalse(scope.allows_host("203.0.113.11"))
        self.assertTrue(scope.allows_host("10.10.0.42"))
        self.assertFalse(scope.allows_host("10.11.0.1"))
        self.assertTrue(scope.allows_host("2001:db8::1"))

    def test_url_entry_extracts_hostname(self):
        scope = Scope(["https://app.example.com/login"])
        self.assertTrue(scope.allows_host("app.example.com"))
        self.assertTrue(scope.allows_host("sub.app.example.com"))
        self.assertFalse(scope.allows_host("other.example.com"))

    def test_require_host_raises_for_out_of_scope(self):
        scope = Scope(["example.com"])
        scope.require_host("www.example.com")
        with self.assertRaises(ScopeError):
            scope.require_host("evil.example.net")

    def test_require_url_validates_scheme_and_host(self):
        scope = Scope(["127.0.0.1"])
        scope.require_url("http://127.0.0.1:8000/path")
        with self.assertRaises(ScopeError):
            scope.require_url("ftp://127.0.0.1/file")
        with self.assertRaises(ScopeError):
            scope.require_url("http://192.0.2.10/")

    def test_from_file_ignores_comments_and_blank_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.txt"
            path.write_text("# authorized targets\n\nexample.com  # primary\n127.0.0.1\n", encoding="utf-8")
            scope = Scope.from_file(path)
            self.assertEqual(scope.entries, ["example.com", "127.0.0.1"])
            self.assertTrue(scope.allows_host("www.example.com"))
            self.assertTrue(scope.allows_host("127.0.0.1"))

    def test_empty_or_missing_scope_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.txt"
            empty.write_text("# only comments\n", encoding="utf-8")
            with self.assertRaises(ScopeError):
                Scope.from_file(empty)
            with self.assertRaises(ScopeError):
                Scope.from_file(Path(tmp) / "missing.txt")

    def test_invalid_entry_raises(self):
        with self.assertRaises(ScopeError):
            Scope(["bad host name!"])
        with self.assertRaises(ScopeError):
            Scope(["10.0.0.0/999"])


if __name__ == "__main__":
    unittest.main()
