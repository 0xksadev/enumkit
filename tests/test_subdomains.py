import io
import json
import unittest
from unittest import mock

from enumkit.subdomains import (
    PassiveLookupError,
    enumerate_subdomains,
    passive_crt_sh,
)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class EnumerateSubdomainsTests(unittest.TestCase):
    def test_active_bruteforce_reports_only_resolved_names(self):
        resolved = {"www.example.com": ["203.0.113.10"], "api.example.com": ["203.0.113.11"]}

        def fake_resolve(name):
            return resolved.get(name, [])

        results = enumerate_subdomains(
            "example.com", ["www", "api", "missing", "WWW"], resolve_fn=fake_resolve, workers=4
        )
        self.assertEqual(
            results,
            [
                {"subdomain": "api.example.com", "addresses": ["203.0.113.11"]},
                {"subdomain": "www.example.com", "addresses": ["203.0.113.10"]},
            ],
        )

    def test_passive_results_are_merged_and_filtered(self):
        def fake_resolve(name):
            return {"www.example.com": ["203.0.113.10"]}.get(name, [])

        results = enumerate_subdomains(
            "example.com",
            ["www"],
            resolve_fn=fake_resolve,
            passive_fn=lambda domain: ["api.example.com", "*.cdn.example.com", "evil.example.net"],
        )
        names = {item["subdomain"] for item in results}
        self.assertEqual(names, {"www.example.com", "api.example.com", "cdn.example.com"})
        by_name = {item["subdomain"]: item["addresses"] for item in results}
        self.assertEqual(by_name["www.example.com"], ["203.0.113.10"])
        self.assertEqual(by_name["api.example.com"], [])


class PassiveCrtShTests(unittest.TestCase):
    def test_parses_name_value_lines_and_filters_domain(self):
        payload = [
            {"name_value": "www.example.com\n*.example.com"},
            {"name_value": "api.example.com"},
            {"name_value": "evil.example.net"},
        ]

        def fake_urlopen(request, timeout=0):
            self.assertIn("crt.sh", request.full_url)
            self.assertIn("output=json", request.full_url)
            return FakeResponse(json.dumps(payload).encode("utf-8"))

        with mock.patch("enumkit.subdomains.urllib.request.urlopen", fake_urlopen):
            names = passive_crt_sh("example.com", timeout=1)
        self.assertEqual(names, ["api.example.com", "example.com", "www.example.com"])

    def test_network_error_becomes_passive_lookup_error(self):
        with mock.patch(
            "enumkit.subdomains.urllib.request.urlopen", side_effect=OSError("offline")
        ):
            with self.assertRaises(PassiveLookupError):
                passive_crt_sh("example.com", timeout=1)


if __name__ == "__main__":
    unittest.main()
