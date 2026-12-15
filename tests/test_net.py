import socket
import unittest

from enumkit.net import parse_ports, scan_ports


class ParsePortsTests(unittest.TestCase):
    def test_top_returns_default_list(self):
        ports = parse_ports("top")
        self.assertIn(80, ports)
        self.assertIn(443, ports)
        self.assertEqual(ports, sorted(ports))

    def test_comma_and_range_spec(self):
        self.assertEqual(parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_invalid_specs_raise(self):
        for spec in ("abc", "0", "70000", "100-50", ","):
            with self.assertRaises(ValueError, msg=spec):
                parse_ports(spec)


class ScanPortsTests(unittest.TestCase):
    def test_finds_open_local_port(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            results = scan_ports("127.0.0.1", [port], timeout=1.0)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["port"], port)
            self.assertEqual(results[0]["state"], "open")
            self.assertIn("service", results[0])
        finally:
            server.close()

    def test_empty_port_list_returns_empty(self):
        self.assertEqual(scan_ports("127.0.0.1", []), [])


if __name__ == "__main__":
    unittest.main()
