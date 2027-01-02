import contextlib
import io
import json
import socket
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from enumkit.cli import main
from tests.helpers import make_path_handler, start_server


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        exit_code = main(argv)
    return exit_code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.scope = Path(self.tmp.name) / "scope.txt"
        self.scope.write_text("127.0.0.1\n", encoding="utf-8")

    def test_http_command_emits_json_and_reports_findings(self):
        server, base = start_server(make_path_handler({"/": (200, "<title>Lab</title>", {})}))
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        code, out, err = run_cli(
            ["http", base + "/", "--scope-file", str(self.scope), "--format", "json"]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["tool"], "enumkit")
        self.assertEqual(data["command"], "http")
        self.assertEqual(data["authorized_scope"], ["127.0.0.1"])
        self.assertTrue(data["findings"])
        self.assertTrue(any(f["id"].startswith("headers.") for f in data["findings"]))

    def test_out_of_scope_target_is_refused_with_exit_code_2(self):
        hits = []

        class CountingHandler(make_path_handler({"/": (200, "ok", {})})):
            def do_GET(self):  # noqa: N802
                hits.append(self.path)
                super().do_GET()

        server, base = start_server(CountingHandler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        other_scope = Path(self.tmp.name) / "other.txt"
        other_scope.write_text("example.com\n", encoding="utf-8")

        code, out, err = run_cli(
            ["http", base + "/", "--scope-file", str(other_scope), "--format", "json"]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not in the authorized scope", err)
        self.assertEqual(hits, [])

    def test_missing_scope_file_is_an_error(self):
        code, out, err = run_cli(
            ["resolve", "127.0.0.1", "--scope-file", str(Path(self.tmp.name) / "nope.txt")]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot read scope file", err)

    def test_dirs_command_writes_output_file(self):
        handler = make_path_handler({"/admin": (200, "admin", {}), "/robots.txt": (200, "x", {})})
        server, base = start_server(handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        output = Path(self.tmp.name) / "dirs-report.json"

        code, out, err = run_cli(
            [
                "dirs", base + "/",
                "--scope-file", str(self.scope),
                "--format", "json",
                "-o", str(output),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        report = json.loads(output.read_text(encoding="utf-8"))
        paths = {item["path"] for item in report["findings"]}
        self.assertIn("/admin", paths)
        self.assertIn("/robots.txt", paths)

    def test_ports_command_against_local_socket(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        self.addCleanup(server.close)

        code, out, err = run_cli(
            [
                "ports", "127.0.0.1",
                "--ports", str(port),
                "--scope-file", str(self.scope),
                "--format", "json",
                "--timeout", "1",
            ]
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["findings"][0]["port"], port)
        self.assertEqual(data["findings"][0]["state"], "open")

    def test_invalid_port_spec_returns_exit_code_2(self):
        code, out, err = run_cli(
            ["ports", "127.0.0.1", "--ports", "99999", "--scope-file", str(self.scope)]
        )
        self.assertEqual(code, 2)
        self.assertIn("out of bounds", err)

    def test_custom_headers_and_user_agent_are_sent(self):
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen.update(self.headers.items())
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                return

        server, base = start_server(Handler)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        code, out, err = run_cli(
            [
                "http", base + "/",
                "-H", "X-Bug-Bounty: 0xksadev",
                "--user-agent", "enumkit-test",
                "--scope-file", str(self.scope),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(seen.get("X-Bug-Bounty"), "0xksadev")
        self.assertEqual(seen.get("User-Agent"), "enumkit-test")

    def test_malformed_header_returns_exit_code_2(self):
        code, out, err = run_cli(
            ["http", "http://127.0.0.1:1/", "-H", "no-colon", "--scope-file", str(self.scope)]
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid header", err)


if __name__ == "__main__":
    unittest.main()
