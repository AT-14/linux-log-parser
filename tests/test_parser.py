"""Run with python3 tests/test_parser.py as a regular Linux user."""
import csv
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PARSER = ROOT / "scripts/log_parser.sh"
BASH = shutil.which("bash")
SSH = (ROOT / "examples/ssh.log").read_text().splitlines()
WEB = (ROOT / "examples/web.log").read_text().splitlines()

# Independent expectations for the two complete samples.
DETAILS = {
    ("192.0.2.10", "admin"): 6,
    ("192.0.2.10", "test-user"): 4,
    ("2001:db8::42", "deploy_bot"): 5,
    ("192.0.2.20", "root"): 5,
    ("192.0.2.30", "early"): 5,
    ("192.0.2.30", "late"): 5,
    ("198.51.100.7", "visitor"): 2,
    ("198.51.100.7", "glob-*"): 1,
    ("203.0.113.5", "backup"): 5,
}
FAILURES = {"192.0.2.10": 10, "192.0.2.20": 5, "192.0.2.30": 10,
            "2001:db8::42": 5, "198.51.100.7": 3, "203.0.113.5": 5}
# Source, user, failure count, duration in seconds, successful login time.
SEQUENCES = [
    ("192.0.2.10", "admin", 5, 60, "Dec 18 10:01:00"),
    ("192.0.2.10", "admin", 5, 70, "Dec 18 10:01:10"),
    ("192.0.2.10", "admin", 5, 300, "Dec 18 10:05:00"),
    ("2001:db8::42", "deploy_bot", 5, 60, "Dec 18 11:01:00"),
    ("192.0.2.30", "late", 5, 40, "Dec 18 13:10:40"),
    ("192.0.2.40", "ops", 5, 60, "Dec 18 14:01:00"),
    ("203.0.113.5", "backup", 5, 60, "Jan  1 00:00:10"),
]
URLS = {"/login": 10, "/item": 4, "/index.html": 2, "/search?q=a": 2,
        "/search?q=b": 1, "/": 1, "/missing": 1, "/tags?a=1,2": 1}


class ParserTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "input data.txt"
        self.output = self.root / "output data.txt"
        self.write(SSH)

    def write(self, lines, newline=True):
        self.source.write_text("\n".join(lines) + ("\n" if newline else ""))

    def invoke(self, *args, code=0, **env):
        result = subprocess.run(
            [BASH, PARSER, *args], cwd=self.root, capture_output=True,
            text=True, timeout=20,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC",
                 "LOG_YEAR": "2026", "LOG_TZ": "UTC", **env})
        self.assertEqual(result.returncode, code, result.stderr or result.stdout)
        if code:
            self.assertTrue(result.stderr.strip())
            self.assertEqual(result.stdout, "")
            return result.stderr
        self.assertEqual(result.stderr, "")
        return result.stdout

    def export(self, fmt):
        self.output.write_text("old report")
        text = self.invoke(self.source, "--format", fmt, "--output", self.output)
        self.assertNotIn("Detected format:", text)
        with self.output.open(newline="") as report:
            if fmt == "json":
                return json.load(report)
            header, *rows = csv.reader(report)
            self.assertEqual(header, "section,key,secondary,metric_1,metric_2,timestamp".split(","))
            return rows

    def test_help(self):
        self.assertIn("Usage:", self.invoke("--help"))

    def test_arguments(self):
        src, out = self.source, self.output
        for args in [(), (src, "extra"), (src, "--unknown"), (src, "--format"),
                     (src, "--output"), (src, "--format", "json"),
                     (src, "--output", out), (src, "--format", "xml", "--output", out),
                     (src, "--format", "csv", "--format", "json", "--output", out),
                     (src, "--format", "csv", "--output", out, "--output", out)]:
            with self.subTest(args=args):
                self.invoke(*args, code=2)
                self.assertFalse(out.exists())

    def test_input_errors(self):
        self.source.write_text("")
        for path in [self.root / "missing", self.root, self.source]:
            with self.subTest(path=path):
                self.invoke(path, code=1)

    def test_permissions(self):
        self.source.chmod(0)
        self.invoke(self.source, code=1)
        self.source.chmod(0o600)
        self.output.write_text("preserve")
        self.output.chmod(0o400)
        self.invoke(self.source, "--format", "json", "--output", self.output, code=1)
        self.assertEqual(self.output.read_text(), "preserve")

    def test_output_paths(self):
        original = self.source.read_bytes()
        sym, hard = self.root / "sym", self.root / "hard"
        sym.symlink_to(self.source)
        os.link(self.source, hard)
        for target in [self.root, self.root / "absent/out", self.source, sym, hard]:
            with self.subTest(target=target):
                self.invoke(self.source, "--format", "json", "--output", target, code=1)
                self.assertEqual(self.source.read_bytes(), original)

    def test_missing_tools(self):
        error = self.invoke(self.source, code=1, PATH=str(self.root))
        self.assertIn("Required dependency missing", error)
        self.assertNotIn("command not found", error)

    def test_unsupported_and_mixed(self):
        for lines in [["unrelated text"], [WEB[-1], "GET /login", "sshd Failed password from"],
                      [line for line in SSH if "sudo:" in line],
                      [SSH[0], WEB[0]], SSH[:2]+WEB[:1], WEB[:2]+SSH[:1]]:
            with self.subTest(lines=lines):
                self.write(lines)
                self.invoke(self.source, code=1)

    def check_ranking(self, text, expected):
        rows = [(key, int(n)) for key, n in re.findall(r"^(\S+)\s+(\d+)$", text, re.M)]
        self.assertCountEqual(rows, expected.items())
        self.assertEqual([n for _, n in rows], sorted(expected.values(), reverse=True))

    def test_ssh_terminal(self):
        (self.root / "glob-user").touch()
        text = self.invoke(self.source)
        self.assertIn("Detected format: SSH Authentication Log", text)
        self.assertIn("Total Failed Logins: 38\n", text)
        details, rest = text.split("=== Failed SSH Attempts by IP ===")
        actual = re.findall(r"^([0-9a-fA-F:.]+)[ \t]+(\S+)$", details, re.M)
        self.assertCountEqual(actual, [pair for pair, n in DETAILS.items() for _ in range(n)])
        ranking, events = rest.split("=== Suspicious SSH Authentication Sequences ===")
        self.check_ranking(ranking, FAILURES)
        self.assertIn("Total Suspicious Sequences: 7\n", events)
        rows = re.findall(r"^(\S+) +([\w-]+) +(\d+) +(\d+)s$", events, re.M)
        self.assertCountEqual(rows, [(ip, u, str(n), str(d)) for ip, u, n, d, _ in SEQUENCES])

    def test_web_terminal(self):
        self.write(WEB)
        text = self.invoke(self.source)
        self.assertIn("Detected format: Web Access Log", text)
        self.assertIn("Total Requests: 22\n", text)
        self.assertIn("Unique Client IPs: 4\n", text)
        self.check_ranking(text.split("=== Most Requested URLs ===")[1], URLS)

    def test_ssh_json(self):
        data = self.export("json")
        self.assertEqual(data["format"], "ssh")
        self.assertEqual(data["total_failed_logins"], 38)
        self.assertCountEqual(data["failures_by_ip"],
                              [dict(ip=k, failures=v) for k, v in FAILURES.items()])
        self.assertCountEqual(data["suspicious_sequences"], [
            dict(ip=ip, username=user, failures=n, duration_seconds=d)
            for ip, user, n, d, _ in SEQUENCES])

    def test_web_json(self):
        self.write(WEB)
        data = self.export("json")
        self.assertEqual(data["format"], "web")
        self.assertEqual(data["total_requests"], 22)
        self.assertEqual(data["unique_client_ips"], 4)
        self.assertCountEqual(data["requests_by_url"],
                              [dict(url=k, requests=v) for k, v in URLS.items()])

    def test_ssh_csv(self):
        rows = [["summary", "total_failed_logins", "", "38", "", ""]]
        rows += [["ssh_failed_by_ip", k, "", str(v), "", ""] for k, v in FAILURES.items()]
        rows += [["suspicious_sequence", ip, u, str(n), str(d), t]
                 for ip, u, n, d, t in SEQUENCES]
        self.assertCountEqual(self.export("csv"), rows)

    def test_web_csv(self):
        self.write(WEB)
        rows = [["summary", "total_requests", "", "22", "", ""],
                ["summary", "unique_client_ips", "", "4", "", ""]]
        rows += [["web_url", k, "", str(v), "", ""] for k, v in URLS.items()]
        self.assertCountEqual(self.export("csv"), rows)

    def test_zero_failures(self):
        for keyword in ["Accepted password", "Connection closed", "Invalid user"]:
            with self.subTest(keyword=keyword):
                self.write([line for line in SSH if keyword in line])
                text = self.invoke(self.source)
                self.assertIn("Total Failed Logins: 0\n", text)
                self.assertIn("Total Suspicious Sequences: 0\n", text)
                self.assertEqual(self.export("json"), dict(format="ssh", total_failed_logins=0,
                                                          failures_by_ip=[], suspicious_sequences=[]))

    def test_small_inputs(self):
        # Clean, isolated inputs also exercise format detection with a .txt filename.
        admin = SSH[0]
        root = next(line for line in SSH if "Failed password for root " in line)
        incomplete = next(line for line in SSH if line.endswith(" from"))
        self.write([admin, root, "unrelated text", incomplete, admin])
        text = self.invoke(self.source)
        self.assertIn("Total Failed Logins: 3\n", text)
        self.assertIn("Total Suspicious Sequences: 0\n", text)
        self.check_ranking(text.split("=== Failed SSH Attempts by IP ===")[1].split("===")[0],
                           {"192.0.2.10": 2, "192.0.2.20": 1})
        self.write(WEB[:4])
        data = self.export("json")
        self.assertEqual(data["total_requests"], 4)
        self.assertEqual(data["unique_client_ips"], 1)
        self.assertCountEqual(data["requests_by_url"], [
            dict(url="/login", requests=2), dict(url="/index.html", requests=1),
            dict(url="/missing", requests=1)])

    def test_correlation_boundaries(self):
        failures = [line for line in SSH if line.startswith("Dec 18 10:00:")]
        success = next(line for line in SSH if line.startswith("Dec 18 10:01:00"))
        for label, lines, count in [
            ("no success", failures, 0),
            ("four failures", failures[:-1]+[success], 0),
            ("different user", failures+[success.replace("admin", "guest")], 0),
            ("different IP", failures+[success.replace("192.0.2.10", "192.0.2.20")], 0),
            ("success first", [success.replace("10:01", "09:59")]+failures, 0),
            ("out of order", [success]+failures, 1),
            ("public key", failures+[success.replace("password", "publickey")], 1),
            ("300 seconds", failures+[success.replace("10:01:00", "10:05:00")], 1),
            ("301 seconds", failures+[success.replace("10:01:00", "10:05:01")], 0),
        ]:
            with self.subTest(case=label):
                self.write(lines)
                self.assertEqual(len(self.export("json")["suspicious_sequences"]), count)

    def test_missing_final_newline(self):
        rollover = [line for line in SSH if " for backup " in line]
        for lines, metric in [(SSH[:1], "Total Failed Logins: 1"),
                              (rollover, "Total Suspicious Sequences: 1"),
                              (WEB[:1], "Total Requests: 1")]:
            with self.subTest(metric=metric):
                self.write(lines, newline=False)
                self.assertIn(metric+"\n", self.invoke(self.source))


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Run as a non-root user to test file permissions.")
    unittest.main(verbosity=2)
