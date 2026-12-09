import gzip
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from log_analyzer import analyze, normalize, parse_line


ROOT = Path(__file__).resolve().parents[1]


class ParsingTests(unittest.TestCase):
    def test_timestamp_alias_and_logger(self):
        event = parse_line("[2026-01-01 10:30:45,222+05:30] [WARN] [checkout] : slow")
        self.assertEqual((event.level, event.logger, event.message), ("WARNING", "checkout", ": slow"))

    def test_json_aliases(self):
        event = parse_line('{"severity": "fatal", "service":"db", "msg":"Unavailable"}')
        self.assertEqual((event.level, event.logger, event.message), ("CRITICAL", "db", "Unavailable"))

    def test_malformed_input(self):
        for line in ("", "{broken json", '{"message": "missing level"}', "traceback line", "ERROR"):
            with self.subTest(line=line):
                self.assertIsNone(parse_line(line))

    def test_masks_identifiers_but_keeps_http_codes(self):
        base = "HTTP 503 in <duration> ms user_id=<id> on <ip> to <email> (<uuid>)"
        self.assertEqual(
            normalize("HTTP 503 in 34.5ms user_id=12345 on 192.0.2.1 to a@example.org "
                      "(123e4567-e89b-12d3-a456-426614174000)"),
            base,
        )

    def test_masks_common_secrets(self):
        for line, unique in (
            ("Authorization: Bearer abcdxyz", "abcdxyz"),
            ("token=Bearer abcdxyz", "abcdxyz"),
            ('password="some spaces"', "some spaces"),
            ("access_token=abcdxyz", "abcdxyz"),
        ):
            with self.subTest(line=line):
                self.assertNotIn(unique, normalize(line))


class ReportingTests(unittest.TestCase):
    def test_ranking_and_severity_filtering(self):
        events = StringIO("INFO ignored\nERROR timeout request_id=one-0\nWARNING late\n"
                          "ERROR timeout request_id=two-0\nCRITICAL break\n\nmalformed\n")
        report = analyze([events], min_level="WARN", top=2)
        self.assertEqual(report["summary"]["matched"], 4)
        self.assertEqual(report["summary"]["unparsed"], 1)
        self.assertEqual(report["summary"]["blank"], 1)
        self.assertEqual([item["count"] for item in report["patterns"]], [2, 1])
        self.assertEqual(report["summary"]["matched_by_level"], {"CRITICAL": 1, "ERROR": 2, "WARNING": 1})

    def test_group_limit_and_known_groups_still_count(self):
        result = analyze([StringIO("ERROR first\nERROR other\nERROR first\n")], max_groups=1)
        self.assertEqual(result["summary"]["untracked_events"], 1)
        self.assertEqual(result["patterns"][0]["count"], 2)

    def test_oversized_line_does_not_consume_following_error(self):
        result = analyze([StringIO("ERROR " + ("x" * 120) + "\nERROR valid\n")], max_line_chars=24)
        self.assertEqual(result["summary"]["lines"], 2)
        self.assertEqual(result["summary"]["oversized"], 1)
        self.assertEqual(result["patterns"][0]["pattern"], "valid")


class CLITests(unittest.TestCase):
    def cli(self, *args, **kw):
        return subprocess.run([sys.executable, "-m", "log_analyzer", *args], text=True,
                              capture_output=True, cwd=ROOT, **kw)

    def test_sample_and_stdin(self):
        result = self.cli("examples/application.log", "-", "--format", "json",
                          input="ERROR [checkout] HTTP 503 after 219 ms request_id=demo-009\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["patterns"][0]["count"], 4)

    def test_gzip_and_text_report(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "test.log.gz"
            with gzip.open(path, "wt", encoding="utf-8") as handle:
                handle.write("ERROR service unavailable\n")
            result = self.cli(str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ERROR  service unavailable", result.stdout)

    def test_missing_file(self):
        with TemporaryDirectory() as directory:
            result = self.cli(str(Path(directory) / "missing.log"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("Could not read input", result.stderr)


if __name__ == "__main__":
    unittest.main()
