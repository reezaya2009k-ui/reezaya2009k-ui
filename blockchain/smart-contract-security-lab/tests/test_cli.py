"""Unit tests for the command-line interface."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from analyzer.cli import main

ROOT = Path(__file__).resolve().parent.parent
VULNERABLE = str(ROOT / "contracts" / "vulnerable")
SECURE = str(ROOT / "contracts" / "secure")


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestCli(unittest.TestCase):
    def test_scan_vulnerable_exits_1_by_default(self):
        code, out, _ = run_cli(["scan", VULNERABLE])
        self.assertEqual(code, 1)
        self.assertIn("SCS001", out)

    def test_scan_secure_exits_0_by_default(self):
        code, _, _ = run_cli(["scan", SECURE])
        self.assertEqual(code, 0)

    def test_fail_on_never_always_exits_0(self):
        code, _, _ = run_cli(["scan", VULNERABLE, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_info_catches_secure_deadline_note(self):
        code, _, _ = run_cli(["scan", SECURE, "--fail-on", "info"])
        self.assertEqual(code, 1)

    def test_json_format_is_parseable(self):
        code, out, _ = run_cli(
            ["scan", VULNERABLE, "--format", "json", "--fail-on", "never"]
        )
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertGreater(report["summary"]["total_findings"], 0)

    def test_output_file_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, out, _ = run_cli(
                ["scan", SECURE, "--output", str(target)]
            )
            self.assertEqual(code, 0)
            self.assertIn("Report written", out)
            self.assertIn("Smart Contract Security Scan",
                          target.read_text(encoding="utf-8"))

    def test_missing_path_exits_2(self):
        code, _, err = run_cli(["scan", str(ROOT / "does-not-exist")])
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_rules_command_lists_all_rules(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        for rule_id in ("SCS001", "SCS002", "SCS003", "SCS004", "SCS005"):
            self.assertIn(rule_id, out)

    def test_single_file_scan(self):
        code, out, _ = run_cli(
            ["scan", str(ROOT / "contracts" / "secure" / "SecureVault.sol")]
        )
        self.assertEqual(code, 0)
        self.assertIn("Files scanned:** 1", out)


if __name__ == "__main__":
    unittest.main()
