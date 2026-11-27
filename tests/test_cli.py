"""CLI behaviour tests for sql-guard."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import unittest

from sqlguard.cli import main

ROOT = pathlib.Path(__file__).resolve().parent.parent
VULNERABLE = str(ROOT / "examples" / "vulnerable_query.sql")
SAFE = str(ROOT / "examples" / "safe_query.sql")
VULNERABLE_CODE = str(ROOT / "examples" / "vulnerable_model_code.py")
SAFE_CODE = str(ROOT / "examples" / "safe_model_code.py")


def run(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_scan_json_reports_high_findings(self):
        code, out, _ = run(["scan", VULNERABLE, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertGreaterEqual(payload["summary"]["counts"]["high"], 4)
        self.assertIn("suggestion", payload["findings"][0])

    def test_gate_blocks_vulnerable_sql(self):
        code, _, err = run(["scan", VULNERABLE, "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("FAIL", err)

    def test_safe_sql_passes(self):
        code, _, _ = run(["scan", SAFE, "--fail-on", "low"])
        self.assertEqual(code, 0)

    def test_code_mode_auto_detected(self):
        code, out, _ = run(["scan", VULNERABLE_CODE, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["language"], "code")
        self.assertIn("SQL-STRING-CONCAT", {finding["code"] for finding in payload["findings"]})

    def test_safe_code_passes(self):
        code, _, _ = run(["scan", SAFE_CODE, "--fail-on", "low"])
        self.assertEqual(code, 0)

    def test_lang_override(self):
        code, out, _ = run(["scan", VULNERABLE, "--lang", "sql", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["language"], "sql")

    def test_report_json(self):
        code, out, _ = run(["report", VULNERABLE, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "sql-guard")

    def test_missing_file_exits_2(self):
        code, _, err = run(["scan", "no-such-file.sql"])
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_stdin_input(self):
        import sys

        original = sys.stdin
        sys.stdin = io.StringIO("DELETE FROM users")
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["scan", "-", "--json"])
        finally:
            sys.stdin = original
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["summary"]["counts"]["high"], 1)
