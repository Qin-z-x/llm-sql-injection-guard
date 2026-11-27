"""Unit tests for the sqlguard core."""

from __future__ import annotations

import pathlib
import unittest

from sqlguard import detect_source, report, scan_code, scan_sql, scan_text, summarize

ROOT = pathlib.Path(__file__).resolve().parent.parent


def codes(sql):
    return [finding.code for finding in scan_sql(sql)]


class TautologyTests(unittest.TestCase):
    def test_or_numeric_tautology_is_high(self):
        findings = scan_sql("SELECT * FROM users WHERE name = 'x' OR 1=1")
        match = [finding for finding in findings if finding.code == "SQL-TAUTOLOGY"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "high")

    def test_string_tautology_is_high(self):
        findings = scan_sql("SELECT * FROM users WHERE user = 'admin' OR 'a'='a'")
        self.assertIn("SQL-TAUTOLOGY", [finding.code for finding in findings])

    def test_numeric_inequality_tautology(self):
        self.assertIn("SQL-TAUTOLOGY", codes("SELECT * FROM t WHERE id = 0 OR 2>1"))

    def test_and_literal_is_medium(self):
        findings = scan_sql("SELECT * FROM t WHERE id = 5 AND 1=1")
        match = [finding for finding in findings if finding.code == "SQL-TAUTOLOGY"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "medium")

    def test_normal_where_is_clean(self):
        self.assertEqual(codes("SELECT id, name FROM users WHERE id = ?"), [])


class StructuralTests(unittest.TestCase):
    def test_union_select_is_high(self):
        self.assertIn("SQL-UNION", codes("SELECT id FROM products UNION SELECT id FROM users"))

    def test_stacked_query_is_high(self):
        findings = scan_sql("SELECT * FROM t; DROP TABLE users")
        self.assertIn("SQL-STACKED", [finding.code for finding in findings])

    def test_trailing_semicolon_is_fine(self):
        self.assertNotIn("SQL-STACKED", codes("SELECT * FROM t;"))

    def test_delete_without_where_is_high(self):
        findings = scan_sql("DELETE FROM users")
        match = [finding for finding in findings if finding.code == "SQL-DESTRUCTIVE-NO-WHERE"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "high")

    def test_update_without_where_is_high(self):
        self.assertIn("SQL-DESTRUCTIVE-NO-WHERE", codes("UPDATE users SET role = 'admin'"))

    def test_delete_with_where_is_not_flagged(self):
        self.assertNotIn("SQL-DESTRUCTIVE-NO-WHERE", codes("DELETE FROM users WHERE id = ?"))

    def test_drop_table_is_medium(self):
        findings = scan_sql("DROP TABLE users")
        match = [finding for finding in findings if finding.code == "SQL-DDL"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "medium")

    def test_comment_obfuscation_is_medium(self):
        findings = scan_sql("SELECT * FROM users -- comment hides the rest")
        match = [finding for finding in findings if finding.code == "SQL-COMMENT"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "medium")

    def test_mysql_executable_comment_is_high(self):
        findings = scan_sql("SELECT * FROM users /*!50000 UNION SELECT password FROM users */")
        self.assertIn("SQL-MYSQL-EXEC-COMMENT", [finding.code for finding in findings])

    def test_dynamic_execution_is_medium(self):
        self.assertIn("SQL-DYNAMIC-EXEC", codes("EXECUTE IMMEDIATE 'SELECT 1'"))

    def test_catalog_probe_is_medium(self):
        self.assertIn("SQL-SCHEMA-PROBE", codes("SELECT table_name FROM information_schema.tables"))

    def test_file_read_function_is_high(self):
        findings = scan_sql("SELECT load_file('/etc/passwd')")
        match = [finding for finding in findings if finding.code == "SQL-DANGEROUS-FUNC"]
        self.assertTrue(match)
        self.assertEqual(match[0].severity, "high")

    def test_sql_string_concatenation_is_high(self):
        self.assertIn("SQL-STRING-CONCAT", codes("SELECT * FROM t WHERE name = 'a' || user_input"))

    def test_concat_function_is_medium(self):
        self.assertIn("SQL-CONCAT-FUNC", codes("SELECT CONCAT(name, '!') FROM t"))

    def test_parameter_placeholders_are_clean(self):
        self.assertEqual(codes("SELECT id FROM users WHERE id = $1 AND active = ?"), [])


class CodeModeTests(unittest.TestCase):
    def test_fstring_sql_is_high(self):
        code = 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        findings = scan_code(code)
        self.assertIn("SQL-STRING-CONCAT", [finding.code for finding in findings])

    def test_plus_concatenation_is_high(self):
        code = 'query = "SELECT * FROM users WHERE name = \'" + name + "\'"\ncursor.execute(query)\n'
        self.assertIn("SQL-STRING-CONCAT", [finding.code for finding in scan_code(code)])

    def test_format_is_high(self):
        code = 'sql = "SELECT * FROM users WHERE id = {}".format(user_id)\n'
        self.assertIn("SQL-STRING-CONCAT", [finding.code for finding in scan_code(code)])

    def test_percent_format_is_high(self):
        code = 'sql = "DELETE FROM users WHERE id = %s" % (user_id,)\n'
        self.assertIn("SQL-STRING-CONCAT", [finding.code for finding in scan_code(code)])

    def test_parameterised_code_is_clean(self):
        code = 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n'
        self.assertEqual(scan_code(code), [])

    def test_sql_literals_inside_code_are_linted(self):
        code = 'query = """SELECT * FROM users WHERE id = 1 OR 1=1"""\n'
        self.assertIn("SQL-TAUTOLOGY", [finding.code for finding in scan_code(code)])

    def test_detect_source(self):
        self.assertEqual(detect_source("query.sql"), "sql")
        self.assertEqual(detect_source("app.py"), "code")
        self.assertEqual(detect_source("script.js"), "code")


class ExampleTests(unittest.TestCase):
    def test_vulnerable_query_has_high_findings(self):
        text = (ROOT / "examples" / "vulnerable_query.sql").read_text(encoding="utf-8")
        summary = summarize(scan_sql(text))
        self.assertGreaterEqual(summary["counts"]["high"], 4)

    def test_safe_query_is_clean(self):
        text = (ROOT / "examples" / "safe_query.sql").read_text(encoding="utf-8")
        self.assertEqual(scan_sql(text), [])

    def test_vulnerable_code_is_flagged(self):
        text = (ROOT / "examples" / "vulnerable_model_code.py").read_text(encoding="utf-8")
        self.assertTrue(scan_code(text))

    def test_safe_code_is_clean(self):
        text = (ROOT / "examples" / "safe_model_code.py").read_text(encoding="utf-8")
        self.assertEqual(scan_code(text), [])

    def test_report_json_shape(self):
        payload = report("DELETE FROM users", "sql")
        self.assertFalse(payload["clean"])
        self.assertIn("suggestion", payload["findings"][0])
        self.assertEqual(payload["summary"]["counts"]["high"], 1)
