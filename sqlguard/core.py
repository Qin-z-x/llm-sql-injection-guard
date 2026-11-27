"""sqlguard core: lint model-generated SQL for injection patterns.

The scanner works on either raw SQL or on source code that builds SQL. It is a
linter, not a SQL parser: rules are anchored on statement structure, keyword
order and a small amount of literal evaluation (for tautologies). Each finding
carries a parameterised-rewrite suggestion.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "0.1.0"

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES, start=1)}

CODE_EXTENSIONS = frozenset({".py", ".js", ".ts", ".tsx", ".php", ".rb", ".java", ".cs", ".go", ".kt", ".ps1", ".sh"})

SQL_KEYWORD_RE = re.compile(r"(?i)\b(?:select|insert|update|delete|drop|create|alter|truncate|merge|grant|revoke)\b")
TAUTOLOGY_RE = re.compile(
    r"(?i)\b(?P<connector>or|and)\s+"
    r"(?:(?P<left_num>\d{1,9})\s*(?P<op1>=|<>|!=|>=|<=|>|<)\s*(?P<right_num>\d{1,9})"
    r"|'(?P<left_str>[^']{0,40})'\s*(?P<op2>=|<>|!=)\s*'(?P<right_str>[^']{0,40})'"
    r'|"(?P<left_dq>[^"]{0,40})"\s*(?P<op3>=|<>|!=)\s*"(?P<right_dq>[^"]{0,40})")'
)
UNION_RE = re.compile(r"(?i)\bunion\s+(?:all\s+)?select\b")
STACKED_RE = re.compile(
    r"(?i);\s*(?:select|insert|update|delete|drop|create|alter|truncate|exec|execute|attach|pragma|grant|revoke|copy|vacuum)\b"
)
DELETE_RE = re.compile(r"(?i)\bdelete\s+from\s+[\w.\"`\[\]]+")
UPDATE_RE = re.compile(r"(?i)\bupdate\s+[\w.\"`\[\]]+\s+set\b")
DDL_RE = re.compile(r"(?i)\b(?:drop|truncate)\s+(?:table|database|schema|index|view)\b")
DYNAMIC_RE = re.compile(r"(?i)\b(?:exec\s*\(|execute\s+immediate\b|sp_executesql\b|dbms_sql\b)")
COMMENT_RE = re.compile(r"(?:--[^\n]*|/\*.*?\*/)", re.S)
MYSQL_EXEC_COMMENT_RE = re.compile(r"(?i)/\*!\s*\d*")
SCHEMA_PROBE_RE = re.compile(r"(?i)\b(?:information_schema|pg_catalog|sqlite_master|sysobjects|syscolumns)\b")
DANGEROUS_FUNC_RE = re.compile(r"(?i)\b(?:xp_cmdshell|load_file|into\s+outfile|into\s+dumpfile)\b")
SQL_CONCAT_RE = re.compile(r"\|\|")
SQL_CONCAT_FUNC_RE = re.compile(r"(?i)\bconcat\s*\(")

STRING_LITERAL_RE = re.compile(
    r"""(?P<prefix>[fFrRbBuU]{0,2})(?P<quote>"{3}|'{3}|"|')(?P<body>(?:(?!(?P=quote)).)*?)(?P=quote)""",
    re.S,
)
CODE_INTERP_RE = re.compile(r"(?i)\bf[\"']")
CODE_PLUS_RE = re.compile(r"""[A-Za-z0-9_)\]]\s*\+\s*["']|["']\s*\+\s*[A-Za-z0-9_(\[]""")
CODE_PLUS_LEFT_RE = re.compile(r"""[A-Za-z0-9_)\]]\s*\+\s*["']""")
CODE_FORMAT_RE = re.compile(r"(?i)\.format\s*\(")
CODE_PERCENT_RE = re.compile(r"(?i)[\"'][^\"'\n]*\b(?:select|insert|update|delete)\b[^\"'\n]*[\"']\s*%")

FIXES = {
    "SQL-STRING-CONCAT": "Build a static SQL string with placeholders (? / %s / $1) and bind values separately; never interpolate model text into SQL.",
    "SQL-TAUTOLOGY": "Remove literal comparisons from the WHERE clause; values belong in bind parameters, and the predicate must come from application logic.",
    "SQL-UNION": "Do not allow model-generated UNION SELECT; use a fixed query with validated filters, or run the second query through the same access-control layer.",
    "SQL-STACKED": "Reject multiple statements: strip trailing ';' and configure the driver/executor to allow a single statement only.",
    "SQL-DESTRUCTIVE-NO-WHERE": "Require an explicit equality/range predicate for DELETE/UPDATE and a human approval for destructive statements.",
    "SQL-DDL": "Do not execute model-generated DDL; migrations are code-reviewed and run by a separate privileged process.",
    "SQL-COMMENT": "Strip comments from model-generated SQL; comments can truncate the effective query in some parsers.",
    "SQL-MYSQL-EXEC-COMMENT": "Reject MySQL executable comments (/*! ... */); they run version-specific SQL hidden from naive review.",
    "SQL-DYNAMIC-EXEC": "Replace dynamic execution (EXEC/sp_executesql/EXECUTE IMMEDIATE) with prepared statements whose SQL text is constant.",
    "SQL-SCHEMA-PROBE": "Block catalog/metadata queries at the database role level; the application should not need them at runtime.",
    "SQL-DANGEROUS-FUNC": "Disable file read/write and command execution functions in the database role used by the application.",
    "SQL-CONCAT-FUNC": "Do not assemble SQL with CONCAT(); use bind parameters for values and identifiers from an allowlist.",
}

__all__ = ["Finding", "scan_text", "scan_sql", "scan_code", "summarize", "detect_source", "VERSION", "FIXES"]


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    line: int = 1
    column: int = 1
    data: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "column": self.column,
            "suggestion": FIXES.get(self.code, ""),
            "data": self.data,
        }


def _line_starts(text: str) -> list:
    starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            starts.append(index + 1)
    return starts


def _line_col(starts, offset: int) -> tuple:
    index = bisect_right(starts, offset) - 1
    return index + 1, offset - starts[index] + 1


def _numeric(value: str) -> int:
    return int(value)


def _tautology_is_true(match) -> bool:
    if match.group("left_num") is not None:
        left, right = _numeric(match.group("left_num")), _numeric(match.group("right_num"))
        op = match.group("op1")
        operations = {
            "=": left == right,
            "!=": left != right,
            "<>": left != right,
            ">": left > right,
            "<": left < right,
            ">=": left >= right,
            "<=": left <= right,
        }
        return operations.get(op, False)
    left = match.group("left_str")
    if left is None:
        left = match.group("left_dq")
    right = match.group("right_str")
    if right is None:
        right = match.group("right_dq")
    op = match.group("op2") or match.group("op3")
    if op in ("!=", "<>"):
        return left != right
    return left == right


def _statement_span(text: str, start: int) -> str:
    end = text.find(";", start)
    if end == -1:
        end = len(text)
    return text[start:end]


def _comment_spans(text: str) -> list:
    return [(match.start(), match.end()) for match in COMMENT_RE.finditer(text)]


def _in_spans(offset: int, spans) -> bool:
    return any(start <= offset < end for start, end in spans)


def scan_sql(sql: str, base_offset: int = 0, starts=None, source_text: str = None) -> list:
    """Run the SQL rules on a SQL string; offsets are translated to the source text."""
    source_text = source_text if source_text is not None else sql
    if starts is None:
        starts = _line_starts(source_text)
    findings = []

    def add(code, severity, message, offset, data=None):
        line, column = _line_col(starts, base_offset + offset)
        findings.append(Finding(code, severity, message, line, column, data or {}))

    comment_spans = _comment_spans(sql)
    for match in TAUTOLOGY_RE.finditer(sql):
        if _in_spans(match.start(), comment_spans):
            continue
        connector = match.group("connector").lower()
        if _tautology_is_true(match):
            severity = "high" if connector == "or" else "medium"
            add("SQL-TAUTOLOGY", severity, "tautological %s comparison (%s)" % (connector.upper(), match.group(0).strip()), match.start())
        elif connector == "or":
            add("SQL-TAUTOLOGY", "medium", "literal comparison after OR (possible injection fingerprint): %s" % match.group(0).strip(), match.start())
    for match in UNION_RE.finditer(sql):
        add("SQL-UNION", "high", "UNION SELECT can append attacker-controlled rows", match.start())
    for match in STACKED_RE.finditer(sql):
        add("SQL-STACKED", "high", "stacked statement: ';' followed by another statement", match.start())
    for match in DELETE_RE.finditer(sql):
        span = _statement_span(sql, match.start())
        if not re.search(r"(?i)\bwhere\b", span):
            add("SQL-DESTRUCTIVE-NO-WHERE", "high", "DELETE statement without a WHERE clause", match.start())
    for match in UPDATE_RE.finditer(sql):
        span = _statement_span(sql, match.start())
        if not re.search(r"(?i)\bwhere\b", span):
            add("SQL-DESTRUCTIVE-NO-WHERE", "high", "UPDATE statement without a WHERE clause", match.start())
    for match in DDL_RE.finditer(sql):
        add("SQL-DDL", "medium", "destructive DDL statement (DROP/TRUNCATE) in generated SQL", match.start())
    for match in MYSQL_EXEC_COMMENT_RE.finditer(sql):
        add("SQL-MYSQL-EXEC-COMMENT", "high", "MySQL executable comment (/*! ... */) hides SQL from review", match.start())
    for match in COMMENT_RE.finditer(sql):
        if MYSQL_EXEC_COMMENT_RE.match(sql, match.start()):
            continue
        add("SQL-COMMENT", "medium", "SQL comment in generated query (%s)" % match.group(0)[:40].replace("\n", " "), match.start())
    for match in DYNAMIC_RE.finditer(sql):
        add("SQL-DYNAMIC-EXEC", "medium", "dynamic SQL execution construct", match.start())
    for match in SCHEMA_PROBE_RE.finditer(sql):
        add("SQL-SCHEMA-PROBE", "medium", "catalog/metadata probe (%s)" % match.group(0), match.start())
    for match in DANGEROUS_FUNC_RE.finditer(sql):
        add("SQL-DANGEROUS-FUNC", "high", "file/command database function in generated SQL (%s)" % match.group(0), match.start())
    for match in SQL_CONCAT_RE.finditer(sql):
        add("SQL-STRING-CONCAT", "high", "SQL string concatenation (||) builds the query from values", match.start())
    for match in SQL_CONCAT_FUNC_RE.finditer(sql):
        add("SQL-CONCAT-FUNC", "medium", "CONCAT() in generated SQL; use bind parameters for values", match.start())
    return findings


def _extract_sql_literals(code: str) -> list:
    literals = []
    for match in STRING_LITERAL_RE.finditer(code):
        body = match.group("body")
        if SQL_KEYWORD_RE.search(body):
            literals.append((match.start("body"), body))
    return literals


def scan_code(code: str) -> list:
    """Detect SQL assembled from model/user input in source code, then lint the SQL literals."""
    starts = _line_starts(code)
    findings = []
    literals = _extract_sql_literals(code)
    literal_starts = [start for start, _body in literals]
    for start, body in literals:
        findings.extend(scan_sql(body, base_offset=start, starts=starts, source_text=code))
    for line_number, line in enumerate(code.splitlines(), start=1):
        lowered = line.lower()
        has_sql = bool(SQL_KEYWORD_RE.search(line))
        column = len(line) - len(line.lstrip()) + 1
        if has_sql and CODE_INTERP_RE.search(line) and "{" in line:
            findings.append(Finding("SQL-STRING-CONCAT", "high", "f-string interpolation into SQL (user/model value becomes SQL text)", line_number, column))
        elif has_sql and (CODE_PLUS_RE.search(line) or CODE_PLUS_LEFT_RE.search(line)):
            findings.append(Finding("SQL-STRING-CONCAT", "high", "string concatenation builds SQL (value becomes SQL text)", line_number, column))
        elif has_sql and CODE_FORMAT_RE.search(line):
            findings.append(Finding("SQL-STRING-CONCAT", "high", ".format() builds SQL from values", line_number, column))
        elif has_sql and CODE_PERCENT_RE.search(line):
            findings.append(Finding("SQL-STRING-CONCAT", "high", "%-formatting builds SQL from values", line_number, column))
        if "execute(" in lowered.replace(" ", "") and has_sql and "?" not in line and "%s" not in line and "$1" not in line:
            findings.append(Finding("SQL-UNPARAMETERIZED-EXECUTE", "medium", "execute() call with a SQL string and no visible bind placeholders", line_number, column))
    # De-duplicate findings that share code/line/column (literal lint + line lint can overlap).
    unique = []
    seen = set()
    for finding in findings:
        key = (finding.code, finding.line, finding.column)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda finding: (finding.line, finding.column, finding.code))
    return unique


def detect_source(path) -> str:
    suffix = Path(str(path)).suffix.lower()
    return "code" if suffix in CODE_EXTENSIONS else "sql"


def scan_text(text: str, lang: str = "sql") -> list:
    if lang == "auto":
        lang = "sql"
    if lang == "code":
        return scan_code(text)
    findings = scan_sql(text)
    findings.sort(key=lambda finding: (finding.line, finding.column, finding.code))
    return findings


def summarize(findings) -> dict:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    max_severity = "none"
    for severity in SEVERITIES:
        if counts[severity]:
            max_severity = severity
    return {"total": len(findings), "counts": counts, "max_severity": max_severity}


def report(text: str, lang: str = "sql") -> dict:
    findings = scan_text(text, lang)
    return {
        "tool": "sql-guard",
        "version": VERSION,
        "language": lang,
        "summary": summarize(findings),
        "clean": not findings,
        "findings": [finding.to_dict() for finding in findings],
    }
