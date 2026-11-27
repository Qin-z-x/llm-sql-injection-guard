"""Command line interface for sql-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import SEVERITY_RANK, VERSION, detect_source, report, scan_text, summarize

TOOL = "sql-guard"


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def _print_json(payload) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=True))


def _print_findings(path: str, text: str, findings, language: str) -> dict:
    summary = summarize(findings)
    print("%s %s  scan  %s  (%s, %d lines, %d chars)" % (TOOL, VERSION, path, language, len(text.splitlines()), len(text)))
    for finding in findings:
        print("%-6s %-26s line %-4d col %-4d %s" % (finding.severity.upper(), finding.code, finding.line, finding.column, finding.message))
    print(
        "summary: %d finding(s): %d high, %d medium, %d low"
        % (summary["total"], summary["counts"]["high"], summary["counts"]["medium"], summary["counts"]["low"])
    )
    return summary


def _gate(findings, fail_on: str) -> int:
    if not fail_on:
        return 0
    threshold = SEVERITY_RANK[fail_on]
    count = sum(1 for finding in findings if SEVERITY_RANK[finding.severity] >= threshold)
    if count:
        print("FAIL: %d finding(s) at or above severity %r" % (count, fail_on), file=sys.stderr)
        return 1
    print("PASS: no finding at or above severity %r" % fail_on)
    return 0


def _language(args, path: str) -> str:
    return args.lang if args.lang != "auto" else detect_source(path)


def _cmd_scan(args) -> int:
    text = _read_text(args.path)
    language = _language(args, args.path)
    findings = scan_text(text, language)
    if args.json:
        payload = report(text, language)
        payload["path"] = args.path
        _print_json(payload)
    else:
        _print_findings(args.path, text, findings, language)
    return _gate(findings, args.fail_on)


def _cmd_report(args) -> int:
    text = _read_text(args.path)
    language = _language(args, args.path)
    payload = report(text, language)
    payload["path"] = args.path
    if args.json:
        _print_json(payload)
        return 0
    _print_findings(args.path, text, scan_text(text, language), language)
    suggestions = []
    for finding in payload["findings"]:
        if finding["suggestion"] and finding["suggestion"] not in suggestions:
            suggestions.append(finding["suggestion"])
    if suggestions:
        print("parameterised rewrite suggestions:")
        for suggestion in suggestions:
            print("  - " + suggestion)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL,
        description="Lint model-generated SQL (or code that builds SQL) for injection patterns (stdlib-only).",
    )
    parser.add_argument("--version", action="version", version="%s %s" % (TOOL, VERSION))
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, handler, help_text in (
        ("scan", _cmd_scan, "lint SQL or code and print findings"),
        ("report", _cmd_report, "findings plus parameterised-rewrite suggestions"),
    ):
        sub = subparsers.add_parser(name, help=help_text)
        sub.add_argument("path", help=".sql or source-code file, or - for stdin")
        sub.add_argument("--json", action="store_true", help="emit JSON")
        sub.add_argument("--lang", choices=["auto", "sql", "code"], default="auto", help="input language (default: infer from the extension)")
        sub.add_argument("--fail-on", choices=["low", "medium", "high"], help="exit 1 when a finding at or above this severity exists")
        sub.set_defaults(func=handler)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print("error: file not found: %s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    except UnicodeDecodeError as exc:
        print("error: input is not valid UTF-8: %s" % exc, file=sys.stderr)
        return 2
