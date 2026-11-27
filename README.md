# llm-sql-injection-guard

[![CI](https://github.com/Qin-z-x/llm-sql-injection-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Qin-z-x/llm-sql-injection-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![stdlib-only core](https://img.shields.io/badge/core-stdlib%20only-brightgreen.svg)](scripts/check_core_deps.py)

**Lint model-generated SQL before it reaches a database.** An LLM that writes SQL
can be steered into tautologies (`OR 1=1`), `UNION SELECT` data exfiltration,
stacked statements, destructive statements without `WHERE`, or comment
obfuscation — and code that interpolates model output into SQL is plain CWE-89.
This linter works on both raw SQL and source code that builds SQL, and every
finding carries a parameterised-rewrite suggestion.

```console
$ python -m sqlguard scan examples/vulnerable_query.sql
sql-guard 0.1.0  scan  examples/vulnerable_query.sql  (sql, 17 lines, 444 chars)
MEDIUM SQL-COMMENT                line 1  col 1    SQL comment in generated query (-- Model-generated query: find a custome)
HIGH   SQL-TAUTOLOGY              line 4  col 31   tautological OR comparison (OR 1=1)
HIGH   SQL-UNION                  line 6  col 1    UNION SELECT can append attacker-controlled rows
HIGH   SQL-STACKED                line 6  col 53   stacked statement: ';' followed by another statement
MEDIUM SQL-COMMENT                line 8  col 58   SQL comment in generated query (-- attacker comment)
HIGH   SQL-STACKED                line 9  col 1    stacked statement: ';' followed by another statement
HIGH   SQL-STACKED                line 13 col 49   stacked statement: ';' followed by another statement
HIGH   SQL-STRING-CONCAT          line 15 col 38   SQL string concatenation (||) builds the query from values
HIGH   SQL-STACKED                line 15 col 52   stacked statement: ';' followed by another statement
HIGH   SQL-DANGEROUS-FUNC         line 17 col 8    file/command database function in generated SQL (load_file)
summary: 10 finding(s): 8 high, 2 medium, 0 low
```

Model-generated *code* is scanned too: f-strings, `+`, `%` and `.format()` that
put values into SQL are reported as `SQL-STRING-CONCAT`:

```console
$ python -m sqlguard scan examples/vulnerable_model_code.py
...
HIGH   SQL-STRING-CONCAT          line 7  col 5   f-string interpolation into SQL (user/model value becomes SQL text)
HIGH   SQL-STRING-CONCAT          line 8  col 5   string concatenation builds SQL (value becomes SQL text)
...
```

The parameterised example is clean at the strictest gate:

```console
$ python -m sqlguard scan examples/safe_query.sql --fail-on low
PASS: no finding at or above severity 'low'
```

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `SQL-TAUTOLOGY` | high / medium | `OR 1=1`, `OR 'a'='a'`, `OR 2>1` (literal comparison that is always true); `AND 1=1` medium |
| `SQL-UNION` | high | `UNION [ALL] SELECT` |
| `SQL-STACKED` | high | `;` followed by another statement keyword |
| `SQL-DESTRUCTIVE-NO-WHERE` | high | `DELETE`/`UPDATE` without a `WHERE` clause |
| `SQL-DDL` | medium | `DROP`/`TRUNCATE` in generated SQL |
| `SQL-COMMENT` | medium | `--` / `/* */` comments in generated SQL |
| `SQL-MYSQL-EXEC-COMMENT` | high | MySQL `/*! ... */` executable comments |
| `SQL-DYNAMIC-EXEC` | medium | `EXEC(`, `EXECUTE IMMEDIATE`, `sp_executesql`, `DBMS_SQL` |
| `SQL-SCHEMA-PROBE` | medium | `information_schema`, `pg_catalog`, `sqlite_master`, `sysobjects` |
| `SQL-DANGEROUS-FUNC` | high | `xp_cmdshell`, `load_file`, `INTO OUTFILE/DUMPFILE` |
| `SQL-STRING-CONCAT` | high | `||` in SQL; f-strings, `+`, `%`, `.format()` in code |
| `SQL-CONCAT-FUNC` | medium | `CONCAT()` in generated SQL |
| `SQL-UNPARAMETERIZED-EXECUTE` | medium | `execute()` with SQL and no bind placeholders |

## Install

```bash
git clone https://github.com/Qin-z-x/llm-sql-injection-guard.git
cd llm-sql-injection-guard
python -m pip install -e .        # optional: installs the sql-guard CLI
```

No runtime dependencies. Python 3.10+.

## CLI

```text
python -m sqlguard scan   <file|-> [--json] [--lang {auto,sql,code}] [--fail-on {low,medium,high}]
python -m sqlguard report <file|-> [--json] [--lang {auto,sql,code}]
```

Exit codes: `0` success / gate not reached, `1` `--fail-on` threshold reached,
`2` usage error, missing file or invalid UTF-8.

Use it as a pre-execution gate in an agent that runs generated SQL:

```bash
python -m sqlguard scan generated.sql --fail-on high || refuse_to_execute
```

Use it in CI over checked-in query templates and generated code:

```bash
python -m sqlguard scan queries/*.sql --fail-on high
python -m sqlguard scan src/**/*.py --fail-on high
```

`scan` takes one path at a time; loop in your shell or call the library:

```python
from sqlguard import report, scan_text

findings = scan_text(sql, "sql")
if any(f.severity == "high" for f in findings):
    raise RuntimeError("generated SQL rejected")
```

## Parameterised rewrite

Every finding includes a concrete suggestion (`to_dict()["suggestion"]`), for
example:

> Build a static SQL string with placeholders (? / %s / $1) and bind values
> separately; never interpolate model text into SQL.

The linter cannot rewrite SQL for you; the fix is architectural: fixed SQL text,
bound values, single-statement execution and a least-privilege database role.

## Tests and CI

```bash
python scripts/check_core_deps.py            # stdlib-only core check
python -m unittest discover -s tests -t .    # 41 tests
python scripts/capture_evidence.py           # regenerate docs/EVIDENCE.md + captures
```

CI (`.github/workflows/ci.yml`) runs on GitHub Actions for Python 3.10 and 3.12:
stdlib-only check, unit tests, a JSON smoke test, safe-query and safe-code gates,
code-mode detection and both expected outcomes of the `--fail-on high` gate.

## Honest scope and limits

* A **static linter**, not a SQL parser and not a WAF. Dialect-specific syntax,
  CTEs, stored procedures and SQL assembled across many statements can evade or
  confuse the rules.
* Some flagged constructs are legitimate: reporting queries use `UNION`,
  migrations use `DROP`, and `DELETE ... WHERE` is normal. The tool reports them
  for review; severity reflects how often the construct is an injection artifact.
* Code-mode extraction uses string-literal heuristics; SQL built by a template
  engine or across variables may be missed.
* It does not disclose a new vulnerability and does not claim a new CVE; SQL
  injection (CWE-89) is public prior art.
* The real fix is parameterised queries + an executor that allows one statement +
  a database role that cannot `DROP`/`TRUNCATE` or read files.

## Suggested GitHub topics

`security`, `llm`, `sql-injection`, `sql`, `linter`, `static-analysis`, `python`,
`cli`, `ai-safety`, `parameterized-queries`

## 中文简介

**llm-sql-injection-guard**（CLI 名 `sql-guard`）用于在模型生成的 SQL 真正执行前做静态检查：
字符串拼接/插值（SQL 里的 `||`，代码里的 f-string、`+`、`%`、`.format()`）、恒真条件
（`OR 1=1`、`'a'='a'`、`2>1`）、`UNION SELECT`、堆叠语句、没有 `WHERE` 的 `DELETE`/`UPDATE`、
`DROP`/`TRUNCATE`、注释混淆（`--`、`/* */`、MySQL `/*!`）、动态执行以及目录/文件读取探测
（`information_schema`、`xp_cmdshell`、`INTO OUTFILE`）。每条发现都带**参数化改写建议**。

核心库**仅使用 Python 标准库**，提供 `scan` / `report` 两个 CLI 子命令，支持 `--json`、
`--lang {auto,sql,code}` 与 `--fail-on` CI 门禁（发现高危返回退出码 1）。本项目是静态
linter，不是 SQL 解析器也不是 WAF，不声称发现新漏洞或新 CVE；真正的修复是参数化查询 +
单语句执行 + 最小权限数据库账号。

## 视频演示

B站：https://www.bilibili.com/video/BV1BE1pztEME（64 秒）

视频使用本仓库自带的合成/无害样例与真实命令输出；本项目是启发式检测工具，边界见上文说明。

## License

MIT -- see [LICENSE](LICENSE). Prior art acknowledged: CWE-89, OWASP SQL Injection
Prevention Cheat Sheet, and the public literature on LLM-generated code security.

## 系列：LLM 安全防护工具

本项目是「LLM 安全 7 件套」之一：[llm-markdown-xss-guard](https://github.com/Qin-Z-x/llm-markdown-xss-guard)（模型输出 XSS 净化）、[tool-call-arg-guard](https://github.com/Qin-Z-x/tool-call-arg-guard)（工具调用参数注入校验）、[model-pii-redactor](https://github.com/Qin-Z-x/model-pii-redactor)（模型输出 PII/密钥脱敏）、[rag-poison-guard](https://github.com/Qin-Z-x/rag-poison-guard)（RAG 语料投毒扫描）、[ai-agent-permission-guard](https://github.com/Qin-Z-x/ai-agent-permission-guard)（Agent 工具权限审计）、[llm-file-path-guard](https://github.com/Qin-Z-x/llm-file-path-guard)（生成代码路径穿越扫描）

- GitHub 主页（全部 14 个项目）：https://github.com/Qin-Z-x
- B站演示合集（7 工具 4 分钟）：https://www.bilibili.com/video/BV1jH1pz4ED7

- 7 件套在线索引：https://github.com/Qin-Z-x/llm-security-toolkit （页面：https://qin-z-x.github.io/llm-security-toolkit/）
