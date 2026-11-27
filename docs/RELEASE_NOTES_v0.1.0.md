## llm-sql-injection-guard v0.1.0

Lint SQL that a model generated (or code that builds SQL from model output) before
it reaches a database. Stdlib-only Python.

### Included

- `python -m sqlguard scan|report` with `--json`, `--fail-on` and `--lang`
  (`sql`/`code`/`auto`; exit codes 0/1/2).
- Rules: string concatenation/interpolation (SQL `||`, f-strings, `+`,
  `%`/`.format()`), tautologies (`OR 1=1`, `'a'='a'`, `2>1`), `UNION SELECT`,
  stacked queries, `DELETE`/`UPDATE` without `WHERE`, `DROP`/`TRUNCATE`,
  comment obfuscation (`--`, `/* */`, MySQL `/*!`), dynamic execution and
  catalog/file-read probes (`information_schema`, `xp_cmdshell`, `INTO OUTFILE`).
- Every finding carries a parameterised-rewrite suggestion.
- 41 unit tests, GitHub Actions CI on Python 3.10/3.12, captured evidence.

### Honest notes

- This is a static linter, not a SQL parser and not a WAF. It does not disclose a
  new vulnerability and does not claim a new CVE; SQL injection (CWE-89) is public
  prior art and the real fix is parameterised queries.
- Heuristics can miss obfuscated SQL and can flag legitimate reporting queries
  that use UNION or comments; use `report` mode and tune.
