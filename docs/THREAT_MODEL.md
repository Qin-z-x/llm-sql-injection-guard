# Threat model: SQL injection through model-generated SQL

## Honesty statement

This project is a **defensive static linter** for SQL that a model generated (or
for code that builds SQL from model/user input). It does not disclose a new
vulnerability, does not claim a new CVE, and is not a SQL parser or a WAF. SQL
injection (CWE-89) is long-standing public prior art. Heuristics can miss
obfuscated SQL and can flag legitimate reporting queries; `report` mode exists
so an operator can review before enforcing.

## 1. The threat

An LLM agent that can query a database turns untrusted input into SQL:

```
user: "show my orders"  ->  model generates:
SELECT * FROM orders WHERE customer_name = 'alice' OR 1=1
```

or code does the classic mistake:

```python
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
```

Both give an attacker control of SQL syntax: data exfiltration (`UNION SELECT`),
authentication bypass (tautology), data loss (`DELETE` without `WHERE`), or
second-order damage via stacked statements. The linter is the cheap deterministic
check between generation and execution.

## 2. Rules and severity rationale

| Rule | Severity | Rationale |
| --- | --- | --- |
| `SQL-STRING-CONCAT` | high | the root cause: values become SQL text |
| `SQL-TAUTOLOGY` | high / medium | classic bypass (`OR 1=1`); `AND 1=1` is only a fingerprint |
| `SQL-UNION` | high | direct row exfiltration |
| `SQL-STACKED` | high | arbitrary second statement |
| `SQL-DESTRUCTIVE-NO-WHERE` | high | data loss without a predicate |
| `SQL-DDL` | medium | destructive but often legitimate in migrations |
| `SQL-COMMENT` | medium | truncates/queries confusion; sometimes legitimate |
| `SQL-MYSQL-EXEC-COMMENT` | high | version-gated hidden SQL |
| `SQL-DYNAMIC-EXEC` | medium | dynamic execution class |
| `SQL-SCHEMA-PROBE` | medium | catalog enumeration |
| `SQL-DANGEROUS-FUNC` | high | file read / command execution |
| `SQL-CONCAT-FUNC` | medium | string building in SQL |
| `SQL-UNPARAMETERIZED-EXECUTE` | medium | execute() with no visible binds |

## 3. What this does not claim

* Not a parser: dialects, CTEs and procedural SQL are approximated.
* Not a WAF and not a runtime control; it lints text, it does not block execution.
* Not proof of malice: reporting SQL legitimately uses UNION and comments.
* No new CVE, no disclosure process.

## 4. Limitations, explicitly

* Dynamic SQL assembled across statements/files can be missed.
* Code-mode extraction is heuristic (string literals); template engines and
  variable indirection reduce recall.
* Comments and UNION inside string literals or documentation may produce false
  positives; use `report` mode and tune suppressions in your pipeline.
* Tautology evaluation only covers simple literal comparisons (`1=1`,
  `'a'='a'`, `2>1`), not expressions or functions.
* The tool cannot know whether the caller already parameterises the query
  correctly; it reports patterns.

## 5. The actual mitigation

1. Fixed SQL text with bind placeholders (`?`, `%s`, `$1`); values passed
   separately.
2. Single-statement execution; reject trailing/multiple statements in the driver.
3. Database roles that cannot `DROP`/`TRUNCATE`, read files or run `xp_cmdshell`.
4. Human approval for destructive statements, even when parameterised.
5. Lint generated SQL and generated code in CI; fail the build on high findings.

## 6. Prior art

* MITRE CWE-89 (SQL Injection).
* OWASP SQL Injection Prevention Cheat Sheet.
* Public research on LLM-generated code and agent tool-calling security.
* The long-standing parameterised-query guidance from database vendors.
