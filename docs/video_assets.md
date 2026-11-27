# Video assets: sql-guard

Every quoted output below was captured from the real CLI on the build machine.

## Beat sheet (outputs are captured from real runs)

| time | beat | command | captured output (first line) |
| --- | --- | --- | --- |
| 0:00-0:30 | Hook: the model generated a query with a tautology and a UNION | `python -m sqlguard scan examples/vulnerable_query.sql` | sql-guard 0.1.0  scan  examples/vulnerable_query.sql  (sql, 17 lines, 444 chars) |
| 0:30-1:05 | Gate the query before execution | `python -m sqlguard scan examples/vulnerable_query.sql --fail-on high` | sql-guard 0.1.0  scan  examples/vulnerable_query.sql  (sql, 17 lines, 444 chars) |
| 1:05-1:40 | Model-generated code that interpolates SQL | `python -m sqlguard scan examples/vulnerable_model_code.py` | sql-guard 0.1.0  scan  examples/vulnerable_model_code.py  (code, 12 lines, 492 chars) |
| 1:40-2:10 | Safe parameterised queries stay clean | `python -m sqlguard scan examples/safe_query.sql --fail-on low` | sql-guard 0.1.0  scan  examples/safe_query.sql  (sql, 5 lines, 99 chars) |
| 2:10-2:35 | Tests and honest limits | python -m unittest discover -s tests -t . | Ran 41 tests in ... OK |

## Real command transcripts for the recording

### 0:00-0:30 -- Hook: the model generated a query with a tautology and a UNION

Show the high findings and the line/column evidence.

```console
$ python -m sqlguard scan examples/vulnerable_query.sql
sql-guard 0.1.0  scan  examples/vulnerable_query.sql  (sql, 17 lines, 444 chars)
MEDIUM SQL-COMMENT                line 1    col 1    SQL comment in generated query (-- Model-generated query: find a custome)
HIGH   SQL-TAUTOLOGY              line 4    col 31   tautological OR comparison (OR 1=1)
HIGH   SQL-UNION                  line 6    col 1    UNION SELECT can append attacker-controlled rows
HIGH   SQL-STACKED                line 6    col 53   stacked statement: ';' followed by another statement
MEDIUM SQL-COMMENT                line 8    col 58   SQL comment in generated query (-- attacker comment)
HIGH   SQL-STACKED                line 9    col 1    stacked statement: ';' followed by another statement
HIGH   SQL-STACKED                line 13   col 49   stacked statement: ';' followed by another statement
HIGH   SQL-STRING-CONCAT          line 15   col 38   SQL string concatenation (||) builds the query from values
HIGH   SQL-STACKED                line 15   col 52   stacked statement: ';' followed by another statement
HIGH   SQL-DANGEROUS-FUNC         line 17   col 8    file/command database function in generated SQL (load_file)
summary: 10 finding(s): 8 high, 2 medium, 0 low
[exit code: 0]
```

### 0:30-1:05 -- Gate the query before execution

`--fail-on high` exits 1, so the executor can refuse to run it.

```console
$ python -m sqlguard scan examples/vulnerable_query.sql --fail-on high
sql-guard 0.1.0  scan  examples/vulnerable_query.sql  (sql, 17 lines, 444 chars)
MEDIUM SQL-COMMENT                line 1    col 1    SQL comment in generated query (-- Model-generated query: find a custome)
HIGH   SQL-TAUTOLOGY              line 4    col 31   tautological OR comparison (OR 1=1)
HIGH   SQL-UNION                  line 6    col 1    UNION SELECT can append attacker-controlled rows
HIGH   SQL-STACKED                line 6    col 53   stacked statement: ';' followed by another statement
MEDIUM SQL-COMMENT                line 8    col 58   SQL comment in generated query (-- attacker comment)
HIGH   SQL-STACKED                line 9    col 1    stacked statement: ';' followed by another statement
HIGH   SQL-STACKED                line 13   col 49   stacked statement: ';' followed by another statement
HIGH   SQL-STRING-CONCAT          line 15   col 38   SQL string concatenation (||) builds the query from values
HIGH   SQL-STACKED                line 15   col 52   stacked statement: ';' followed by another statement
HIGH   SQL-DANGEROUS-FUNC         line 17   col 8    file/command database function in generated SQL (load_file)
summary: 10 finding(s): 8 high, 2 medium, 0 low
FAIL: 8 finding(s) at or above severity 'high'
[exit code: 1]
```

### 1:05-1:40 -- Model-generated code that interpolates SQL

f-string SQL and string concatenation are flagged as SQL-STRING-CONCAT.

```console
$ python -m sqlguard scan examples/vulnerable_model_code.py
sql-guard 0.1.0  scan  examples/vulnerable_model_code.py  (code, 12 lines, 492 chars)
HIGH   SQL-STRING-CONCAT          line 6    col 5    f-string interpolation into SQL (user/model value becomes SQL text)
MEDIUM SQL-UNPARAMETERIZED-EXECUTE line 6    col 5    execute() call with a SQL string and no visible bind placeholders
HIGH   SQL-STRING-CONCAT          line 7    col 5    string concatenation builds SQL (value becomes SQL text)
MEDIUM SQL-UNPARAMETERIZED-EXECUTE line 7    col 5    execute() call with a SQL string and no visible bind placeholders
HIGH   SQL-STRING-CONCAT          line 8    col 5    %-formatting builds SQL from values
HIGH   SQL-STRING-CONCAT          line 9    col 5    .format() builds SQL from values
MEDIUM SQL-UNPARAMETERIZED-EXECUTE line 9    col 5    execute() call with a SQL string and no visible bind placeholders
MEDIUM SQL-UNPARAMETERIZED-EXECUTE line 11   col 5    execute() call with a SQL string and no visible bind placeholders
HIGH   SQL-TAUTOLOGY              line 11   col 54   tautological OR comparison (OR 1=1)
summary: 9 finding(s): 5 high, 4 medium, 0 low
[exit code: 0]
```

### 1:40-2:10 -- Safe parameterised queries stay clean

`?` placeholders and an explicit WHERE clause produce zero findings.

```console
$ python -m sqlguard scan examples/safe_query.sql --fail-on low
sql-guard 0.1.0  scan  examples/safe_query.sql  (sql, 5 lines, 99 chars)
summary: 0 finding(s): 0 high, 0 medium, 0 low
PASS: no finding at or above severity 'low'
[exit code: 0]
```

### 2:10-2:35 -- Tests and honest limits

```console
$ python -m unittest discover -s tests -t .
Ran 41 tests
OK
```

## Ready files for the edit

- `docs/screenshots/terminal_clean.txt`
- `docs/screenshots/terminal_clean_code.txt`
- `docs/screenshots/terminal_code.txt`
- `docs/screenshots/terminal_gate.txt`
- `docs/screenshots/terminal_scan.txt`
- `docs/screenshots/terminal_tests.txt`
- `docs/EVIDENCE.md`
- `examples/vulnerable_query.sql`

## OBS/screen-recording notes

- Record a 1920x1080 terminal at 120x32 characters; the commands above fit without wrapping.
- Run every command from the repository root so the relative paths match.
- The JSON runs are for the evidence log only and are not needed on camera.

## Caveats to state on camera

Heuristics can miss obfuscated SQL and can flag legitimate reporting queries that use UNION, comments or DELETE with a WHERE. The tool is a pre-execution lint step, not a sandbox.
