# sqlsafe

**Python SQL Injection Pattern Detector** — Zero-dependency AST-based static analysis that finds SQL injection vulnerabilities in Python code. Covers raw DB-API, Django ORM, SQLAlchemy, and subprocess SQL clients.

## Why?

SQL injection remains the #1 web vulnerability (OWASP Top 10). Existing tools have minimal coverage:
- **Bandit**: 1 rule (B608) — just string formatting in SQL
- **py-find-injection**: Unmaintained, limited patterns
- **Semgrep**: Requires config, not Python-native

**sqlsafe** provides **15 dedicated rules** covering f-strings, `.format()`, `%` formatting, concatenation, Django `.raw()`/`.extra()`, SQLAlchemy `text()`, dynamic identifiers, LIKE injection, ORDER BY injection, multi-statement queries, and subprocess SQL clients — all in a single zero-dependency file.

## Installation

```bash
# Just download it (zero dependencies, Python 3.9+)
curl -O https://raw.githubusercontent.com/kriskimmerle/sqlsafe/main/sqlsafe.py
chmod +x sqlsafe.py

# Or clone
git clone https://github.com/kriskimmerle/sqlsafe.git
```

## Quick Start

```bash
# Audit a file
python sqlsafe.py views.py

# Audit a project
python sqlsafe.py src/

# CI mode (exit 1 if score < 80)
python sqlsafe.py --check --min-score 80 .

# JSON output
python sqlsafe.py --json .

# Only errors
python sqlsafe.py --severity error .

# Pipe from stdin
cat app.py | python sqlsafe.py -
```

## Rules (15)

### Errors (direct injection vectors)

| Rule | Name | Description |
|------|------|-------------|
| SQL001 | fstring-in-sql | f-string used in SQL query execution |
| SQL002 | format-in-sql | `.format()` used in SQL query construction |
| SQL003 | percent-format-in-sql | `%` string formatting in SQL query |
| SQL004 | concat-in-sql | String concatenation in SQL query |
| SQL005 | formatted-sql-variable | Variable with formatted SQL passed to `execute()` |
| SQL006 | django-raw-formatted | Django `.raw()` with string formatting |
| SQL008 | sqlalchemy-text-formatted | SQLAlchemy `text()` with string formatting |
| SQL015 | subprocess-sql-client | SQL client called via subprocess with formatted args |

### Warnings (risky patterns)

| Rule | Name | Description |
|------|------|-------------|
| SQL007 | django-extra-usage | Django `.extra()` — deprecated and injection-prone |
| SQL009 | dynamic-identifier | Dynamic table/column name (can't be parameterized) |
| SQL010 | like-injection | LIKE pattern with unescaped user input |
| SQL011 | dynamic-order-by | Dynamic ORDER BY (can't be parameterized) |
| SQL013 | multi-statement-query | Multiple SQL statements in single query |
| SQL014 | exec-in-sql | EXEC/EXECUTE in SQL (stored procedure injection risk) |

### Info

| Rule | Name | Description |
|------|------|-------------|
| SQL012 | sql-comment-injection | SQL comment syntax (`--`) in query |

## Example Output

```
$ python sqlsafe.py examples/vulnerable.py --verbose

    ERROR  SQL001  vulnerable.py:13  f-string used in SQL query — direct injection vector
           cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    ERROR  SQL002  vulnerable.py:16  .format() used in SQL query — direct injection vector
           cursor.execute("SELECT * FROM users WHERE name = '{}'".format(user_id))
    ERROR  SQL005  vulnerable.py:26  Variable containing formatted SQL passed to execute()
           Variable 'query' contains fstring-formatted SQL (assigned at line 25)
    ERROR  SQL006  vulnerable.py:50  Django .raw() with string formatting
           User.objects.raw(f"SELECT * FROM auth_user WHERE username = '{user_input}'")
  WARNING  SQL009  vulnerable.py:29  Dynamic table/column name in SQL
           Dynamic table/column name via format placeholder
    ERROR  SQL015  vulnerable.py:72  SQL client called via subprocess with formatted arguments
           SQL client 'mysql' called with fstring-formatted argument

────────────────────────────────────────────────────────────
  Grade: F  Score: 0/100  (1 files scanned)
  14 errors, 5 warnings
────────────────────────────────────────────────────────────

  Fix suggestions:
  SQL001: Use parameterized query: cursor.execute("SELECT * FROM t WHERE id = %s", (user_id,))
  SQL006: Use: Model.objects.raw("SELECT * FROM t WHERE id = %s", [user_id])
  SQL009: Validate against an allowlist: if table_name in ALLOWED_TABLES: ...
  ...
```

## Frameworks Supported

- **Raw DB-API**: `cursor.execute()`, `cursor.executemany()`, `cursor.executescript()`
- **Django ORM**: `.raw()`, `.extra()`, `RawSQL()`
- **SQLAlchemy**: `text()`, `session.execute()`
- **psycopg2**: `cursor.execute()`, `cursor.mogrify()`
- **Subprocess**: `mysql`, `psql`, `sqlite3`, `sqlcmd`, `sqlplus`, `bq` via `subprocess.run()`, `os.system()`

## Variable Tracking

sqlsafe tracks SQL string assignments across your code:

```python
# sqlsafe catches this — the variable 'query' is tracked
query = f"SELECT * FROM users WHERE id = {user_id}"  # tracked as formatted SQL
# ...later...
cursor.execute(query)  # SQL005: Variable containing formatted SQL
```

## CI/CD Integration

### GitHub Actions

```yaml
- name: SQL injection check
  run: python sqlsafe.py --check --min-score 90 src/
```

### Pre-commit

```yaml
- repo: local
  hooks:
    - id: sqlsafe
      name: sqlsafe
      entry: python sqlsafe.py --check
      language: python
      types: [python]
```

## Options

```
-h, --help              Show help
-v, --version           Show version
--check                 Exit 1 if score below threshold (CI mode)
--min-score N           Minimum score for --check (default: 80)
--json                  Output as JSON
--severity LEVEL        Minimum severity: error, warning, info
--ignore RULES          Comma-separated rules to ignore
--verbose               Show fix suggestions
--no-color              Disable colored output
--list-rules            List all rules
```

## Requirements

- Python 3.9+
- Zero dependencies (uses only `ast`, `json`, `os`, `re`, `sys` from stdlib)

## License

MIT
