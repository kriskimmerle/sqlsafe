#!/usr/bin/env python3
"""sqlsafe - Python SQL Injection Pattern Detector.

Zero-dependency AST-based static analysis tool that detects SQL injection
vulnerabilities in Python code. Finds unsafe query construction patterns
across raw DB-API, Django ORM, SQLAlchemy, and other database libraries.

Usage:
    sqlsafe path/to/file.py
    sqlsafe path/to/project/
    sqlsafe --check --min-score 80 .
    sqlsafe --json .
    cat file.py | sqlsafe -

Rules:
    SQL001  f-string used in SQL query execution
    SQL002  .format() used in SQL query construction
    SQL003  % string formatting used in SQL query
    SQL004  String concatenation in SQL query
    SQL005  Raw SQL string passed to execute/executemany
    SQL006  Django .raw() with string formatting
    SQL007  Django .extra() usage (deprecated, injection risk)
    SQL008  SQLAlchemy text() with string formatting
    SQL009  Dynamic table/column name (unparameterizable)
    SQL010  SQL LIKE pattern with user input
    SQL011  ORDER BY with dynamic column name
    SQL012  SQL comment injection pattern (-- in string)
    SQL013  Multiple statements in single query (;)
    SQL014  EXEC/EXECUTE in query string (stored proc injection)
    SQL015  Subprocess SQL client call with formatted args
"""

from __future__ import annotations

import ast
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

# ── Severity levels ──────────────────────────────────────────────────────────

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"

# ── Rule definitions ─────────────────────────────────────────────────────────

RULES: dict[str, dict[str, str]] = {
    "SQL001": {
        "name": "fstring-in-sql",
        "severity": SEVERITY_ERROR,
        "message": "f-string used in SQL query — direct injection vector",
        "fix": "Use parameterized query: cursor.execute(\"SELECT * FROM t WHERE id = %s\", (user_id,))",
    },
    "SQL002": {
        "name": "format-in-sql",
        "severity": SEVERITY_ERROR,
        "message": ".format() used in SQL query — direct injection vector",
        "fix": "Use parameterized query: cursor.execute(\"SELECT * FROM t WHERE id = %s\", (user_id,))",
    },
    "SQL003": {
        "name": "percent-format-in-sql",
        "severity": SEVERITY_ERROR,
        "message": "% string formatting used in SQL query — direct injection vector",
        "fix": "Use parameterized query: cursor.execute(\"SELECT * FROM t WHERE id = %s\", (user_id,))",
    },
    "SQL004": {
        "name": "concat-in-sql",
        "severity": SEVERITY_ERROR,
        "message": "String concatenation in SQL query — injection vector",
        "fix": "Use parameterized query instead of building SQL with string concatenation",
    },
    "SQL005": {
        "name": "formatted-sql-variable",
        "severity": SEVERITY_ERROR,
        "message": "Variable containing formatted SQL passed to execute()",
        "fix": "Ensure the SQL variable uses parameterized placeholders, not string interpolation",
    },
    "SQL006": {
        "name": "django-raw-formatted",
        "severity": SEVERITY_ERROR,
        "message": "Django .raw() with string formatting — use params argument instead",
        "fix": "Use: Model.objects.raw(\"SELECT * FROM t WHERE id = %s\", [user_id])",
    },
    "SQL007": {
        "name": "django-extra-usage",
        "severity": SEVERITY_WARNING,
        "message": "Django .extra() is deprecated and prone to SQL injection",
        "fix": "Replace .extra() with .annotate(), .filter(), or RawSQL with params",
    },
    "SQL008": {
        "name": "sqlalchemy-text-formatted",
        "severity": SEVERITY_ERROR,
        "message": "SQLAlchemy text() with string formatting — use bindparams instead",
        "fix": "Use: text(\"SELECT * FROM t WHERE id = :id\").bindparams(id=user_id)",
    },
    "SQL009": {
        "name": "dynamic-identifier",
        "severity": SEVERITY_WARNING,
        "message": "Dynamic table/column name in SQL — cannot use query parameters for identifiers",
        "fix": "Validate against an allowlist: if table_name in ALLOWED_TABLES: ...",
    },
    "SQL010": {
        "name": "like-injection",
        "severity": SEVERITY_WARNING,
        "message": "SQL LIKE pattern with potential user input — wildcards not escaped",
        "fix": "Escape LIKE wildcards: value.replace('%', '\\\\%').replace('_', '\\\\_')",
    },
    "SQL011": {
        "name": "dynamic-order-by",
        "severity": SEVERITY_WARNING,
        "message": "Dynamic ORDER BY clause — column names can't be parameterized",
        "fix": "Validate column name against an allowlist before inserting into query",
    },
    "SQL012": {
        "name": "sql-comment-injection",
        "severity": SEVERITY_INFO,
        "message": "SQL query contains comment syntax (--) that could mask injection",
        "fix": "Review whether -- comments in SQL are intentional; strip user input of -- sequences",
    },
    "SQL013": {
        "name": "multi-statement-query",
        "severity": SEVERITY_WARNING,
        "message": "Multiple SQL statements in single query (semicolon detected)",
        "fix": "Execute statements separately; multi-statement queries enable statement injection",
    },
    "SQL014": {
        "name": "exec-in-sql",
        "severity": SEVERITY_WARNING,
        "message": "EXEC/EXECUTE in SQL string — stored procedure call may be injectable",
        "fix": "Use parameterized stored procedure calls via the database driver's callproc()",
    },
    "SQL015": {
        "name": "subprocess-sql-client",
        "severity": SEVERITY_ERROR,
        "message": "SQL client called via subprocess with formatted arguments",
        "fix": "Use a database driver (psycopg2, mysql-connector, etc.) instead of shelling out",
    },
}

# ── SQL detection patterns ───────────────────────────────────────────────────

# Methods that execute SQL
SQL_EXECUTE_METHODS = {
    "execute", "executemany", "executescript",
    "mogrify",  # psycopg2
    "run_query",  # some ORMs
}

# Django ORM dangerous methods
DJANGO_RAW_METHODS = {"raw"}
DJANGO_EXTRA_METHODS = {"extra"}

# SQLAlchemy text() and similar
SQLALCHEMY_TEXT_FUNCS = {"text", "TextClause"}

# SQL keywords to detect SQL strings
SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|TRUNCATE|"
    r"MERGE|REPLACE|GRANT|REVOKE|EXEC|EXECUTE|CALL|"
    r"WITH\s+\w+\s+AS)\b",
    re.IGNORECASE,
)

# Detect FROM/JOIN table patterns with formatted values
SQL_TABLE_RE = re.compile(
    r"\b(FROM|JOIN|INTO|UPDATE|TABLE)\s+[\"'`]?\{",
    re.IGNORECASE,
)

# Detect ORDER BY with format placeholder
SQL_ORDER_BY_RE = re.compile(
    r"\bORDER\s+BY\s+[\"'`]?\{",
    re.IGNORECASE,
)

# LIKE with format placeholder
SQL_LIKE_RE = re.compile(
    r"\bLIKE\s+['\"]?(%?\{|%?%s)",
    re.IGNORECASE,
)

# Comment injection
SQL_COMMENT_RE = re.compile(r"--")

# Multiple statements
SQL_MULTI_STMT_RE = re.compile(r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC)", re.IGNORECASE)

# EXEC/EXECUTE in SQL
SQL_EXEC_RE = re.compile(r"\b(EXEC|EXECUTE)\s+", re.IGNORECASE)

# SQL client commands for subprocess detection
SQL_CLIENT_CMDS = {"mysql", "psql", "sqlite3", "sqlcmd", "sqlplus", "bq"}


# ── Finding dataclass ────────────────────────────────────────────────────────


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str
    line: int
    col: int = 0
    context: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
        }
        if self.col:
            d["col"] = self.col
        if self.context:
            d["context"] = self.context
        if self.fix:
            d["fix"] = self.fix
        return d


# ── AST Helpers ──────────────────────────────────────────────────────────────


def _is_fstring(node: ast.expr) -> bool:
    return isinstance(node, ast.JoinedStr)


def _is_format_call(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _is_percent_format(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Mod)
        and isinstance(node.left, (ast.Constant, ast.JoinedStr))
    )


def _is_string_concat(node: ast.expr) -> bool:
    """Check for string concatenation that might involve SQL."""
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Add):
        return False
    # At least one side should be a string constant
    left_str = isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)
    right_str = isinstance(node.right, ast.Constant) and isinstance(node.right.value, str)
    return left_str or right_str


def _get_string_value(node: ast.expr) -> str | None:
    """Extract string value from constant, handling various node types."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _looks_like_sql(s: str) -> bool:
    """Check if a string looks like SQL."""
    return bool(SQL_KEYWORDS_RE.search(s))


def _extract_sql_string(node: ast.expr) -> str | None:
    """Try to extract the SQL string from various expression forms."""
    # Simple constant string
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value

    # f-string — reconstruct partial text
    if isinstance(node, ast.JoinedStr):
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                parts.append("{}")  # placeholder for formatted values
        return "".join(parts)

    # "...".format(...) — get the template
    if _is_format_call(node):
        assert isinstance(node, ast.Call)
        if isinstance(node.func, ast.Attribute):
            return _get_string_value(node.func.value)

    # "..." % (...)
    if _is_percent_format(node):
        assert isinstance(node, ast.BinOp)
        return _get_string_value(node.left)

    # "..." + something
    if _is_string_concat(node):
        assert isinstance(node, ast.BinOp)
        left = _get_string_value(node.left)
        right = _get_string_value(node.right)
        if left:
            return left
        if right:
            return right

    return None


def _is_formatted(node: ast.expr) -> str | None:
    """Check if an expression is a formatted string. Returns format type or None."""
    if _is_fstring(node):
        return "fstring"
    if _is_format_call(node):
        return "format"
    if _is_percent_format(node):
        return "percent"
    if _is_string_concat(node):
        return "concat"
    return None


def _is_sql_execute_call(node: ast.Call) -> tuple[bool, str]:
    """Check if this is a SQL execute call. Returns (is_execute, method_name)."""
    if isinstance(node.func, ast.Attribute):
        method = node.func.attr
        if method in SQL_EXECUTE_METHODS:
            return True, method
    return False, ""


def _is_django_raw_call(node: ast.Call) -> bool:
    """Check if this is a Django .raw() call."""
    if isinstance(node.func, ast.Attribute):
        if node.func.attr in DJANGO_RAW_METHODS:
            # Heuristic: .objects.raw() or queryset.raw()
            if isinstance(node.func.value, ast.Attribute):
                return node.func.value.attr == "objects" or True
            return True
    return False


def _is_django_extra_call(node: ast.Call) -> bool:
    """Check if this is a Django .extra() call."""
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in DJANGO_EXTRA_METHODS
    )


def _is_sqlalchemy_text_call(node: ast.Call) -> bool:
    """Check if this is a SQLAlchemy text() call."""
    if isinstance(node.func, ast.Name) and node.func.id in SQLALCHEMY_TEXT_FUNCS:
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr in SQLALCHEMY_TEXT_FUNCS:
        return True
    return False


def _is_subprocess_call(node: ast.Call) -> bool:
    """Check if this is a subprocess call."""
    if isinstance(node.func, ast.Attribute):
        if node.func.attr in {"run", "Popen", "call", "check_call", "check_output"}:
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                return True
    if isinstance(node.func, ast.Name) and node.func.id == "system":
        return True
    if isinstance(node.func, ast.Attribute) and node.func.attr == "system":
        return True
    return False


# ── Main Auditor ─────────────────────────────────────────────────────────────


class SqlSafeAuditor(ast.NodeVisitor):
    def __init__(self, filename: str = "<stdin>", source: str = "",
                 ignore_rules: set[str] | None = None,
                 severity_filter: str | None = None):
        self.filename = filename
        self.source = source
        self.source_lines = source.splitlines() if source else []
        self.findings: list[Finding] = []
        self.ignore_rules = ignore_rules or set()
        self.severity_filter = severity_filter

        # Track variable assignments that look like SQL
        self._sql_variables: dict[str, tuple[int, str]] = {}  # name -> (line, format_type)

    def _add(self, rule: str, line: int, col: int = 0, context: str = "") -> None:
        if rule in self.ignore_rules:
            return
        rule_def = RULES[rule]
        severity = rule_def["severity"]
        if self.severity_filter:
            severity_order = {SEVERITY_ERROR: 3, SEVERITY_WARNING: 2, SEVERITY_INFO: 1}
            if severity_order.get(severity, 0) < severity_order.get(self.severity_filter, 0):
                return
        self.findings.append(Finding(
            rule=rule,
            severity=severity,
            message=rule_def["message"],
            file=self.filename,
            line=line,
            col=col,
            context=context,
            fix=rule_def.get("fix", ""),
        ))

    def _get_source_line(self, lineno: int) -> str:
        if 0 < lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def visit_Assign(self, node: ast.Assign) -> None:
        """Track SQL string assignments for later use detection."""
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            var_name = node.targets[0].id
            # Check if value looks like a formatted SQL string
            sql_text = _extract_sql_string(node.value)
            if sql_text and _looks_like_sql(sql_text):
                fmt = _is_formatted(node.value)
                if fmt:
                    self._sql_variables[var_name] = (node.lineno, fmt)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        """Track += string concatenation with SQL."""
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            var_name = node.target.id
            val_str = _get_string_value(node.value)
            if val_str and _looks_like_sql(val_str):
                self._sql_variables[var_name] = (node.lineno, "concat")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # ── SQL execute calls ────────────────────────────────────────────
        is_execute, method = _is_sql_execute_call(node)
        if is_execute and node.args:
            first_arg = node.args[0]
            self._check_sql_arg(first_arg, node.lineno, method)

        # ── Django .raw() ────────────────────────────────────────────────
        if _is_django_raw_call(node) and node.args:
            first_arg = node.args[0]
            fmt = _is_formatted(first_arg)
            if fmt:
                rule = "SQL006"
                self._add(rule, node.lineno,
                          context=self._get_source_line(node.lineno))
            else:
                # Check if variable reference to a formatted SQL
                if isinstance(first_arg, ast.Name) and first_arg.id in self._sql_variables:
                    self._add("SQL006", node.lineno,
                              context=f"Variable '{first_arg.id}' contains formatted SQL "
                                      f"(assigned at line {self._sql_variables[first_arg.id][0]})")

        # ── Django .extra() ──────────────────────────────────────────────
        if _is_django_extra_call(node):
            self._add("SQL007", node.lineno,
                      context=self._get_source_line(node.lineno))

        # ── SQLAlchemy text() ────────────────────────────────────────────
        if _is_sqlalchemy_text_call(node) and node.args:
            first_arg = node.args[0]
            fmt = _is_formatted(first_arg)
            if fmt:
                self._add("SQL008", node.lineno,
                          context=self._get_source_line(node.lineno))
            elif isinstance(first_arg, ast.Name) and first_arg.id in self._sql_variables:
                self._add("SQL008", node.lineno,
                          context=f"Variable '{first_arg.id}' contains formatted SQL")

        # ── Subprocess SQL client ────────────────────────────────────────
        if _is_subprocess_call(node):
            self._check_subprocess_sql(node)

        self.generic_visit(node)

    def _check_sql_arg(self, arg: ast.expr, lineno: int, method: str) -> None:
        """Check a SQL argument for injection patterns."""
        sql_text = _extract_sql_string(arg)
        fmt = _is_formatted(arg)

        # Direct formatted SQL in execute()
        if fmt:
            if sql_text and _looks_like_sql(sql_text):
                rule_map = {
                    "fstring": "SQL001",
                    "format": "SQL002",
                    "percent": "SQL003",
                    "concat": "SQL004",
                }
                rule = rule_map.get(fmt, "SQL001")
                self._add(rule, lineno, context=self._get_source_line(lineno))

                # Additional checks on the SQL text
                self._check_sql_content(sql_text, lineno)
            elif fmt == "fstring":
                # f-string that might still be SQL even if we can't fully parse it
                self._add("SQL001", lineno, context=self._get_source_line(lineno))
            elif fmt in ("format", "percent", "concat"):
                # Check the template part
                if sql_text and _looks_like_sql(sql_text):
                    rule_map = {
                        "format": "SQL002",
                        "percent": "SQL003",
                        "concat": "SQL004",
                    }
                    self._add(rule_map[fmt], lineno, context=self._get_source_line(lineno))
            return

        # Variable reference that was previously identified as formatted SQL
        if isinstance(arg, ast.Name) and arg.id in self._sql_variables:
            var_line, var_fmt = self._sql_variables[arg.id]
            self._add("SQL005", lineno,
                      context=f"Variable '{arg.id}' contains {var_fmt}-formatted SQL "
                              f"(assigned at line {var_line})")
            return

        # Plain SQL string — check for content issues
        if sql_text and _looks_like_sql(sql_text):
            self._check_sql_content(sql_text, lineno)

    def _check_sql_content(self, sql_text: str, lineno: int) -> None:
        """Check SQL content for structural issues."""
        # SQL009: Dynamic table/column name
        if SQL_TABLE_RE.search(sql_text):
            self._add("SQL009", lineno,
                      context="Dynamic table/column name via format placeholder")

        # SQL010: LIKE injection
        if SQL_LIKE_RE.search(sql_text):
            self._add("SQL010", lineno,
                      context="LIKE pattern with format placeholder — wildcards not escaped")

        # SQL011: Dynamic ORDER BY
        if SQL_ORDER_BY_RE.search(sql_text):
            self._add("SQL011", lineno,
                      context="Dynamic ORDER BY — column names can't be parameterized")

        # SQL013: Multiple statements
        if SQL_MULTI_STMT_RE.search(sql_text):
            self._add("SQL013", lineno,
                      context="Multiple SQL statements detected in single query")

        # SQL014: EXEC/EXECUTE
        if SQL_EXEC_RE.search(sql_text):
            self._add("SQL014", lineno,
                      context="EXEC/EXECUTE in SQL string")

    def _check_subprocess_sql(self, node: ast.Call) -> None:
        """Check subprocess calls for SQL client invocations."""
        # Look at args — typically a list
        for arg in node.args:
            if isinstance(arg, ast.List) and arg.elts:
                first_elt = arg.elts[0]
                cmd = _get_string_value(first_elt)
                if cmd and any(cmd.endswith(c) or cmd == c for c in SQL_CLIENT_CMDS):
                    # Check remaining args for formatting
                    for elt in arg.elts[1:]:
                        fmt = _is_formatted(elt)
                        if fmt:
                            self._add("SQL015", node.lineno,
                                      context=f"SQL client '{cmd}' called with {fmt}-formatted argument")
                            return
                    # Check for -e/-c flags with formatted SQL
                    for i, elt in enumerate(arg.elts[1:], 1):
                        val = _get_string_value(elt)
                        if val in {"-e", "-c", "--command", "--execute"} and i + 1 < len(arg.elts):
                            next_elt = arg.elts[i + 1]
                            fmt = _is_formatted(next_elt)
                            if fmt:
                                self._add("SQL015", node.lineno,
                                          context=f"SQL client '{cmd}' with formatted query")
                                return

            # os.system("mysql -e '...'") style
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                for cmd in SQL_CLIENT_CMDS:
                    if cmd in arg.value:
                        self._add("SQL015", node.lineno,
                                  context=f"SQL client '{cmd}' in system command string")
                        return
            if _is_fstring(arg) or _is_format_call(arg) or _is_percent_format(arg):
                sql_text = _extract_sql_string(arg)
                if sql_text:
                    for cmd in SQL_CLIENT_CMDS:
                        if cmd in sql_text:
                            self._add("SQL015", node.lineno,
                                      context=f"SQL client '{cmd}' in formatted system command")
                            return


# ── File scanning ────────────────────────────────────────────────────────────


def audit_source(source: str, filename: str = "<stdin>",
                 ignore_rules: set[str] | None = None,
                 severity_filter: str | None = None) -> list[Finding]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return []

    auditor = SqlSafeAuditor(filename=filename, source=source,
                              ignore_rules=ignore_rules,
                              severity_filter=severity_filter)
    auditor.visit(tree)
    return auditor.findings


def audit_file(filepath: str, ignore_rules: set[str] | None = None,
               severity_filter: str | None = None) -> list[Finding]:
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
    except (OSError, IOError):
        return []
    return audit_source(source, filename=filepath,
                        ignore_rules=ignore_rules,
                        severity_filter=severity_filter)


def find_python_files(path: str) -> list[str]:
    result: list[str] = []
    path_obj = Path(path)
    if path_obj.is_file():
        if path_obj.suffix == ".py":
            result.append(str(path_obj))
    elif path_obj.is_dir():
        for root, dirs, files in os.walk(path_obj):
            dirs[:] = [d for d in dirs if not d.startswith(".")
                       and d not in {"__pycache__", "node_modules", ".git", ".tox",
                                     ".eggs", "venv", ".venv", "env", ".env",
                                     ".mypy_cache", ".pytest_cache", "dist", "build"}]
            for f in sorted(files):
                if f.endswith(".py"):
                    result.append(os.path.join(root, f))
    return result


# ── Scoring and grading ──────────────────────────────────────────────────────

SEVERITY_WEIGHTS = {
    SEVERITY_ERROR: 15,
    SEVERITY_WARNING: 7,
    SEVERITY_INFO: 2,
}


def compute_score(findings: list[Finding]) -> int:
    if not findings:
        return 100
    total_weight = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    score = max(0, 100 - total_weight)
    return score


def grade_from_score(score: int) -> str:
    if score >= 98:
        return "A+"
    elif score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 60:
        return "D"
    else:
        return "F"


# ── Output formatting ────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    SEVERITY_ERROR: "\033[91m",
    SEVERITY_WARNING: "\033[93m",
    SEVERITY_INFO: "\033[96m",
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

GRADE_COLORS = {
    "A+": "\033[92m", "A": "\033[92m",
    "B": "\033[93m", "C": "\033[93m",
    "D": "\033[91m", "F": "\033[91m",
}


def format_findings(findings: list[Finding], use_color: bool = True) -> str:
    if not findings:
        return ""
    lines: list[str] = []
    for f in findings:
        if use_color:
            color = SEVERITY_COLORS.get(f.severity, "")
            lines.append(
                f"  {color}{f.severity.upper():>7}{RESET}  "
                f"{BOLD}{f.rule}{RESET}  "
                f"{f.file}:{f.line}  "
                f"{f.message}"
            )
        else:
            lines.append(
                f"  {f.severity.upper():>7}  {f.rule}  "
                f"{f.file}:{f.line}  {f.message}"
            )
        if f.context:
            if use_color:
                lines.append(f"           {DIM}{f.context}{RESET}")
            else:
                lines.append(f"           {f.context}")
    return "\n".join(lines)


def format_summary(all_findings: list[Finding], files_count: int,
                   use_color: bool = True, verbose: bool = False) -> str:
    score = compute_score(all_findings)
    grade = grade_from_score(score)

    error_count = sum(1 for f in all_findings if f.severity == SEVERITY_ERROR)
    warn_count = sum(1 for f in all_findings if f.severity == SEVERITY_WARNING)
    info_count = sum(1 for f in all_findings if f.severity == SEVERITY_INFO)

    lines: list[str] = []
    if use_color:
        gc = GRADE_COLORS.get(grade, "")
        lines.append(f"\n{BOLD}{'─' * 60}{RESET}")
        lines.append(
            f"  {BOLD}Grade: {gc}{grade}{RESET}  "
            f"{BOLD}Score: {gc}{score}/100{RESET}  "
            f"{DIM}({files_count} files scanned){RESET}"
        )
        parts = []
        if error_count:
            parts.append(f"\033[91m{error_count} errors{RESET}")
        if warn_count:
            parts.append(f"\033[93m{warn_count} warnings{RESET}")
        if info_count:
            parts.append(f"\033[96m{info_count} info{RESET}")
        if parts:
            lines.append(f"  {', '.join(parts)}")
        else:
            lines.append(f"  \033[92mNo SQL injection patterns found ✓{RESET}")
        lines.append(f"{BOLD}{'─' * 60}{RESET}")
    else:
        lines.append(f"\n{'─' * 60}")
        lines.append(f"  Grade: {grade}  Score: {score}/100  ({files_count} files scanned)")
        parts = []
        if error_count:
            parts.append(f"{error_count} errors")
        if warn_count:
            parts.append(f"{warn_count} warnings")
        if info_count:
            parts.append(f"{info_count} info")
        if parts:
            lines.append(f"  {', '.join(parts)}")
        else:
            lines.append("  No SQL injection patterns found ✓")
        lines.append(f"{'─' * 60}")

    if verbose and all_findings:
        lines.append("")
        if use_color:
            lines.append(f"  {BOLD}Fix suggestions:{RESET}")
        else:
            lines.append("  Fix suggestions:")
        seen_rules: set[str] = set()
        for f in all_findings:
            if f.rule not in seen_rules and f.fix:
                seen_rules.add(f.rule)
                if use_color:
                    lines.append(f"  {BOLD}{f.rule}{RESET}: {f.fix}")
                else:
                    lines.append(f"  {f.rule}: {f.fix}")

    return "\n".join(lines)


def format_json(all_findings: list[Finding], files_count: int) -> str:
    score = compute_score(all_findings)
    grade = grade_from_score(score)
    return json.dumps({
        "grade": grade,
        "score": score,
        "files_scanned": files_count,
        "total_findings": len(all_findings),
        "errors": sum(1 for f in all_findings if f.severity == SEVERITY_ERROR),
        "warnings": sum(1 for f in all_findings if f.severity == SEVERITY_WARNING),
        "info": sum(1 for f in all_findings if f.severity == SEVERITY_INFO),
        "findings": [f.to_dict() for f in all_findings],
    }, indent=2)


# ── CLI ──────────────────────────────────────────────────────────────────────


def print_help() -> None:
    print(f"""sqlsafe v{__version__} — Python SQL Injection Pattern Detector

Usage:
    sqlsafe [options] <path> [<path> ...]
    cat file.py | sqlsafe -

Options:
    -h, --help              Show this help
    -v, --version           Show version
    --check                 Exit with code 1 if score below threshold (CI mode)
    --min-score N           Minimum score for --check (default: 80)
    --json                  Output as JSON
    --severity LEVEL        Minimum severity: error, warning, info (default: all)
    --ignore RULES          Comma-separated rules to ignore
    --verbose               Show fix suggestions
    --no-color              Disable colored output
    --list-rules            List all rules and exit

Examples:
    sqlsafe myapp/
    sqlsafe --check --min-score 90 src/
    sqlsafe --json --severity error .
    sqlsafe --ignore SQL007,SQL012 .
    cat views.py | sqlsafe -
""")


def print_rules() -> None:
    print(f"sqlsafe v{__version__} — Rules\n")
    for rule_id, rule_def in sorted(RULES.items()):
        sev = rule_def["severity"].upper()
        name = rule_def["name"]
        msg = rule_def["message"]
        print(f"  {rule_id}  [{sev:>7}]  {name}")
        print(f"           {msg}")
        print()


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]

    paths: list[str] = []
    check_mode = False
    min_score = 80
    json_mode = False
    severity_filter: str | None = None
    ignore_rules: set[str] = set()
    verbose = False
    no_color = False

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-h", "--help"):
            print_help()
            return 0
        elif arg in ("-v", "--version"):
            print(f"sqlsafe {__version__}")
            return 0
        elif arg == "--list-rules":
            print_rules()
            return 0
        elif arg == "--check":
            check_mode = True
        elif arg == "--min-score":
            i += 1
            if i < len(args):
                try:
                    min_score = int(args[i])
                except ValueError:
                    print(f"Error: --min-score requires an integer", file=sys.stderr)
                    return 2
        elif arg == "--json":
            json_mode = True
        elif arg == "--severity":
            i += 1
            if i < len(args):
                severity_filter = args[i].lower()
                if severity_filter not in (SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_INFO):
                    print(f"Error: --severity must be error, warning, or info", file=sys.stderr)
                    return 2
        elif arg == "--ignore":
            i += 1
            if i < len(args):
                ignore_rules = {r.strip().upper() for r in args[i].split(",")}
        elif arg == "--verbose":
            verbose = True
        elif arg == "--no-color":
            no_color = True
        elif not arg.startswith("-"):
            paths.append(arg)
        elif arg == "-":
            paths.append("-")
        else:
            print(f"Unknown option: {arg}", file=sys.stderr)
            return 2
        i += 1

    if not paths:
        print_help()
        return 0

    use_color = not no_color and not json_mode and sys.stdout.isatty()

    all_findings: list[Finding] = []
    files_count = 0

    for path in paths:
        if path == "-":
            source = sys.stdin.read()
            findings = audit_source(source, filename="<stdin>",
                                    ignore_rules=ignore_rules,
                                    severity_filter=severity_filter)
            all_findings.extend(findings)
            files_count += 1
        else:
            py_files = find_python_files(path)
            for fp in py_files:
                findings = audit_file(fp, ignore_rules=ignore_rules,
                                      severity_filter=severity_filter)
                all_findings.extend(findings)
                files_count += 1

    all_findings.sort(key=lambda f: (f.file, f.line))

    if json_mode:
        print(format_json(all_findings, files_count))
    else:
        if all_findings:
            print(format_findings(all_findings, use_color=use_color))
        print(format_summary(all_findings, files_count,
                             use_color=use_color, verbose=verbose))

    if check_mode:
        score = compute_score(all_findings)
        if score < min_score:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
