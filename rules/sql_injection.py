import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG021"

# Common SQL execution methods that accept raw strings
_SQL_METHODS = {
    "cursor.execute",
    "cursor.executemany",
    "cursor.executescript",
    "connection.execute",
    "db.execute",
    "session.execute",
    "engine.execute",
}

_SUSPICIOUS_NAMES = {
    "query", "sql", "q", "raw", "statement", "stmt",
    "user_input", "input", "data", "param", "params",
    "request", "args", "kwargs", "payload",
}

def _is_dynamic(arg: ast.expr) -> bool:
    if isinstance(arg, ast.Constant):
        return False
    if isinstance(arg, ast.Name):
        return any(s in arg.id.lower() for s in _SUSPICIOUS_NAMES)
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return True
    if isinstance(arg, ast.Call):
        return True
    if isinstance(arg, ast.Subscript):
        return True
    return False

def _looks_like_sql_string(s: str) -> bool:
    s = s.strip().upper()
    return any(kw in s for kw in ("SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "UNION", "CREATE", "ALTER"))

def check(node: ast.Call, ctx=None) -> list:
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    call_name = resolve_call_name(node, aliases)

    if call_name not in _SQL_METHODS:
        # Also check raw function calls like execute(query, ...)
        if not (isinstance(node.func, ast.Name) and node.func.id == "execute"):
            return findings

    if not node.args:
        return findings

    first_arg = node.args[0]

    # Check if it's a formatted string or dynamic input
    if isinstance(first_arg, ast.JoinedStr):
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="SQL Injection via f-string",
            severity="critical",
            description="SQL query built with f-string interpolation allow SQL injection. Use parameterized queries.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 89",
            code="",
        ))
    elif isinstance(first_arg, ast.BinOp):
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="SQL Injection via string concatenation",
            severity="critical",
            description="SQL query built with string concatenation allows SQL injection. Use parameterized queries.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 89",
            code="",
        ))
    elif _is_dynamic(first_arg):
        # Check if it looks like a SQL string
        src = ctx.get("source_code", "")
        if src:
            seg = ""
            try:
                seg = ast.get_source_segment(src, node) or ""
            except Exception:
                pass
            if _looks_like_sql_string(seg):
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="Potential SQL Injection",
                    severity="high",
                    description="SQL query with dynamic input detected. Ensure parameterized queries are used.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 89",
                    code="",
                ))

    return findings
