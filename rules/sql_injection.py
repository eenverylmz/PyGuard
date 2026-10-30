import ast
import re
from core.result import Vulnerability

RULE_ID = "PYG021"

# Methods that accept raw SQL strings
_SQL_METHODS = {"execute", "executemany", "executescript"}

# A receiver with one of these names counts as a database handle without further evidence
_SQL_RECEIVERS = {"cursor", "cur", "conn", "connection", "db", "session", "engine"}

_SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|CREATE|ALTER)\b", re.IGNORECASE)

def _is_static(expr: ast.expr) -> bool:
    """True when a string expression has no runtime input in it."""
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.BinOp):
        return _is_static(expr.left) and _is_static(expr.right)
    if isinstance(expr, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in expr.values)
    return False

def _receiver_name(expr: ast.expr) -> str:
    if isinstance(expr, ast.Call):
        return _receiver_name(expr.func)
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return expr.id if isinstance(expr, ast.Name) else ""

def _enclosing_scope(node: ast.AST, tree: ast.AST) -> ast.AST:
    scope = tree
    for n in ast.walk(tree):
        if (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                and n.lineno <= node.lineno <= n.end_lineno
                and n.lineno >= getattr(scope, "lineno", 0)):
            scope = n
    return scope

def _last_assignment(name: str, node: ast.Call, tree: ast.AST):
    """Return the value last assigned to `name` before `node` in the same scope."""
    latest, value = 0, None
    for n in ast.walk(_enclosing_scope(node, tree)):
        if isinstance(n, ast.Assign):
            targets = n.targets
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign)):
            targets = [n.target]
        else:
            continue
        if (latest < n.lineno <= node.lineno and n.value is not None
                and any(isinstance(t, ast.Name) and t.id == name for t in targets)):
            # "q += ' LIMIT 1'" adds no input, so what q held before still decides
            if isinstance(n, ast.AugAssign):
                if not _is_static(n.value):
                    latest, value = n.lineno, ast.copy_location(ast.BinOp(n.target, n.op, n.value), n)
            else:
                latest, value = n.lineno, n.value
    return value

def _finding(node: ast.Call, name: str, severity: str, description: str) -> Vulnerability:
    return Vulnerability(
        rule_id=RULE_ID,
        name=name,
        severity=severity,
        description=description,
        line=getattr(node, "lineno", 1),
        cwe="CWE 89",
        code="",
    )

def check(node: ast.Call, ctx=None) -> list:
    ctx = ctx or {}
    func = node.func

    if isinstance(func, ast.Attribute):
        if func.attr not in _SQL_METHODS:
            return []
        known_db = bool(_SQL_RECEIVERS & set(_receiver_name(func.value).lower().split("_")))
    elif isinstance(func, ast.Name) and func.id == "execute":
        known_db = False
    else:
        return []

    if not node.args:
        return []

    query = node.args[0]
    if isinstance(query, ast.Name) and "tree" in ctx:
        query = _last_assignment(query.id, node, ctx["tree"]) or query

    if _is_static(query):
        return []

    try:
        segment = ast.get_source_segment(ctx.get("source_code", ""), query) or ""
    except Exception:
        segment = ""
    looks_sql = bool(_SQL_KEYWORD_RE.search(segment))

    if known_db or looks_sql:
        if isinstance(query, ast.JoinedStr):
            return [_finding(node, "SQL Injection via f-string", "critical",
                             "SQL query built with f-string interpolation allow SQL injection. Use parameterized queries.")]
        if isinstance(query, ast.BinOp):
            return [_finding(node, "SQL Injection via string concatenation", "critical",
                             "SQL query built with string concatenation allows SQL injection. Use parameterized queries.")]

    if looks_sql and isinstance(query, (ast.Call, ast.Subscript)):
        return [_finding(node, "Potential SQL Injection", "high",
                         "SQL query with dynamic input detected. Ensure parameterized queries are used.")]

    return []
