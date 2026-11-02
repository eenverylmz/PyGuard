import ast
import re
from core import taint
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

def _assignments(name: str, node: ast.Call, ctx: dict) -> list:
    """The non-static values `name` takes in the scope of `node`, in any order: branches and loops
    mean the lexically last one need not be the one that runs."""
    scopes = [s for s in taint.enclosing_scopes(node, ctx) if not isinstance(s, ast.Lambda)]
    scope = scopes[-1] if scopes else ctx["tree"]
    cache = ctx.setdefault("_sql_assignments", {})
    if id(scope) not in cache:
        values = cache[id(scope)] = {}
        for n in ast.walk(scope):
            if isinstance(n, ast.Assign):
                targets = n.targets
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)):
                targets = [n.target]
            else:
                continue
            # "q += ' LIMIT 1'" adds no input, so what q held before still decides
            if n.value is None or _is_static(n.value):
                continue
            value = n.value
            if isinstance(n, ast.AugAssign):
                value = ast.copy_location(ast.BinOp(n.target, n.op, n.value), n)
            for t in targets:
                if isinstance(t, ast.Name):
                    values.setdefault(t.id, []).append(value)
    return cache[id(scope)].get(name, [])

def _finding(node: ast.Call, confidence: float, name: str, severity: str, description: str) -> Vulnerability:
    return Vulnerability(
        rule_id=RULE_ID,
        name=name,
        severity=severity,
        description=description,
        line=getattr(node, "lineno", 1),
        cwe="CWE 89",
        confidence=confidence,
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

    confidence = taint.arg_confidence(node, ctx)
    if confidence == taint.CONSTANT:
        return []

    query = node.args[0]
    queries = [query]
    if isinstance(query, ast.Name) and "tree" in ctx:
        queries = _assignments(query.id, node, ctx) or queries

    for query in queries:
        found = _judge(query, node, ctx, known_db, confidence)
        if found:
            return found
    return []

def _judge(query: ast.expr, node: ast.Call, ctx: dict, known_db: bool, confidence: float) -> list:
    # get_source_segment splits the whole file, so skip it when the answer cannot change
    looks_sql = False
    if not known_db or isinstance(query, ast.Call):
        try:
            segment = ast.get_source_segment(ctx.get("source_code", ""), query) or ""
        except Exception:
            segment = ""
        looks_sql = bool(_SQL_KEYWORD_RE.search(segment))

    if known_db or looks_sql:
        if isinstance(query, ast.JoinedStr):
            return [_finding(node, confidence, "SQL Injection via f-string", "critical",
                             "SQL query built with f-string interpolation allow SQL injection. Use parameterized queries.")]
        if isinstance(query, ast.BinOp):
            return [_finding(node, confidence, "SQL Injection via string concatenation", "critical",
                             "SQL query built with string concatenation allows SQL injection. Use parameterized queries.")]

    if isinstance(query, ast.Subscript) and (known_db or looks_sql) or looks_sql and isinstance(query, ast.Call):
        return [_finding(node, confidence, "Potential SQL Injection", "high",
                         "SQL query with dynamic input detected. Ensure parameterized queries are used.")]

    if confidence == taint.TAINTED and (known_db or looks_sql):
        return [_finding(node, confidence, "SQL Injection from user input", "critical",
                         "User input reaches a SQL query. Use parameterized queries.")]

    return []
