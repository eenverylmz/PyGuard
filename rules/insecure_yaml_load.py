import ast
from core.AST_parser import resolve_call_name
from core import taint
from core.result import Vulnerability

RULE_ID = "PYG003"

SAFE_LOADERS = {"SafeLoader", "CSafeLoader"}
UNSAFE_LOADERS = {"Loader", "FullLoader", "UnsafeLoader"}

def _loader_name(expr):
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return None

def _finding(node, ctx, description: str) -> Vulnerability:
    return Vulnerability(
        rule_id=RULE_ID,
        name="Unsafe yaml.load() usage",
        severity="high",
        description=description,
        line=getattr(node, "lineno", 1),
        cwe="CWE 94",
        confidence=taint.arg_confidence(node, ctx),
        code="",
    )

def check(node: ast.Call, ctx=None) -> list:
    func = resolve_call_name(node, (ctx or {}).get("import_aliases"))

    if func == "yaml.unsafe_load":
        return [_finding(node, ctx, "yaml.unsafe_load() can lead to code execution. Prefer yaml.safe_load().")]

    if func != "yaml.load":
        return []

    loader_kw = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)

    if loader_kw is None:
        return [_finding(node, ctx, "yaml.load() without specifying a safe Loader can lead to code execution. Prefer yaml.safe_load().")]

    lname = _loader_name(loader_kw)
    if lname in UNSAFE_LOADERS or lname is None:
        return [_finding(node, ctx, "yaml.load() with an unsafe Loader may lead to code execution. Prefer yaml.safe_load().")]

    return []
