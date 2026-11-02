import ast
from core.AST_parser import resolve_call_name
from core import taint
from core.result import Vulnerability

RULE_ID = "PYG023"

_TEMPLATE_CALLS = {"Template", "jinja2.Template", "mako.template.Template", "django.template.Template"}
_TEMPLATE_STRING_CALLS = {"render_template_string", "flask.render_template_string"}

def _is_dynamic(arg: ast.expr) -> bool:
    if isinstance(arg, ast.Name):
        return not arg.id.isupper()  # UPPER_CASE is a module constant by convention
    return isinstance(arg, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript, ast.Attribute))

def check(node: ast.Call, ctx=None) -> list:
    name = resolve_call_name(node, (ctx or {}).get("import_aliases"))

    if name not in _TEMPLATE_CALLS | _TEMPLATE_STRING_CALLS:
        return []
    if not node.args:
        return []
    confidence = taint.arg_confidence(node, ctx)
    if confidence == taint.CONSTANT or (confidence == taint.UNKNOWN and not _is_dynamic(node.args[0])):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="SSTI via dynamic template source",
        severity="critical",
        description="Template created from dynamic/string input can lead to server-side template injection.",
        line=getattr(node, "lineno", 1),
        cwe="CWE 1336",
        confidence=confidence,
        code="",
    )]
