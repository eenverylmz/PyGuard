import ast
from core import taint
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG013"

_FILE_FUNCTIONS = {
    "open",
    "os.path.join",
    "os.path.abspath",
    "os.path.realpath",
    "os.open",
    "pathlib.Path",
}

def _arg_looks_like_user_input(arg: ast.expr) -> bool:
    # Sabit string ise kesinlikle güvenli — flagleme
    if isinstance(arg, ast.Constant):
        return False

    suspicious_names = {
        "request", "path", "filename", "file", "name",
        "user_input", "input", "data", "param", "query",
        "url", "filepath", "directory", "folder",
    }

    if isinstance(arg, ast.Name):
        return any(s in arg.id.lower() for s in suspicious_names)

    if isinstance(arg, ast.JoinedStr):
        return True

    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return True

    if isinstance(arg, ast.Subscript):
        return True

    if isinstance(arg, ast.Attribute):
        return any(s in arg.attr.lower() for s in suspicious_names)

    return False

def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if not isinstance(node, ast.Call):
        return findings

    call_name = resolve_call_name(node, aliases)

    if call_name not in _FILE_FUNCTIONS:
        return findings

    if not node.args:
        return findings

    first_arg = node.args[0]
    confidence = max(taint.confidence(arg, node, ctx) for arg in node.args)
    if confidence == taint.TAINTED or (confidence == taint.UNKNOWN and _arg_looks_like_user_input(first_arg)):
        findings.append(
            Vulnerability(
                rule_id=RULE_ID,
                name="Path Traversal",
                severity="high",
                description=(
                    "File path constructed from user-controlled input may allow "
                    "path traversal attacks. Validate and sanitize paths using "
                    "os.path.realpath() and ensure they stay within allowed directories."
                ),
                line=getattr(node, "lineno", 1),
                cwe="CWE-22",
                confidence=confidence,
                code="",
            )
        )

    return findings
