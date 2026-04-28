import ast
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
    """
    Argümanın kullanıcı girdisi olup olmadığını tahmin eder.
    - Değişken ismi request, path, filename, user, input içeriyorsa şüpheli.
    - f-string veya concatenation içeriyorsa şüpheli.
    """
    suspicious_names = {
        "request", "path", "filename", "file", "name",
        "user_input", "input", "data", "param", "query",
        "url", "filepath", "directory", "folder",
    }

    if isinstance(arg, ast.Name):
        return arg.id.lower() in suspicious_names or any(
            s in arg.id.lower() for s in suspicious_names
        )

    if isinstance(arg, ast.JoinedStr):
        return True

    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return True

    if isinstance(arg, ast.Subscript):
        # request.GET['path'] gibi
        return True

    if isinstance(arg, ast.Attribute):
        # request.path gibi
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
    if _arg_looks_like_user_input(first_arg):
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
                code="",
            )
        )

    return findings
