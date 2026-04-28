import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG012"

_EXECUTE_METHODS = {"execute", "executemany", "executescript"}

def _has_format_or_concat(arg: ast.expr) -> bool:
    """
    Argümanın string formatting veya concatenation içerip içermediğini kontrol eder.
    Tehlikeli pattern'lar:
      - "SELECT * FROM users WHERE id = %s" % user_id
      - f"SELECT * FROM users WHERE id = {user_id}"
      - "SELECT..." + user_input
    """
    if isinstance(arg, ast.BinOp):
        # "..." % var veya "..." + var
        if isinstance(arg.op, (ast.Mod, ast.Add)):
            return True
    if isinstance(arg, ast.JoinedStr):
        # f-string
        return True
    if isinstance(arg, ast.Call):
        # "...".format(...)
        if isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
            return True
    return False


def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if not isinstance(node, ast.Call):
        return findings

    # cursor.execute(...) veya cursor.executemany(...)
    func = node.func
    if not (isinstance(func, ast.Attribute) and func.attr in _EXECUTE_METHODS):
        return findings

    # İlk argüman var mı?
    if not node.args:
        return findings

    first_arg = node.args[0]
    if _has_format_or_concat(first_arg):
        findings.append(
            Vulnerability(
                rule_id=RULE_ID,
                name="SQL Injection",
                severity="critical",
                description=(
                    "Dynamic SQL query constructed with string formatting or concatenation. "
                    "Use parameterized queries with placeholders (?) or (%s) instead."
                ),
                line=getattr(node, "lineno", 1),
                cwe="CWE-89",
                code="",
            )
        )

    return findings
