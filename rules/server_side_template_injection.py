import ast
from core.result import Vulnerability

RULE_ID = "PYG023"

# SSTI-vulnerable template engines
_DANGEROUS_PATTERNS = {
    "jinja2": {
        "Template": ("SSTI via jinja2.Template", "critical", "CWE 1336"),
        "Environment": (None, None, None),  # Environment itself is ok, but...
    },
    "mako": {
        "Template": ("SSTI via mako.Template", "critical", "CWE 1336"),
    },
    "django.template": {
        "Template": ("SSTI via Django Template", "critical", "CWE 1336"),
        "loader.get_template": (None, None, None),
    },
}

_SUSPICIOUS_NAMES = {"input", "data", "user_input", "request", "query", "param", "args", "payload"}

def _is_dynamic(arg: ast.expr) -> bool:
    if isinstance(arg, ast.Constant):
        return False
    if isinstance(ast.Name):
        if isinstance(arg, ast.Name):
            return any(s in arg.id.lower() for s in _SUSPICIOUS_NAMES)
    if isinstance(arg, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript)):
        return True
    return False

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    if isinstance(node.func, ast.Attribute):
        if node.func.attr == "render" and isinstance(node.func.value, ast.Name):
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="Server-Side Template Injection",
                severity="critical",
                description="Template rendered with potentially user-controlled data. Avoid rendering untrusted input directly in templates.",
                line=getattr(node, "lineno", 1),
                cwe="CWE 1336",
                code="",
            ))

    # Check for Template(string) with dynamic content
    if isinstance(node.func, ast.Name) and node.func.id == "Template":
        if node.args and _is_dynamic(node.args[0]):
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="SSTI via dynamic Template instantiation",
                severity="critical",
                description="Template created from dynamic/string input can lead to server-side template injection.",
                line=getattr(node, "lineno", 1),
                cwe="CWE 1336",
                code="",
            ))

    return findings
