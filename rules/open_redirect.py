import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG029"

# Header injections: redirect with user-controlled Location
_REDIRECT_FUNCS = {
    "flask.redirect",
    "django.shortcuts.redirect",
    "redirect_response",
    "Response.redirect",
}

_FUNKY_REDIRECT = {"flask", "django"}

_SUSPICIOUS_NAMES = {"url", "path", "location", "target", "next", "redirect", "return_to", "dest", "destination"}

def _is_dynamic(arg: ast.expr) -> bool:
    if isinstance(arg, ast.Constant):
        return False
    if isinstance(arg, ast.Name):
        return any(s in arg.id.lower() for s in _SUSPICIOUS_NAMES)
    if isinstance(arg, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript, ast.Attribute)):
        return True
    return False

def check(node: ast.Call, ctx=None) -> list:
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    call_name = resolve_call_name(node, aliases)

    # Check Flask/Django redirects
    if call_name in _REDIRECT_FUNCS or "redirect" in call_name.lower():
        if node.args and _is_dynamic(node.args[0]):
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="Open Redirect",
                severity="medium",
                description="Redirect to user-controlled URL can enable phishing attacks. Validate redirect targets against an allowlist.",
                line=getattr(node, "lineno", 1),
                cwe="CWE 601",
                confidence=0.5,
                code="",
            ))

    # Check for header manipulation
    if isinstance(node.func, ast.Attribute):
        if node.func.attr.upper() in ("SET_HEADER", "ADD_HEADER", "APPEND_HEADER"):
            if node.args and len(node.args) >= 2:
                if _is_dynamic(node.args[1]):
                    findings.append(Vulnerability(
                        rule_id=RULE_ID,
                        name="HTTP Header Injection",
                        severity="medium",
                        description="User-controlled header value detected. Validate to prevent HTTP response splitting.",
                        line=getattr(node, "lineno", 1),
                        cwe="CWE 113",
                        confidence=0.5,
                        code="",
                    ))

    # Check for set_cookie with user-controlled values
    if isinstance(node.func, ast.Attribute) and node.func.attr == "set_cookie":
        for kw in node.keywords:
            if kw.arg in ("value",) and _is_dynamic(kw.value):
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="Cookie Injection",
                    severity="medium",
                    description="User-controlled cookie value. Always sanitize and use HttpOnly/Secure flags.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 614",
                    confidence=0.5,
                    code="",
                ))

    return findings
