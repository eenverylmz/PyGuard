import ast
from core import taint
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG014"

_HTTP_FUNCTIONS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.patch",
    "requests.head",
    "requests.request",
    "urllib.request.urlopen",
    "urllib.urlopen",
    "httpx.get",
    "httpx.post",
    "aiohttp.ClientSession.get",
}

_SUSPICIOUS_NAMES = {
    "url", "uri", "endpoint", "host", "target",
    "request", "user_input", "input", "data",
    "param", "query", "location", "redirect",
    "callback", "webhook", "src", "source",
}

def _arg_is_dynamic(arg: ast.expr) -> bool:
    # Sabit string ise güvenli — flagleme
    if isinstance(arg, ast.Constant):
        return False

    if isinstance(arg, ast.Name):
        return any(s in arg.id.lower() for s in _SUSPICIOUS_NAMES)

    if isinstance(arg, ast.JoinedStr):
        return True

    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return True

    if isinstance(arg, ast.Subscript):
        return True

    if isinstance(arg, ast.Attribute):
        return any(s in arg.attr.lower() for s in _SUSPICIOUS_NAMES)

    return False

def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if not isinstance(node, ast.Call):
        return findings

    call_name = resolve_call_name(node, aliases)

    if call_name not in _HTTP_FUNCTIONS:
        return findings

    if not node.args:
        return findings

    first_arg = node.args[0]
    confidence = taint.arg_confidence(node, ctx)
    if confidence == taint.TAINTED or (confidence == taint.UNKNOWN and _arg_is_dynamic(first_arg)):
        findings.append(
            Vulnerability(
                rule_id=RULE_ID,
                name="Server-Side Request Forgery (SSRF)",
                severity="high",
                description=(
                    "HTTP request made to a URL derived from user-controlled input. "
                    "An attacker could force the server to make requests to internal services. "
                    "Validate and whitelist allowed URLs/hosts before making requests."
                ),
                line=getattr(node, "lineno", 1),
                cwe="CWE-918",
                confidence=confidence,
                code="",
            )
        )

    return findings
