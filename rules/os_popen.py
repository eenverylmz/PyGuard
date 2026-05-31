import ast
from core.result import Vulnerability

RULE_ID = "PYG026"

_FASTCGI_FUNCTIONS = {
    "CGIHTTPRequestHandler",
    "SimpleHTTPRequestHandler",
    "http.server.CGIHTTPRequestHandler",
}

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    # Check for subprocess with shell-like commands that contain user input
    # Also check for os.popen
    if isinstance(node.func, ast.Attribute):
        if node.func.attr == "popen" and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "os":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="Use of os.popen()",
                    severity="high",
                    description="os.popen() executes shell commands and is vulnerable to command injection. Use subprocess with shell=False.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 78",
                    code="",
                ))

    return findings
