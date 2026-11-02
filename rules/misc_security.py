import ast
from core.result import Vulnerability

RULE_ID = "PYG028"

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    # Check for dangerous URL openers that could lead to SSRF
    if isinstance(node.func, ast.Attribute):
        if node.func.attr == "urlretrieve":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "urllib":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="urllib.urlretrieve with potential untrusted URL",
                    severity="medium",
                    description="urllib.urlretrieve can be used for SSRF or arbitrary file write. Validate URLs before use.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 918",
                    confidence=0.6,
                    code="",
                ))

        # Check for tempnam / mktemp (insecure temp file creation)
        if node.func.attr in ("tmpnam", "mktemp"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "tempfile":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Insecure temp file: tempfile.{node.func.attr}()",
                    severity="medium",
                    description=f"tempfile.{node.func.attr}() creates predictable filenames vulnerable to race conditions. Use mkstemp().",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 377",
                    confidence=0.9,
                    code="",
                ))

    # Check for input() function (unsanitized user input)
    if isinstance(node.func, ast.Name) and node.func.id == "input":
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="Unsanitized user input",
            severity="medium",
            description="input() captures raw user input. Always validate and sanitize before use in queries, commands, or file operations.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 20",
            confidence=0.3,
            code="",
        ))

    return findings
