import ast
from core.result import Vulnerability

RULE_ID = "PYG030"

def check(node: ast.Import, ctx=None) -> list:
    findings = []

    for alias in node.names:
        # Check for deprecated/unsafe modules
        deprecated = {
            "crypt": "Deprecated module. Use passlib or bcrypt for password hashing.",
            "asyncore": "Deprecated module. Use asyncio instead.",
            "smtpd": "Deprecated module. Use aiosmtpd instead.",
            "imp": "Deprecated module. Use importlib instead.",
        }
        if alias.name in deprecated:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name=f"Deprecated module: {alias.name}",
                severity="low",
                description=deprecated[alias.name],
                line=getattr(node, "lineno", 1),
                cwe="CWE 477",
                confidence=0.95,
                code="",
            ))

    return findings
