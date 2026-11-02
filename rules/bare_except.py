import ast
from core.result import Vulnerability

RULE_ID = "PYG007"

def check(node: ast.ExceptHandler, ctx=None) -> list:
    findings = []
    if node.type is None:
        findings.append(
            Vulnerability(
                rule_id=RULE_ID,
                name="Bare except clause",
                severity="low",
                description="Bare except catches all exceptions and may hide errors.",
                line=getattr(node, "lineno", 1),
                cwe="CWE 703",
                confidence=0.9,
                code=""
            )
        )
    return findings
