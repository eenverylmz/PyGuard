import ast
from core.result import Vulnerability

def check(node):
    findings = []

    if isinstance(node, ast.ExceptHandler):
        if node.type is None:
            findings.append(
                Vulnerability(
                    rule_id="PYG007",
                    name="Bare except clause",
                    severity="low",
                    description="Bare except catches all exceptions and may hide errors.",
                    line=node.lineno,
                    cwe="CWE 703",
                    code=""
                )
            )

    return findings
