import ast
from core.result import Vulnerability

RULE_ID = "PYG006"

def check(node):
    findings = []

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "random":
                findings.append(
                    Vulnerability(
                        rule_id="PYG006",
                        name="Insecure random usage",
                        severity="medium",
                        description="random module is not suitable for security-sensitive operations.",
                        line=node.lineno,
                        cwe="CWE 338",
                        confidence=0.4,
                        code=""
                    )
                )

    return findings
