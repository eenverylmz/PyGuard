import ast
from core.result import Vulnerability

RULE_ID = "PYG008"


def check(node: ast.Call) -> list:
    findings = []
    if isinstance(node.func, ast.Name) and node.func.id == "exec":
        findings.append(Vulnerability(
            rule_id="PYG008",
            name="Use of exec()",
            severity="critical",
            description="Use of exec() can lead to arbitrary code execution.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 94",
            code="",
        ))
    return findings
