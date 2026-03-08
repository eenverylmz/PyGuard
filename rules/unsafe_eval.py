import ast
from core.result import Vulnerability

RULE_ID="PYG002"

def check(node):
    vulnabilities=[]
    if isinstance(node,ast.Call):
        if isinstance(node.func, ast.Name):
            if node.func.id=="eval":
                vulnabilities.append(
                    Vulnerability(
                        rule_id=RULE_ID,
                        name="Use of eval()",
                        severity="critical",
                        description="Use of eval() can lead to code injection vulnerabilities.",
                        line=node.lineno,
                        cwe="CWE 94",
                        code=""
                    )
                )
    return vulnabilities
            