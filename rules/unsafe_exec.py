import ast 
from core.result import Vulnerability


def check(node):
    findings=[]
    if isinstance(node, ast.Call):
        if (isinstance(node.func, ast.Name) and node.func.id == "exec"):
            findings.append( 
                Vulnerability(
                    rule_id="PYG008",
                    name="Use of exec()",
                    severity="critical",
                    description="Use of exec() can lead to arbitrary code execution.",
                    line=node.lineno,
                    cwe="CWE 94",
                    code=""
                )
            )
            
    return findings
        