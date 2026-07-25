import ast 
from core.result import Vulnerability

RULE_ID = "PYG005"

PICKLE_FUNCS={"load","loads"}

def check(node):
    findings=[]
    if isinstance(node, ast.Call):
        if isinstance(node.func,ast.Attribute):
            if node.func.attr in PICKLE_FUNCS:
                if isinstance(node.func.value, ast.Name) and node.func.value.id=="pickle":
                    findings.append(
                        Vulnerability(
                            rule_id="PYG005",
                            name="Insecure pickle deserialization",
                            severity="critical",
                            description="pickle.load(s) can execute arbitrary code during deserialization.",
                            line=node.lineno,
                            cwe="CWE 502",
                            code=""
                        )
                    )
    return findings