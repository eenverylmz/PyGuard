import ast
from core.result import Vulnerability

RULE_ID = "PYG020"

_DANGEROUS_CALLS = {
    "eval": "CWE 94",
    "exec": "CWE 94",
    "compile": "CWE 94",
    "__import__": "CWE 94",
}

def check(node: ast.Call, ctx=None) -> list:
    findings = []
    if isinstance(node.func, ast.Name):
        fname = node.func.id
        if fname in _DANGEROUS_CALLS:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name=f"Dangerous function: {fname}()",
                severity="critical",
                description=f"{fname}() can execute arbitrary code. Avoid with untrusted input.",
                line=getattr(node, "lineno", 1),
                cwe=_DANGEROUS_CALLS[fname],
                code="",
            ))
    return findings
