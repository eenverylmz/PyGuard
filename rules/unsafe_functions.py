import ast
from core.result import Vulnerability

RULE_ID = "PYG011"

UNSAFE_FUNCTIONS = {
    "compile": ("Use of compile()", "medium", "compile() may be dangerous if used with untrusted input."),
    "globals": ("Use of globals()", "medium", "globals() may expose or manipulate global scope."),
    "locals": ("Use of locals()", "medium", "locals() may expose internal execution context.")
}

def check(node, ctx=None):
    findings = []

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        fname = node.func.id
        if fname in UNSAFE_FUNCTIONS:
            name, severity, description = UNSAFE_FUNCTIONS[fname]
            findings.append(
                Vulnerability(
                    rule_id=RULE_ID,
                    name=name,
                    severity=severity,
                    description=description,
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 94",
                    code=""
                )
            )

    return findings