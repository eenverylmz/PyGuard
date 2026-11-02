import ast
from core.AST_parser import resolve_call_name
from core import taint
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
    fname = resolve_call_name(node, (ctx or {}).get("import_aliases")).removeprefix("builtins.")
    if fname in _DANGEROUS_CALLS:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Dangerous function: {fname}()",
            severity="critical",
            description=f"{fname}() can execute arbitrary code. Avoid with untrusted input.",
            line=getattr(node, "lineno", 1),
            cwe=_DANGEROUS_CALLS[fname],
            confidence=taint.arg_confidence(node, ctx),
            code="",
        ))
    return findings
