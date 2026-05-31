import ast
from core.result import Vulnerability

RULE_ID = "PYG022"

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    # Check for pickle.loads / pickle.load / cPickle.loads / cPickle.load / _pickle
    dangerous = False
    if isinstance(node.func, ast.Attribute):
        if node.func.attr in ("loads", "load", "Unpickler"):
            mod = node.func.value
            if isinstance(mod, ast.Name) and mod.id in ("pickle", "cPickle", "_pickle"):
                dangerous = True
    elif isinstance(node.func, ast.Name):
        if node.func.id in ("Unpickler",):
            dangerous = True

    if dangerous:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="Unsafe deserialization (pickle)",
            severity="critical",
            description="Pickle deserialization of untrusted data can lead to arbitrary code execution. Use json for safe serialization.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 502",
            code="",
        ))

    return findings
