import ast
from core.generic_scanner import is_secret_value
from core.result import Vulnerability

RULE_ID = "PYG001"

def should_flag(value: str, var_names: list[str]) -> bool:
    return any(is_secret_value(value, n, bare_key=True) for n in var_names or [""])

def extract_target_names(target) -> list[str]:
    names = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(extract_target_names(elt))
    elif isinstance(target, ast.Attribute):
        names.append(target.attr)
    return names

def check(node):
    if not isinstance(node, (ast.Assign, ast.AnnAssign)):
        return []
    if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
        return []

    value = node.value.value
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    target_names = []
    for t in targets:
        target_names.extend(extract_target_names(t))

    if not should_flag(value, target_names):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="Hardcoded Credential",
        severity="high",
        description="Hardcoded credentials may expose sensitive information and should be stored securely.",
        line=getattr(node, "lineno", 1),
        cwe="CWE 798",
        confidence=0.8,
        code=value,
    )]
