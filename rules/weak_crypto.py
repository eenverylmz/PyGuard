import ast
from core.AST_parser import resolve_call_name
from core.result import Vulnerability

RULE_ID="PYG010"
WEAK_HASHES = {"md5", "sha1"}

def check(node: ast.Call, ctx=None) -> list:
    name = resolve_call_name(node, (ctx or {}).get("import_aliases"))
    algo = name.removeprefix("hashlib.")

    if algo == name or algo not in WEAK_HASHES:
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="Weak cryptographic hash",
        severity="medium",
        description=f"Use of weak hash algorithm ({algo}). Use SHA-256 or stronger.",
        line=getattr(node, "lineno", 1),
        cwe="CWE 328",
        confidence=0.6,
        code=f"hashlib.{algo}(...)",
    )]
