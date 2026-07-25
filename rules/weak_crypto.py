import ast
from core.result import Vulnerability

RULE_ID="PYG010"
WEAK_HASHES = {"md5", "sha1"}

def check(node: ast.Call) -> list:
    findings = []

    if isinstance(node.func, ast.Attribute):
        if node.func.attr in WEAK_HASHES:
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hashlib":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="Weak cryptographic hash",
                    severity="medium",
                    description=f"Use of weak hash algorithm ({node.func.attr}). Use SHA-256 or stronger.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 328",
                    code=f"hashlib.{node.func.attr}(...)",
                ))

    return findings
