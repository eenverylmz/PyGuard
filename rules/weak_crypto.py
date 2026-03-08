import ast
from core.result import Vulnerability

WEAK_HASHES = {"md5", "sha1"}

def check(node):
    findings = []

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in WEAK_HASHES:
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "hashlib":
                    findings.append(
                        Vulnerability(
                            rule_id="PYG010",
                            name="Weak cryptographic hash",
                            severity="medium",
                            description=f"Use of weak hash algorithm ({node.func.attr}).",
                            line=node.lineno,
                            cwe="CWE 328",
                            code=f"hashlib.{node.func.attr}(...)"
                        )
                    )

    return findings
