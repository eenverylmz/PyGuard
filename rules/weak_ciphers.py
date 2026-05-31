import ast
from core.result import Vulnerability

RULE_ID = "PYG027"

_WEAK_CIPHERS = {
    "DES", "3DES", "TripleDES", "RC4", "ARC4", "Blowfish",
    "IDEA", "SEED", "MD5", "SHA1",
}

_WEAK_MODES = {"ECB"}

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    # Catch: Crypto.Cipher.DES.new(), cryptography.hazmat...
    func = node.func
    name_chain = []

    if isinstance(func, ast.Attribute):
        name_chain.append(func.attr)
        cur = func.value
        while isinstance(cur, ast.Attribute):
            name_chain.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            name_chain.append(cur.id)

    full_name = ".".join(reversed(name_chain)) if name_chain else ""

    # Check for weak cipher names
    for cipher in _WEAK_CIPHERS:
        if cipher in full_name or cipher == func.attr if isinstance(func, ast.Attribute) else False:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name=f"Weak cipher: {cipher}",
                severity="high",
                description=f"{cipher} is considered cryptographically weak. Use AES-256-GCM or ChaCha20-Poly1305.",
                line=getattr(node, "lineno", 1),
                cwe="CWE 327",
                code="",
            ))
            break

    # Check for ECB mode
    for kw in node.keywords:
        if kw.arg in ("mode",):
            if isinstance(kw.value, ast.Attribute) and kw.value.attr in _WEAK_MODES:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="ECB mode detected",
                    severity="medium",
                    description="ECB mode does not provide semantic security. Use CBC, CTR, or GCM mode.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 327",
                    code="",
                ))
            elif isinstance(kw.value, ast.Name) and kw.value.id in _WEAK_MODES:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="ECB mode detected",
                    severity="medium",
                    description="ECB mode does not provide semantic security. Use CBC, CTR, or GCM mode.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 327",
                    code="",
                ))

    return findings
