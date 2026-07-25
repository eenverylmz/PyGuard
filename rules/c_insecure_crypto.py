"""
C: Insecure cryptographic primitives detection (CWE-327).

Detects usage of weak/deprecated crypto functions.

tree-sitter node type: call_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG103"
CWE = "CWE-327"

_WEAK_CRYPTO = {
    "rand":              "rand() is not cryptographically secure. Use getrandom() or /dev/urandom.",
    "srand":             "srand() seeds the insecure PRNG.",
    "RAND_pseudo_bytes": "RAND_pseudo_bytes() is deprecated. Use RAND_bytes().",
    "EVP_md5":           "MD5 is cryptographically broken. Use SHA-256 or SHA-3.",
    "EVP_sha1":          "SHA-1 is deprecated for security use. Use SHA-256 or SHA-3.",
    "EVP_des_ecb":       "DES has a 56-bit key and is insecure. Use AES.",
    "EVP_des_cbc":       "DES has a 56-bit key and is insecure. Use AES.",
    "EVP_des_ede3":      "3DES is deprecated. Use AES-GCM.",
    "DES_set_key":       "DES has a 56-bit key and is insecure. Use AES.",
    "DES_ecb_encrypt":   "DES ECB mode is insecure. Use AES-GCM.",
    "md5_init":          "MD5 is cryptographically broken.",
    "md5_update":        "MD5 is cryptographically broken.",
    "md5_final":         "MD5 is cryptographically broken.",
    "SHA1_Init":         "SHA-1 is deprecated for security use.",
    "SHA1_Update":       "SHA-1 is deprecated for security use.",
    "SHA1_Final":        "SHA-1 is deprecated for security use.",
}


def _extract_callee(node, source_bytes: bytes) -> str:
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
        if child.type == "qualified_identifier":
            for sub in child.children:
                if sub.type == "identifier":
                    return source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace")
    return ""


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def check(node, ctx=None) -> list:
    findings = []
    if node.type != "call_expression":
        return findings

    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    callee = _extract_callee(node, source_bytes)
    if callee in _WEAK_CRYPTO:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Insecure crypto: {callee}()",
            severity="high",
            description=_WEAK_CRYPTO[callee],
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language="c",
            confidence=0.85,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"call_expression"}
