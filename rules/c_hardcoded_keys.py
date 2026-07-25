"""
C: Hardcoded cryptographic keys and credentials (CWE-798).

Detects initialization of arrays/structs with suspicious names
(e.g., key, iv, secret, password) with literal values.

Also detects string assignments to sensitive-named variables.

tree-sitter node type: declaration, init_declarator
"""

from core.result import Vulnerability

RULE_ID = "PYG105"
CWE = "CWE-798"

_SUSPICIOUS_NAMES = {
    "key", "secret", "iv", "password", "passwd", "pwd",
    "token", "api_key", "apikey", "private_key", "secret_key",
    "encryption_key", "auth_token", "shared_secret",
    "hmac_key", "signing_key", "seed",
}

# Initialization patterns that indicate hardcoded data _INIT_PATTERNS = {"initializer_list", "string_literal", "number_literal"}


def _get_declarator_name(node, source_bytes: bytes) -> str:
    """Walk declarator children to find the variable name."""
    for child in node.children:
        if child.type == "identifier":
            try:
                return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace").lower()
            except Exception:
                pass
        # Recurse into pointer_declarator, array_declarator, etc.
        if child.type in ("pointer_declarator", "array_declarator", "reference_declarator"):
            name = _get_declarator_name(child, source_bytes)
            if name:
                return name
        # Direct declarator
        name = _get_declarator_name(child, source_bytes) if child.named else ""
        if name:
            return name
    return ""


def _has_literal_init(node) -> bool:
    """Check if a declaration/init_declarator has a literal value."""
    for child in node.children:
        if child.type in ("initializer_list", "string_literal", "number_literal",
                          "char_literal", "concatenated_string"):
            return True
        if child.type in ("init_declarator", "initializer_pair"):
            if _has_literal_init(child):
                return True
    return False


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _is_sensitive_name(name: str) -> bool:
    name_lower = name.lower().strip()
    return any(kw in name_lower for kw in _SUSPICIOUS_NAMES)


def check(node, ctx=None) -> list:
    findings = []
    if node.type not in ("declaration", "init_declarator"):
        return findings

    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    # Extract variable name from the declarator
    var_name = _get_declarator_name(node, source_bytes)
    if not var_name:
        return findings

    if not _is_sensitive_name(var_name):
        return findings

    # Check if it has a literal initializer
    if _has_literal_init(node):
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Hardcoded credential: '{var_name}'",
            severity="high",
            description=(
                f"Variable '{var_name}' appears to be initialized with a hardcoded value. "
                "Cryptographic keys and credentials should be loaded from secure storage, "
                "not embedded in source code."
            ),
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language="c",
            confidence=0.8,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"declaration", "init_declarator"}
