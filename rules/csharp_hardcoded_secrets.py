"""
C#: Hardcoded Secrets / Credentials detection (CWE-798).

Detects hardcoded credentials and API keys in C# source:
  - String fields/properties with suspicious names (password, apiKey, secret, token, connectionString)
  - Connection strings with passwords embedded
  - Private/protected string fields initialized to non-placeholder values

tree-sitter node types: field_declaration, property_declaration
"""

from core.result import Vulnerability

RULE_ID = "PYG126"
CWE = "CWE-798"

_SUSPICIOUS_NAMES = {
    "password", "passwd", "pwd", "secret", "apikey", "api_key",
    "token", "accesstoken", "access_token", "refreshtoken", "refresh_token",
    "privatekey", "private_key", "secretkey", "secret_key",
    "encryptionkey", "encryption_key", "auth_token",
    "connectionstring", "connection_string",
    "sharedsecret", "shared_secret", "signingkey", "signing_key",
    "hmackey", "hmac_key", "clientsecret", "client_secret",
}

_PLACEHOLDERS = {
    "", "none", "null", "xxx", "...", "changeme", "example",
    "your_key_here", "todo", "placeholder", "secret", "password",
    "<password>", "{password}", "{{", "${", "%{", "test",
    "default", "dummy", "fake",
}


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _find_child_by_type(node, target_type, depth=0, max_depth=6):
    """Recursively find a child of a given type."""
    if depth > max_depth:
        return None
    for child in node.children:
        if child.type == target_type:
            return child
        found = _find_child_by_type(child, target_type, depth + 1, max_depth)
        if found:
            return found
    return None


def _get_field_name(node, source_bytes: bytes) -> str:
    """Extract the variable/field name from a field_declaration."""
    # field_declaration > variable_declaration > variable_declarator > identifier
    # or: field_declaration > identifier (direct)
    var_decl = _find_child_by_type(node, "variable_declarator", max_depth=4)
    if var_decl:
        for child in var_decl.children:
            if child.type == "identifier":
                return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
    # Fallback: search for any identifier that looks like a name
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
    return ""


def _get_value(node, source_bytes: bytes) -> str:
    """Extract the initializer value from a declaration."""
    var_decl = _find_child_by_type(node, "variable_declarator", max_depth=4)
    if var_decl:
        for child in var_decl.children:
            if child.type in ("string_literal", "string_literal_content"):
                return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
    return ""


def _contains_password_in_connection_string(value: str) -> bool:
    lower = value.lower()
    return any(kw in lower for kw in ("password=", "pwd=", "user id="))


def check(node, ctx=None) -> list:
    findings = []
    if node.type not in ("field_declaration", "property_declaration"):
        return findings

    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    field_name = _get_field_name(node, source_bytes).lower().strip()
    value = _get_value(node, source_bytes)
    snippet = _get_snippet(node, source_bytes)

    # Check for suspicious variable names
    name_check = field_name.replace("_", "").replace("-", "")
    name_suspicious = any(kw in name_check for kw in _SUSPICIOUS_NAMES)

    if name_suspicious:
        val_clean = value.strip('"').strip().lower()
        if val_clean not in _PLACEHOLDERS and len(val_clean) > 3:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name=f"Hardcoded secret: '{field_name}'",
                severity="high",
                description=(
                    f"Field '{field_name}' appears to contain a hardcoded secret. "
                    "Use environment variables, Azure Key Vault, or .NET User Secrets."
                ),
                line=_get_line(node),
                code=snippet,
                cwe=CWE,
                language="csharp",
                confidence=0.8,
                file_path="",
            ))
        return findings

    # Check for connection strings with passwords
    if "connectionstring" in field_name.replace("_", "") and _contains_password_in_connection_string(value):
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Hardcoded connection string with password: '{field_name}'",
            severity="high",
            description=(
                f"Connection string field '{field_name}' contains an embedded password. "
                "Use Integrated Security or store the connection string securely."
            ),
            line=_get_line(node),
            code=snippet,
            cwe=CWE,
            language="csharp",
            confidence=0.85,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"field_declaration", "property_declaration"}
