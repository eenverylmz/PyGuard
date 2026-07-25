"""
C#: Insecure Deserialization detection (CWE-502).

Detects usage of dangerous deserialization APIs:
  - BinaryFormatter.Deserialize()
  - LosFormatter.Deserialize()
  - ObjectStateFormatter.Deserialize()
  - SoapFormatter.Deserialize()
  - NetDataContractSerializer.Deserialize()
  - JavaScriptSerializer with unsafe settings
  - JsonConvert.DeserializeObject with untrusted input

tree-sitter node types: invocation_expression, object_creation_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG122"
CWE = "CWE-502"

# Dangerous deserialization types (CVE-2017-0148, MS17-014, etc.)
_DANGEROUS_TYPES = {
    "BinaryFormatter":     "BinaryFormatter is inherently unsafe and can execute arbitrary code during deserialization. Use JsonSerializer or DataContractSerializer.",
    "LosFormatter":        "LosFormatter.Deserialize() can execute arbitrary code. Use a safe alternative.",
    "ObjectStateFormatter":"ObjectStateFormatter.Deserialize() can execute arbitrary code.",
    "SoapFormatter":       "SoapFormatter.Deserialize() can execute arbitrary code.",
    "NetDataContractSerializer": "NetDataContractSerializer can execute arbitrary code during deserialization.",
}

# Dangerous deserialization methods
_DANGEROUS_METHODS = {
    "Deserialize":    "Insecure deserialization detected.",
    "DeserializeObject": "Ensure type handling is safe; prefer allow-list denylist.",
}


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _get_member_name(node, source_bytes: bytes) -> str:
    parts = []
    for child in node.children:
        if child.type == "member_access_expression":
            for sub in child.children:
                if sub.type == "identifier":
                    parts.append(source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace"))
        elif child.type == "identifier":
            parts.append(source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace"))
    return ".".join(parts)


def _get_created_type(node, source_bytes: bytes) -> str:
    """Get the type name from an object_creation_expression."""
    for child in node.children:
        if child.type in ("identifier", "generic_name"):
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
    return ""


def check(node, ctx=None) -> list:
    findings = []
    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    snippet = _get_snippet(node, source_bytes)

    if node.type == "object_creation_expression":
        # Check for: new BinaryFormatter(), new LosFormatter(), etc.
        type_name = _get_created_type(node, source_bytes)
        if type_name in _DANGEROUS_TYPES:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name=f"Insecure deserialization: new {type_name}()",
                severity="critical",
                description=_DANGEROUS_TYPES[type_name],
                line=_get_line(node),
                code=snippet,
                cwe=CWE,
                language="csharp",
                confidence=0.95,
                file_path="",
            ))

    elif node.type == "invocation_expression":
        # Check for dangerous method calls via snippet
        for method, desc in _DANGEROUS_METHODS.items():
            if method + "(" in snippet:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Insecure deserialization: {method}()",
                    severity="critical",
                    description=(
                        f"{desc} {method}() can execute arbitrary code during deserialization "
                        "if the input is attacker-controlled."
                    ),
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.85,
                    file_path="",
                ))
                break

    return findings


check.__ts_types__ = {"invocation_expression", "object_creation_expression"}
