"""
C#: Path Traversal detection (CWE-22).

Detects file operations with user-controlled paths:
  - File.ReadAllText(path), File.ReadAllBytes(path), File.Open(path)
  - File.WriteAllText(path, ...), File.WriteAllBytes(path, ...)
  - FileStream(path, ...), new StreamReader(path)
  - System.IO.File.* with non-literal arguments

tree-sitter node types: invocation_expression, object_creation_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG123"
CWE = "CWE-22"

_DANGEROUS_METHODS = {
    "ReadAllText", "ReadAllBytes", "ReadAllLines", "ReadLines",
    "WriteAllText", "WriteAllBytes", "WriteAllLines",
    "Open", "OpenRead", "OpenWrite", "Create", "CreateText",
    "AppendText", "AppendAllText",
    "Copy", "Move", "Delete", "Exists",
}

_STREAM_CTORS = {"FileStream", "StreamReader", "StreamWriter"}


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


def _has_non_literal_first_arg(node, source_bytes: bytes) -> bool:
    """Check if the first argument is not a string literal."""
    for child in node.children:
        if child.type == "argument_list":
            for arg in child.children:
                if arg.type not in ("(", ",", ")"):
                    return arg.type not in ("string_literal",)
    return False


def _get_created_type(node, source_bytes: bytes) -> str:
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

    if node.type == "invocation_expression":
        member = _get_member_name(node, source_bytes)
        for method in _DANGEROUS_METHODS:
            if member.endswith(method):
                if _has_non_literal_first_arg(node, source_bytes):
                    findings.append(Vulnerability(
                        rule_id=RULE_ID,
                        name=f"Path traversal: {member}()",
                        severity="high",
                        description=(
                            f"{member}() called with a non-literal path. "
                            "Validate and sanitize: use Path.GetFullPath(), reject '..' components, "
                            "and whitelist allowed directories."
                        ),
                        line=_get_line(node),
                        code=snippet,
                        cwe=CWE,
                        language="csharp",
                        confidence=0.85,
                        file_path="",
                    ))
                break

    elif node.type == "object_creation_expression":
        type_name = _get_created_type(node, source_bytes)
        if type_name in _STREAM_CTORS:
            if _has_non_literal_first_arg(node, source_bytes):
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Path traversal: new {type_name}()",
                    severity="high",
                    description=(
                        f"new {type_name}(path) with a non-literal path. "
                        "Validate and sanitize the path."
                    ),
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.85,
                    file_path="",
                ))

    return findings


check.__ts_types__ = {"invocation_expression", "object_creation_expression"}
