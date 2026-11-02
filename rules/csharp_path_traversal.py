"""
C#: Path Traversal detection (CWE-22).

Detects file operations with user-controlled paths:
  - File.ReadAllText(path), File.ReadAllBytes(path), File.Open(path)
  - File.WriteAllText(path, ...), File.WriteAllBytes(path, ...)
  - FileStream(path, ...), new StreamReader(path)
  - System.IO.File.* with non-literal arguments

tree-sitter node types: invocation_expression, object_creation_expression
"""

import re

from core.csharp_parser import argument_values, is_string_literal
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

# The method names are generic (Create, Open, Delete), so the receiver must be File/Directory
_FILE_CALL_RE = re.compile(r"(?:^|\.)((?:File|Directory)\.(\w+))$")

_STREAM_CTORS = {"FileStream", "StreamReader", "StreamWriter"}


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _has_non_literal_first_arg(node, source_bytes: bytes) -> bool:
    """Check if the first argument is not a string literal."""
    args = argument_values(node)
    return bool(args) and not is_string_literal(args[0])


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
        function = node.child_by_field_name("function")
        call = _FILE_CALL_RE.search(_get_snippet(function, source_bytes)) if function else None
        if call and call.group(2) in _DANGEROUS_METHODS and _has_non_literal_first_arg(node, source_bytes):
            member = call.group(1)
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
                confidence=0.65,
                file_path="",
            ))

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
                    confidence=0.65,
                    file_path="",
                ))

    return findings


check.__ts_types__ = {"invocation_expression", "object_creation_expression"}
