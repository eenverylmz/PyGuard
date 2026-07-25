"""
C#: OS Command Injection detection (CWE-78).

Detects process execution with user-controlled arguments:
  - Process.Start("cmd.exe", userInput)
  - Process.Start(fileName) where fileName is dynamic
  - ProcessStartInfo with FileName/Arguments from user input
  - Diagnostics.Process.Start with dynamic args

tree-sitter node types: invocation_expression, object_creation_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG125"
CWE = "CWE-78"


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


def _has_dynamic_arg(node, source_bytes: bytes) -> bool:
    """Check if any argument is not a string literal."""
    for child in node.children:
        if child.type == "argument_list":
            for arg in child.children:
                if arg.type not in ("(", ",", ")"):
                    if arg.type not in ("string_literal",):
                        return True
    return False


def check(node, ctx=None) -> list:
    findings = []
    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    snippet = _get_snippet(node, source_bytes)

    if node.type == "invocation_expression":
        snippet = _get_snippet(node, source_bytes)

        # Detect Process.Start(cmd, args) via snippet
        if "Process.Start" in snippet or "ProcessStart" in snippet:
            if _has_dynamic_arg(node, source_bytes):
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="Command injection: Process.Start()",
                    severity="critical",
                    description=(
                        "Process.Start() called with dynamic arguments. "
                        "Never pass user-controlled strings to Process.Start(). "
                        "Use allow-listed commands with validated arguments."
                    ),
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.85,
                    file_path="",
                ))

    elif node.type == "object_creation_expression":
        for child in node.children:
            if child.type == "identifier":
                type_name = source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
                if type_name == "ProcessStartInfo":
                    if _has_dynamic_arg(node, source_bytes):
                        findings.append(Vulnerability(
                            rule_id=RULE_ID,
                            name="Command injection: new ProcessStartInfo()",
                            severity="critical",
                            description=(
                                "ProcessStartInfo created with dynamic arguments. "
                                "Validate FileName and Arguments against an allow-list."
                            ),
                            line=_get_line(node),
                            code=snippet,
                            cwe=CWE,
                            language="csharp",
                            confidence=0.8,
                            file_path="",
                        ))
                break

    return findings


check.__ts_types__ = {"invocation_expression", "object_creation_expression"}
