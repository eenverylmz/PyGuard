"""
C: Format string vulnerability detection (CWE-134).

Detects printf-family calls where the format string is not a string literal.

tree-sitter node type: call_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG102"
CWE = "CWE-134"

_PRINTF_FAMILY = {
    "printf", "fprintf", "sprintf", "snprintf",
    "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "syslog",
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
    if callee not in _PRINTF_FAMILY:
        return findings

    # Find argument list
    args_node = None
    for child in node.children:
        if child.type == "argument_list":
            args_node = child
            break

    if not args_node:
        return findings

    # Get first argument (the format string)
    first_arg = None
    for child in args_node.children:
        if child.type not in ("(", ",", ")"):
            first_arg = child
            break

    if first_arg is None:
        return findings

    # If the first arg is NOT a string literal, flag it
    if first_arg.type not in ("string_literal", "concatenated_string", "raw_string_literal"):
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Format string vulnerability: {callee}()",
            severity="high",
            description=(
                f"{callee}() called with a non-literal format string. "
                "Always use a static format string: printf(\"%s\", user_input);"
            ),
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language="c",
            confidence=0.85,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"call_expression"}
