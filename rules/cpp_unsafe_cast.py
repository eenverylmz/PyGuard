"""
C++: Unsafe type cast detection (CWE-704, CWE-843).

Detects:
  - C-style casts: (type)expr
  - reinterpret_cast<type>(expr)

tree-sitter node types: cast_expression, call_expression (for reinterpret_cast)
"""

from core.result import Vulnerability

RULE_ID = "PYG110"
CWE = "CWE-704"


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _is_reinterpret_cast(node, source_bytes: bytes) -> bool:
    """Check if a call_expression is actually a reinterpret_cast."""
    snippet = _get_snippet(node, source_bytes)
    return "reinterpret_cast" in snippet


def _is_arithmetic_cast(node) -> bool:
    """(int)d, (unsigned long)n: a value conversion, not a reinterpretation."""
    descriptor = node.child_by_field_name("type")
    return (descriptor is not None
            and descriptor.child_by_field_name("declarator") is None
            and descriptor.child_by_field_name("type").type in ("primitive_type", "sized_type_specifier"))


def check(node, ctx=None) -> list:
    findings = []
    ctx = ctx or {}
    source_bytes = ctx.get("source_bytes", b"")
    if not source_bytes or ctx.get("language") != "cpp":
        return findings

    snippet = _get_snippet(node, source_bytes)

    if node.type == "cast_expression":
        # C-style cast: (int*)ptr, (char*)&data
        # tree-sitter-cpp parses these as cast_expression
        # Make sure it's not a static_cast/dynamic_cast (those use call_expression)
        if "reinterpret_cast" not in snippet and "static_cast" not in snippet and not _is_arithmetic_cast(node):
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="Unsafe C-style cast",
                severity="medium",
                description=(
                    "C-style cast detected: (type)expr. "
                    "This combines static_cast, const_cast, and reinterpret_cast semantics. "
                    "Use static_cast<>() for well-defined conversions."
                ),
                line=_get_line(node),
                code=snippet,
                cwe=CWE,
                language="cpp",
                confidence=0.7,
                file_path="",
            ))

    elif node.type == "call_expression":
        # reinterpret_cast is parsed as call_expression with template_function child
        if _is_reinterpret_cast(node, source_bytes):
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="Unsafe cast: reinterpret_cast<>",
                severity="high",
                description=(
                    "reinterpret_cast<> reinterprets the bit pattern without type checking. "
                    "Ensure source and target types are layout-compatible. "
                    "Consider if a different design could avoid this cast."
                ),
                line=_get_line(node),
                code=snippet,
                cwe="CWE-843",
                language="cpp",
                confidence=0.85,
                file_path="",
            ))

    return findings


check.__ts_types__ = {"cast_expression", "call_expression"}
