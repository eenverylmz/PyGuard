"""
C: Integer overflow in memory allocation detection (CWE-190).

Detects patterns where allocation size computations could overflow:
  - malloc/calloc/realloc with multiplication in size argument
  - calloc(a, b) always flagged (a*b can overflow)

tree-sitter node type: call_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG104"
CWE = "CWE-190"

# Functions where multiplication in args is suspicious
_MUL_SUSPICIOUS = {"malloc", "realloc", "alloca"}
# Functions that are always flagged (inherent overflow risk)
_ALWAYS_FLAG = {"calloc"}


def _extract_callee(node, source_bytes: bytes) -> str:
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
        if child.type == "qualified_identifier":
            for sub in child.children:
                if sub.type == "identifier":
                    return source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace")
        if child.type == "template_function":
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

    # calloc is always suspicious (a * b can overflow)
    if callee in _ALWAYS_FLAG:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Integer overflow: {callee}()",
            severity="high",
            description=(
                f"{callee}() computes a*b internally, which can silently overflow "
                "and lead to undersized allocation + buffer overflow. "
                "Add an explicit check: if (a != 0 && b > SIZE_MAX / a) abort."
            ),
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language="c",
            confidence=0.85,
            file_path="",
        ))
        return findings

    # malloc/realloc with multiplication
    if callee in _MUL_SUSPICIOUS:
        snippet = _get_snippet(node, source_bytes)
        if "*" in snippet:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name=f"Integer overflow: {callee}() with multiplication",
                severity="high",
                description=(
                    f"{callee}() called with multiplication in size argument. "
                    "Integer overflow can lead to undersized allocation. "
                    f"Example: if (n > SIZE_MAX / sizeof(int)) return NULL;"
                ),
                line=_get_line(node),
                code=snippet,
                cwe=CWE,
                language="c",
                confidence=0.75,
                file_path="",
            ))

    return findings


check.__ts_types__ = {"call_expression"}
