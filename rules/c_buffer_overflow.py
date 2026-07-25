"""
C: Buffer overflow detection (CWE-120).

Detects usage of unsafe string/memory functions that are known
common sources of buffer overflows.

tree-sitter node type: call_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG100"
CWE = "CWE-120"

_UNSAFE_FUNCTIONS = {
    "strcpy":    "strcpy() does not check buffer bounds. Use strncpy() or strlcpy().",
    "strcat":    "strcat() does not check buffer bounds. Use strncat() or strlcat().",
    "gets":      "gets() is inherently unsafe (removed in C11). Use fgets() instead.",
    "sprintf":   "sprintf() can overflow the destination buffer. Use snprintf().",
    "scanf":     "scanf() with %s can overflow. Use fgets() or scanf() with width specifier.",
    "fscanf":    "fscanf() with %s can overflow. Use width specifier.",
    "sscanf":    "sscanf() with %s can overflow. Use width specifier.",
    "wcscpy":    "wcscpy() is the wide-char equivalent of strcpy(). Use wcsncpy().",
    "wcscat":    "wcscat() is the wide-char equivalent of strcat(). Use wcsncat().",
    "vsprintf":  "vsprintf() can overflow. Use vsnprintf().",
}


def _extract_callee(node, source_bytes: bytes) -> str:
    """Extract function name from call_expression, handling template_function and qualified_identifier."""
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
        if child.type == "qualified_identifier":
            # e.g., std::srand
            parts = []
            for sub in child.children:
                if sub.type == "identifier":
                    parts.append(source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace"))
                elif sub.type == "namespace_identifier":
                    parts.append(source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace"))
            return parts[-1] if parts else ""
        if child.type == "template_function":
            # e.g., reinterpret_cast<char *>
            for sub in child.children:
                if sub.type == "identifier":
                    return source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace")
        if child.type == "field_expression":
            # ptr->func()  or  obj.func()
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
    if not callee:
        return findings

    # Direct match for unsafe functions
    if callee in _UNSAFE_FUNCTIONS:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Buffer overflow: {callee}()",
            severity="critical",
            description=_UNSAFE_FUNCTIONS[callee],
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language="c",
            confidence=0.9,
            file_path="",
        ))

    # scanf with unbounded %s
    if callee in ("scanf", "fscanf", "sscanf"):
        snippet = _get_snippet(node, source_bytes)
        if "%s" in snippet and not any(w in snippet for w in ["%10s", "%256s", "%*s", "%9s"]):
            if not findings:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Buffer overflow: {callee}() with unbounded %s",
                    severity="critical",
                    description=f"{callee}() uses %s without width limit.",
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="c",
                    confidence=0.8,
                    file_path="",
                ))

    return findings


check.__ts_types__ = {"call_expression"}
