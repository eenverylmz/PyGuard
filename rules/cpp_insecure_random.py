"""
C/C++: Insecure random number generation (CWE-330).

Detects rand(), random(), and their qualified variants (std::rand, etc.)

tree-sitter node type: call_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG112"
CWE = "CWE-330"

_INSECURE_RANDOM = {
    "rand":        "rand() is not cryptographically secure. Use <random> (std::mt19937) or OS CSPRNG.",
    "random":      "random() is not cryptographically secure.",
    "srand":       "srand() seeds the insecure PRNG. Use <random> for security-sensitive randomness.",
    "srandom":     "srandom() seeds the insecure PRNG.",
}


def _extract_callee(node, source_bytes: bytes) -> str:
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
        if child.type == "qualified_identifier":
            # std::srand -> extract "srand"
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
    if callee in _INSECURE_RANDOM:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Insecure random: {callee}()",
            severity="medium",
            description=_INSECURE_RANDOM[callee],
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language=(ctx or {}).get("language", "c"),
            confidence=0.85,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"call_expression"}
