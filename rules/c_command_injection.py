"""
C: Command injection detection (CWE-78).

Detects calls to system(), popen(), and the exec* family.

tree-sitter node type: call_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG101"
CWE = "CWE-78"

_DANGEROUS_EXEC = {
    "system":   "system() executes a shell command. Never pass user-controlled strings.",
    "popen":    "popen() executes a shell command via a pipe. Sanitize all inputs.",
    "execl":    "execl() replaces the current process. Ensure args are not user-controlled.",
    "execlp":   "execlp() replaces the current process. Ensure args are not user-controlled.",
    "execle":   "execle() replaces the current process. Ensure args are not user-controlled.",
    "execv":    "execv() replaces the current process. Ensure args are not user-controlled.",
    "execvp":   "execvp() replaces the current process. Ensure args are not user-controlled.",
    "execve":   "execve() replaces the current process. Ensure args are not user-controlled.",
    "execvpe":  "execvpe() replaces the current process. Ensure args are not user-controlled.",
    "wordexp":  "wordexp() performs shell word expansion. Can lead to command injection.",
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
    if callee in _DANGEROUS_EXEC:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Command injection: {callee}()",
            severity="critical",
            description=_DANGEROUS_EXEC[callee],
            line=_get_line(node),
            code=_get_snippet(node, source_bytes),
            cwe=CWE,
            language="c",
            confidence=0.6,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"call_expression"}
