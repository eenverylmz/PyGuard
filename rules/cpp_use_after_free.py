"""
C/C++: Use-after-free detection heuristics (CWE-416).

Detects patterns where a pointer is used after being freed/deleted:
  - free(ptr); ... ptr[0] = ...
  - delete ptr; ... ptr->field = ...
  - delete[] ptr; ... *ptr = ...

tree-sitter node types: call_expression (for free), delete_expression (for delete/delete[])
"""

from core.result import Vulnerability

RULE_ID = "PYG111"
CWE = "CWE-416"


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _extract_free_arg(node, source_bytes: bytes) -> str:
    """Get the identifier passed to free()."""
    for child in node.children:
        if child.type == "argument_list":
            for arg in child.children:
                if arg.type == "identifier":
                    return source_bytes[arg.start_byte:arg.end_byte].decode("utf8", errors="replace")
    return ""


def _extract_delete_arg(node, source_bytes: bytes) -> str:
    """Get the identifier from a delete/delete[] expression."""
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
    return ""


def _walk_all_nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        for i in range(len(n.children) - 1, -1, -1):
            stack.append(n.children[i])


def _find_uses_after(root, source_bytes: bytes, var_name: str, free_line: int, language: str) -> list:
    """Find dangerous uses of var_name after free_line. Report only first occurrence per variable."""
    results = []
    seen_uses = set()  # Track unique (line, code) combinations
    for n in _walk_all_nodes(root):
        line = n.start_point[0] + 1
        if line <= free_line:
            continue
        if line > free_line + 15:
            break
        try:
            text = source_bytes[n.start_byte:n.end_byte].decode("utf8", errors="replace")
        except Exception:
            continue
        if var_name not in text:
            continue
        # Dangerous patterns: dereference, subscript, member access
        dangerous = [
            f"{var_name}[", f"*{var_name}", f"{var_name}->",
            f"{var_name}.", f"({var_name}", f"{var_name})",
        ]
        if any(p in text for p in dangerous):
            use_key = (line, text.strip())
            if use_key not in seen_uses:
                seen_uses.add(use_key)
                results.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Potential use-after-free: '{var_name}'",
                    severity="critical",
                    description=(
                        f"Variable '{var_name}' used after being freed at line {free_line}. "
                        "Set pointer to NULL after free and check before use."
                    ),
                    line=line,
                    code=text.strip(),
                    cwe=CWE,
                    language=language,
                    confidence=0.7,
                    file_path="",
                ))
    return results


def check(node, ctx=None) -> list:
    findings = []
    source_bytes = (ctx or {}).get("source_bytes", b"")
    tree_root = (ctx or {}).get("_tree_root")
    language = (ctx or {}).get("language", "c")

    if not source_bytes or not tree_root:
        return findings

    var_name = ""
    free_line = 0

    if node.type == "call_expression":
        # Check for free()
        callee = ""
        for child in node.children:
            if child.type == "identifier":
                callee = source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
                break
            if child.type == "qualified_identifier":
                for sub in child.children:
                    if sub.type == "identifier":
                        callee = source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace")
                        break
        if callee not in ("free", "_free", "std::free"):
            return findings
        var_name = _extract_free_arg(node, source_bytes)
        free_line = _get_line(node)

    elif node.type == "delete_expression":
        var_name = _extract_delete_arg(node, source_bytes)
        free_line = _get_line(node)

    else:
        return findings

    if not var_name:
        return findings

    findings.extend(_find_uses_after(tree_root, source_bytes, var_name, free_line, language))
    return findings


check.__ts_types__ = {"call_expression", "delete_expression"}
