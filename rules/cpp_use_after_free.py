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

_POINTER_NODES = ("identifier", "field_expression")


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace")


def _extract_free_arg(node, source_bytes: bytes) -> str:
    """Get the pointer expression passed to free()."""
    for child in node.children:
        if child.type == "argument_list":
            for arg in child.children:
                if arg.type in _POINTER_NODES:
                    return _text(arg, source_bytes)
    return ""


def _extract_delete_arg(node, source_bytes: bytes) -> str:
    """Get the pointer expression from a delete/delete[] expression."""
    for child in node.children:
        if child.type in _POINTER_NODES:
            return _text(child, source_bytes)
    return ""


def _enclosing_function(node):
    while node is not None and node.type != "function_definition":
        node = node.parent
    return node


def _walk_after(root, position: int):
    """Yield nodes under root in source order, skipping everything before position."""
    stack = [root]
    while stack:
        n = stack.pop()
        if n.end_byte <= position:
            continue
        if n.start_byte >= position:
            yield n
        stack.extend(reversed(n.children))


def _reachable_end(free_node, function) -> int:
    """Byte where the code after the free stops being reachable: the end of the first return it must hit."""
    # shortcut: only return/throw end a path; goto, exit() and abort() do not, add them if they cause noise
    node = free_node
    while node != function:
        parent = node.parent
        if parent.type in ("compound_statement", "case_statement"):
            for sibling in parent.named_children:
                if sibling.start_byte >= node.end_byte and sibling.type in ("return_statement", "throw_statement"):
                    return sibling.end_byte
        node = parent
    return function.end_byte


def _is_deref(n) -> bool:
    """True when pointer node n is read through, not merely tested or overwritten."""
    parent = n.parent
    if parent.type in ("argument_list", "delete_expression"):
        return True
    if parent.type == "pointer_expression":
        return parent.children[0].type == "*"
    if parent.type in ("subscript_expression", "field_expression"):
        return parent.child_by_field_name("argument") == n
    return False


def _find_uses_after(free_node, source_bytes: bytes, var_name: str, free_line: int, language: str) -> list:
    """Find dangerous uses of var_name after the free, up to its next assignment in the same function."""
    results = []
    function = _enclosing_function(free_node)
    if function is None:
        return results

    limit = _reachable_end(free_node, function)
    for n in _walk_after(function, free_node.end_byte):
        if n.start_byte >= limit:
            break
        if n.type not in _POINTER_NODES or _text(n, source_bytes) != var_name:
            continue
        parent = n.parent
        if parent.type == "assignment_expression" and parent.child_by_field_name("left") == n:
            limit = parent.end_byte  # the right-hand side still sees the freed pointer
            continue
        if not _is_deref(n):
            continue
        use = parent.parent if parent.type == "argument_list" else parent
        results.append(Vulnerability(
            rule_id=RULE_ID,
            name=f"Potential use-after-free: '{var_name}'",
            severity="critical",
            description=(
                f"Variable '{var_name}' used after being freed at line {free_line}. "
                "Set pointer to NULL after free and check before use."
            ),
            line=_get_line(use),
            col=use.start_point[1],
            end_line=use.end_point[0] + 1,
            end_col=use.end_point[1],
            code=_text(use, source_bytes).strip(),
            cwe=CWE,
            language=language,
            confidence=0.7,
            file_path="",
        ))
    return results


def check(node, ctx=None) -> list:
    source_bytes = (ctx or {}).get("source_bytes", b"")
    language = (ctx or {}).get("language", "c")

    if not source_bytes:
        return []

    if node.type == "call_expression":
        # Check for free()
        callee = ""
        for child in node.children:
            if child.type == "identifier":
                callee = _text(child, source_bytes)
                break
            if child.type == "qualified_identifier":
                for sub in child.children:
                    if sub.type == "identifier":
                        callee = _text(sub, source_bytes)
                        break
        if callee not in ("free", "_free", "std::free"):
            return []
        var_name = _extract_free_arg(node, source_bytes)

    elif node.type == "delete_expression":
        var_name = _extract_delete_arg(node, source_bytes)

    else:
        return []

    if not var_name:
        return []

    return _find_uses_after(node, source_bytes, var_name, _get_line(node), language)


check.__ts_types__ = {"call_expression", "delete_expression"}
