"""
Tree-sitter C# language parser adapter.
"""

from core.result import Vulnerability

try:
    import tree_sitter_c_sharp as tscs
    from tree_sitter import Language, Parser
    _CS_LANG = Language(tscs.language())
    _CS_AVAILABLE = True
except Exception:
    _CS_AVAILABLE = False


def _make_parser():
    if not _CS_AVAILABLE:
        return None
    p = Parser(_CS_LANG)
    return p


def parse(source_code: str):
    if not _CS_AVAILABLE:
        return None
    parser = _make_parser()
    if parser is None:
        return None
    try:
        tree = parser.parse(bytes(source_code, "utf8"))
        return tree
    except Exception:
        return None


def walk_tree(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        children = n.children
        for i in range(len(children) - 1, -1, -1):
            stack.append(children[i])


def get_node_text(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace")
    except Exception:
        return ""


def get_line(node) -> int:
    return node.start_point[0] + 1


def get_col(node) -> int:
    return node.start_point[1]


def argument_values(node) -> list:
    """Argument expressions of a call or object creation, without the `argument` wrappers."""
    for child in node.children:
        if child.type == "argument_list":
            return [a.named_children[-1] if a.type == "argument" else a for a in child.named_children]
    return []


def is_string_literal(node) -> bool:
    return node.type in ("string_literal", "verbatim_string_literal", "raw_string_literal")


def build_findings(node_type, node, source_bytes, rule_id, name,
                    severity, description, cwe="", language="csharp"):
    return [Vulnerability(
        rule_id=rule_id,
        name=name,
        severity=severity,
        description=description,
        line=get_line(node),
        code=get_node_text(node, source_bytes).strip() or f"<{node_type}>",
        col=get_col(node),
        end_line=node.end_point[0] + 1,
        end_col=node.end_point[1],
        cwe=cwe,
        language=language,
        confidence=0.85,
        file_path="",
    )]
