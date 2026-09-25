"""
Tree-sitter C language parser adapter.

Parses C source code into tree-sitter CST and provides a uniform
walk/inspection interface matching the rest of PyGuard's analysis pipeline.
"""

from core.result import Vulnerability

try:
    import tree_sitter_c as tsc
    from tree_sitter import Language, Parser
    _C_LANG = Language(tsc.language())
    _C_AVAILABLE = True
except Exception:
    _C_AVAILABLE = False


def _make_parser():
    if not _C_AVAILABLE:
        return None
    p = Parser(_C_LANG)
    return p


def parse(source_code: str):
    """
    Parse C source code. Returns tree-sitter Tree or None on failure.
    """
    if not _C_AVAILABLE:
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
    """Yield every node in the CST via depth-first traversal."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        # Push children in reverse so first child is processed first
        children = n.children
        for i in range(len(children) - 1, -1, -1):
            stack.append(children[i])


def get_node_text(node, source_bytes: bytes) -> str:
    """Extract source text for a CST node."""
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace")
    except Exception:
        return ""


def get_line(node) -> int:
    """1-indexed line number from node start_point."""
    return node.start_point[0] + 1


def get_col(node) -> int:
    """0-indexed column from node start_point."""
    return node.start_point[1]


def build_findings(node_type: str, node, source_bytes: bytes, rule_id: str, name: str,
                    severity: str, description: str, cwe: str = "",
                    source_code: str = "") -> list:
    """Helper to build a Vulnerability from a tree-sitter node."""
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
        language="c",
        confidence=0.85,
        file_path="",
    )]
