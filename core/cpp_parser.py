"""
Tree-sitter C++ language parser adapter.
"""

from core.result import Vulnerability

try:
    import tree_sitter_cpp as tscpp
    from tree_sitter import Language, Parser
    _CPP_LANG = Language(tscpp.language())
    _CPP_AVAILABLE = True
except Exception:
    _CPP_AVAILABLE = False


def _make_parser():
    if not _CPP_AVAILABLE:
        return None
    p = Parser(_CPP_LANG)
    return p


def parse(source_code: str):
    if not _CPP_AVAILABLE:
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


def build_findings(node_type: str, node, source_bytes: bytes, rule_id: str, name: str,
                    severity: str, description: str, cwe: str = "",
                    source_code: str = "") -> list:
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
        language="cpp",
        confidence=0.85,
        file_path="",
    )]
