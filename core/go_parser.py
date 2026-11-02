"""Tree-sitter Go adapter."""

try:
    import tree_sitter_go as tsgo
    from tree_sitter import Language, Parser
    _GO_LANG = Language(tsgo.language())
    _GO_AVAILABLE = True
except Exception:
    _GO_AVAILABLE = False

_CONSTANT_TYPES = {"interpreted_string_literal", "raw_string_literal", "rune_literal",
                   "int_literal", "float_literal", "true", "false", "nil"}


def parse(source_code: str):
    if not _GO_AVAILABLE:
        return None
    try:
        return Parser(_GO_LANG).parse(bytes(source_code, "utf8"))
    except Exception:
        return None


def text(node) -> str:
    return node.text.decode("utf8", errors="replace")


def callee(node) -> str:
    return text(node.child_by_field_name("function"))


def argument_values(node) -> list:
    args = node.child_by_field_name("arguments")
    if args is None:
        return []
    return [a for a in args.named_children if a.type != "comment"]


def is_constant(node) -> bool:
    """True when the expression is built from literals only."""
    if node.type in _CONSTANT_TYPES:
        return True
    if node.type == "binary_expression":
        return is_constant(node.child_by_field_name("left")) and is_constant(node.child_by_field_name("right"))
    if node.type in ("parenthesized_expression", "literal_element"):
        return is_constant(node.named_children[0])
    return False
