"""Tree-sitter Java adapter."""

try:
    import tree_sitter_java as tsjava
    from tree_sitter import Language, Parser
    _JAVA_LANG = Language(tsjava.language())
    _JAVA_AVAILABLE = True
except Exception:
    _JAVA_AVAILABLE = False

_CONSTANT_TYPES = {"string_literal", "character_literal", "decimal_integer_literal", "true", "false", "null_literal"}


def parse(source_code: str):
    if not _JAVA_AVAILABLE:
        return None
    try:
        return Parser(_JAVA_LANG).parse(bytes(source_code, "utf8"))
    except Exception:
        return None


def text(node) -> str:
    return node.text.decode("utf8", errors="replace")


def argument_values(node) -> list:
    args = node.child_by_field_name("arguments")
    if args is None:
        return []
    return [a for a in args.named_children if not a.type.endswith("comment")]


def is_constant(node) -> bool:
    """True when the expression is built from literals only."""
    if node.type in _CONSTANT_TYPES:
        return True
    if node.type == "binary_expression":
        return is_constant(node.child_by_field_name("left")) and is_constant(node.child_by_field_name("right"))
    if node.type == "parenthesized_expression":
        return is_constant(node.named_children[0])
    if node.type == "array_creation_expression":
        value = node.child_by_field_name("value")
        return value is not None and is_constant(value)
    if node.type == "array_initializer":
        return all(is_constant(c) for c in node.named_children)
    if node.type == "method_invocation" and text(node).startswith(("List.of(", "Arrays.asList(")):
        return all(is_constant(a) for a in argument_values(node))
    return False


def confidence(node) -> float:
    """A bare name may still hold a constant; a concatenation is built at runtime."""
    return 0.7 if node.type in ("identifier", "field_access") else 0.9
