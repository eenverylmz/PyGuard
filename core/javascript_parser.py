"""
Tree-sitter JavaScript adapter. The TypeScript grammar uses the same node types
for everything the rules read, so TypeScript rules share these helpers.
"""

try:
    import tree_sitter_javascript as tsjs
    from tree_sitter import Language, Parser
    _JS_LANG = Language(tsjs.language())
    _JS_AVAILABLE = True
except Exception:
    _JS_AVAILABLE = False

_CONSTANT_TYPES = {"string", "number", "true", "false", "null", "undefined", "regex"}
_WRAPPER_TYPES = {"parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression"}


def parse(source_code: str):
    if not _JS_AVAILABLE:
        return None
    try:
        return Parser(_JS_LANG).parse(bytes(source_code, "utf8"))
    except Exception:
        return None


def text(node) -> str:
    return node.text.decode("utf8", errors="replace")


def argument_values(node) -> list:
    """Arguments of a call or `new`; empty for a tagged template, whose arguments node is the template."""
    args = node.child_by_field_name("arguments")
    if args is None or args.type != "arguments":
        return []
    return [a for a in args.named_children if a.type != "comment"]


def is_constant(node) -> bool:
    """True when the expression is built from literals only."""
    if node.type in _CONSTANT_TYPES:
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.children)
    if node.type == "binary_expression":
        return is_constant(node.child_by_field_name("left")) and is_constant(node.child_by_field_name("right"))
    if node.type == "ternary_expression":
        return is_constant(node.child_by_field_name("consequence")) and is_constant(node.child_by_field_name("alternative"))
    if node.type in _WRAPPER_TYPES:
        return is_constant(node.named_children[0])
    return False


def chain_top(node):
    """Outermost expression of the + chain around node, looking through parentheses and casts."""
    top = node
    while top.parent is not None and (top.parent.type in _WRAPPER_TYPES or (
            top.parent.type == "binary_expression"
            and top.parent.child_by_field_name("operator").type == "+")):
        top = top.parent
    return top


def confidence(node) -> float:
    """A bare name may still hold a constant; a concatenation or template is built at runtime."""
    return 0.7 if node.type in ("identifier", "member_expression") else 0.9
