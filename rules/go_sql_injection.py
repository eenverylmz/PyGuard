"""Go: SQL built with fmt.Sprintf, fmt.Fprintf, strings.Join, += or a strings.Builder (CWE-89)."""

from core.generic_scanner import DB_RECEIVER_RE, builds_sql, in_message_call
from core.go_parser import argument_values, callee, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG301"
_SINKS = {"QueryContext", "QueryRowContext", "ExecContext", "PrepareContext"}
_AMBIGUOUS_SINKS = {"Query", "QueryRow", "Exec", "Prepare"}  # also url.Query, cache.Exec


def _in_sql_call(node) -> bool:
    if node.parent.type != "argument_list":
        return False
    fn = node.parent.parent.child_by_field_name("function")
    if fn.type != "selector_expression":
        return False
    name = text(fn.child_by_field_name("field"))
    return name in _SINKS or (name in _AMBIGUOUS_SINKS
                              and DB_RECEIVER_RE.search(text(fn.child_by_field_name("operand"))) is not None)


def _built(node):
    """Text that holds the SQL when node adds runtime data to a string, else None."""
    if node.type == "binary_expression":
        if (node.child_by_field_name("operator").type != "+" or node.parent.type == "binary_expression"
                or is_constant(node)):
            return None  # only the outermost + of a chain reports
        return text(node)
    if node.type == "assignment_statement":
        if (node.child_by_field_name("operator").type != "+="
                or all(is_constant(c) for c in node.child_by_field_name("right").named_children)):
            return None
        return text(node)

    name = callee(node)
    args = argument_values(node)
    if name == "strings.Join":
        if not args or args[0].type != "composite_literal":
            return None
        elements = args[0].child_by_field_name("body").named_children
        return None if all(is_constant(e) for e in elements) else text(elements[0])
    if not args or all(is_constant(a) for a in args):
        return None
    if name == "fmt.Sprintf":
        return text(args[0])
    if name == "fmt.Fprintf" and len(args) > 1 and not all(is_constant(a) for a in args[2:]):
        return text(args[1])
    if name.endswith(".WriteString"):
        return name.rsplit(".", 1)[0]
    return None


def check(node, ctx=None) -> list:
    built = _built(node)
    if built is None:
        return []

    sql = builds_sql(built, ctx) and not in_message_call(node)
    sink = _in_sql_call(node)
    if not (sql or sink):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="SQL injection: query built from runtime data",
        severity="critical",
        description="SQL text is built from runtime data. Use placeholders and pass the values to Query/Exec.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-89",
        confidence=0.9 if sql and sink else 0.7 if sql else 0.6,
    )]


check.__ts_types__ = {"call_expression", "binary_expression", "assignment_statement"}
check.__ts_langs__ = {"go"}
