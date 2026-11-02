"""JS/TS: SQL built by concatenation, += or template substitution (CWE-89)."""

from core.generic_scanner import DB_RECEIVER_RE, builds_sql, in_message_call
from core.javascript_parser import chain_top, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG203"


def _in_query_call(node) -> bool:
    if node.parent.type != "arguments":
        return False
    callee = node.parent.parent.child_by_field_name("function")
    # `new X(...)` has arguments but no function field
    return (callee is not None and callee.type == "member_expression"
            and text(callee.child_by_field_name("property")) in ("query", "raw")
            and DB_RECEIVER_RE.search(text(callee.child_by_field_name("object"))) is not None)


def _qualifies(node, ctx) -> tuple:
    built = text(node)
    return builds_sql(built, ctx) and not in_message_call(node), _in_query_call(node)


def check(node, ctx=None) -> list:
    if node.type == "augmented_assignment_expression":
        if node.child_by_field_name("operator").type != "+=" or is_constant(node.child_by_field_name("right")):
            return []
    elif node.type == "binary_expression":
        if node.child_by_field_name("operator").type != "+" or node.parent.type == "binary_expression":
            return []  # only the outermost + of a chain reports
    elif node.parent.type == "call_expression":
        return []  # tagged template: the tag receives the values separately, as sql`...` libraries do
    if is_constant(node):
        return []

    sql, sink = _qualifies(node, ctx)
    if not (sql or sink):
        return []
    top = chain_top(node)
    if top is not node and any(_qualifies(top, ctx)):
        return []  # a template or parenthesized part of a chain that reports as a whole

    return [Vulnerability(
        rule_id=RULE_ID,
        name="SQL injection: query built from runtime data",
        severity="critical",
        description="SQL text is concatenated with runtime data. Use placeholders and pass the values separately.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-89",
        confidence=0.9 if sql and sink else 0.7 if sql else 0.6,
    )]


check.__ts_types__ = {"binary_expression", "template_string", "augmented_assignment_expression"}
check.__ts_langs__ = {"javascript", "typescript"}
