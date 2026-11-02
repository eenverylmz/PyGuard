"""Java: SQL built by concatenation, +=, String helpers or a StringBuilder (CWE-89)."""

import re

from core.generic_scanner import DB_RECEIVER_RE, builds_sql, in_message_call
from core.java_parser import argument_values, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG251"
_SINKS = {"execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall",
          "createQuery", "createNativeQuery"}
# Names shared with non-SQL APIs (Executor.execute, Lucene/Criteria createQuery) need a DB-looking receiver
_RECEIVER_SINKS = {"execute", "createQuery", "createNativeQuery"}
_JPA_RECEIVER_RE = re.compile(r"(?i)(?:^|\.)em$|entitymanager$")


def _in_sql_call(node) -> bool:
    args = node.parent
    if args.type != "argument_list" or args.parent.type != "method_invocation":
        return False
    name = text(args.parent.child_by_field_name("name"))
    if name in _RECEIVER_SINKS:
        receiver = args.parent.child_by_field_name("object")
        return receiver is not None and any(r.search(text(receiver)) for r in (DB_RECEIVER_RE, _JPA_RECEIVER_RE))
    return name in _SINKS


def _built(node):
    """Text that holds the SQL when node adds runtime data to a string, else None."""
    if node.type == "binary_expression":
        if node.child_by_field_name("operator").type != "+" or node.parent.type == "binary_expression":
            return None  # only the outermost + of a chain reports
        return None if is_constant(node) else text(node)
    if node.type == "assignment_expression":
        if node.child_by_field_name("operator").type != "+=" or is_constant(node.child_by_field_name("right")):
            return None
        return text(node)

    args = argument_values(node)
    if not args or all(is_constant(a) for a in args):
        return None
    if text(node).startswith("String.format("):
        return text(args[0])
    if text(node).startswith("String.join(") and len(args) > 1:
        return text(args[1])
    receiver = node.child_by_field_name("object")
    name = text(node.child_by_field_name("name"))
    if receiver is None or name not in ("formatted", "concat", "append"):
        return None
    # sb.append("SELECT ...").append(x) and new StringBuilder("SELECT ...").append(x): the literal is the first argument
    return text(receiver).split("(", 1)[-1] if name == "append" else text(receiver)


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
        description="SQL text is built from runtime data. Use a PreparedStatement with ? placeholders.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-89",
        confidence=0.9 if sql and sink else 0.7 if sql else 0.6,
    )]


check.__ts_types__ = {"binary_expression", "method_invocation", "assignment_expression"}
check.__ts_langs__ = {"java"}
