"""JS/TS: eval() and the Function constructor with a non-constant argument (CWE-95)."""

from core.javascript_parser import argument_values, confidence, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG200"
_EVAL_CALLEES = {"eval", "window.eval", "globalThis.eval", "global.eval", "Function"}


def check(node, ctx=None) -> list:
    callee = node.child_by_field_name("constructor" if node.type == "new_expression" else "function")
    if callee is None or text(callee) not in (("Function",) if node.type == "new_expression" else _EVAL_CALLEES):
        return []

    dynamic = [a for a in argument_values(node) if not is_constant(a)]
    if not dynamic:
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"Code injection: {text(callee)}() with a non-constant argument",
        severity="critical",
        description="Dynamic code is built from runtime data and executed. Parse data with JSON.parse or dispatch through a lookup table.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-95",
        confidence=confidence(dynamic[0]),
    )]


check.__ts_types__ = {"call_expression", "new_expression"}
check.__ts_langs__ = {"javascript", "typescript"}
