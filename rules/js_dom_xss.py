"""JS/TS: innerHTML/outerHTML assignment, insertAdjacentHTML and document.write with non-constant content (CWE-79)."""

import re

from core.javascript_parser import argument_values, confidence, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG201"
_WRITES = {"document.write", "document.writeln", "window.document.write", "window.document.writeln"}
_SANITIZER_RE = re.compile(r"(^|\.)sanitize$")


def _sink_value(node):
    """Return (sink name, assigned or written expression) or None."""
    if node.type == "call_expression":
        name = text(node.child_by_field_name("function"))
        args = argument_values(node)
        if name in _WRITES and args:
            return name, args[0]
        callee = node.child_by_field_name("function")
        if callee.type == "member_expression" and text(callee.child_by_field_name("property")) == "insertAdjacentHTML" and len(args) > 1:
            return "insertAdjacentHTML", args[1]
        return None

    left = node.child_by_field_name("left")
    if left.type != "member_expression":
        return None
    prop = text(left.child_by_field_name("property"))
    return (prop, node.child_by_field_name("right")) if prop in ("innerHTML", "outerHTML") else None


def check(node, ctx=None) -> list:
    sink = _sink_value(node)
    if sink is None or is_constant(sink[1]):
        return []

    name, value = sink
    if value.type == "call_expression" and _SANITIZER_RE.search(text(value.child_by_field_name("function"))):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"DOM XSS: non-constant content written through {name}",
        severity="high",
        description="HTML built from runtime data reaches the DOM. Use textContent, or sanitize with DOMPurify.sanitize().",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-79",
        confidence=confidence(value),
    )]


check.__ts_types__ = {"assignment_expression", "augmented_assignment_expression", "call_expression"}
check.__ts_langs__ = {"javascript", "typescript"}
