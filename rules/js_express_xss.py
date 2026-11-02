"""JS/TS: Express/Node response body built from runtime data (CWE-79).

res.send() with a string answers text/html, so request data in it runs as markup.
"""

import re

from core.javascript_parser import argument_values, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG204"
_SINKS = {"send", "write", "end"}
# shortcut: the handler's response is recognised by its conventional name; a renamed parameter is missed
_RESPONSE_RE = re.compile(r"^(?:res|response)\b")
_REQUEST_RE = re.compile(r"^(?:req|request)\.")


def _built(node) -> bool:
    """A template with substitutions or a + concatenation: a string assembled at runtime."""
    if node.type == "template_string":
        return any(c.type == "template_substitution" for c in node.children)
    return node.type == "binary_expression" and node.child_by_field_name("operator").type == "+"


def check(node, ctx=None) -> list:
    callee = node.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return []
    if text(callee.child_by_field_name("property")) not in _SINKS:
        return []
    if not _RESPONSE_RE.match(text(callee.child_by_field_name("object"))):
        return []
    args = argument_values(node)
    if not args or is_constant(args[0]):
        return []

    body = args[0]
    # shortcut: a bare variable may hold an object, which Express sends as JSON; only built strings and request fields report
    if _built(body):
        confidence = 0.9 if "<" in text(body) else 0.7
    elif _REQUEST_RE.match(text(body)):
        confidence = 0.9
    else:
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="XSS: response body built from request data",
        severity="high",
        description="A string response is served as HTML. Escape the values, render a template with auto-escaping, or send JSON.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-79",
        confidence=confidence,
    )]


check.__ts_types__ = {"call_expression"}
check.__ts_langs__ = {"javascript", "typescript"}
