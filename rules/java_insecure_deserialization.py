"""Java: ObjectInputStream.readObject() (CWE-502)."""

import re

from core.java_parser import text
from core.result import Vulnerability

RULE_ID = "PYG252"
_STREAM_VAR_RE = re.compile(r"\bObjectInputStream\s+(\w+)|(\w+)\s*=\s*new\s+(?:java\.io\.)?ObjectInputStream\b")
_SINKS = ("readObject", "readUnshared")


def _is_stream(receiver, ctx) -> bool:
    if receiver is None:
        return False
    if "_stream_vars" not in ctx:
        ctx["_stream_vars"] = {a or b for a, b in _STREAM_VAR_RE.findall(ctx.get("source_code", ""))}
    name = text(receiver)
    return name.startswith(("new ObjectInputStream(", "new java.io.ObjectInputStream(")) or name in ctx["_stream_vars"]


def _in_serialization_hook(node) -> bool:
    """A class's own private void readObject(ObjectInputStream) only runs inside an outer deserialization."""
    while node is not None:
        if node.type == "method_declaration":
            params = node.child_by_field_name("parameters").named_children
            return (text(node.child_by_field_name("name")) == "readObject"
                    and node.child_by_field_name("type").type == "void_type"
                    and any(c.type == "modifiers" and "private" in text(c).split() for c in node.children)
                    and len(params) == 1
                    and text(params[0].child_by_field_name("type")).endswith("ObjectInputStream"))
        node = node.parent
    return False


def check(node, ctx=None) -> list:
    if (text(node.child_by_field_name("name")) not in _SINKS
            or not _is_stream(node.child_by_field_name("object"), ctx)
            or _in_serialization_hook(node)):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="Insecure deserialization: ObjectInputStream.readObject()",
        severity="high",
        description="Deserializing untrusted bytes can execute gadget chains. Set an ObjectInputFilter or use a data format such as JSON.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-502",
        confidence=0.8,
    )]


check.__ts_types__ = {"method_invocation"}
check.__ts_langs__ = {"java"}
