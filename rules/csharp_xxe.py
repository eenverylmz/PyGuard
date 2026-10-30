"""
C#: XML External Entity (XXE) detection (CWE-611).

Detects unsafe XML parsing configurations:
  - XmlDocument.XmlResolver set to non-null
  - new XmlTextReader(input) — inherently unsafe
  - doc.Load(xml) or doc.LoadXml(xml) with dynamic input

tree-sitter node types: assignment_expression, object_creation_expression,
                        invocation_expression
"""

import re

from core.csharp_parser import argument_values, is_string_literal
from core.result import Vulnerability

RULE_ID = "PYG124"
CWE = "CWE-611"

_METHOD_NODES = ("method_declaration", "constructor_declaration", "local_function_statement")
_HARDENED_RE = re.compile(r"DtdProcessing\.Prohibit|XmlResolver\s*=\s*null")


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _collect_identifiers(node, source_bytes: bytes, depth=0, max_depth=6):
    """Recursively collect all identifier texts from a node."""
    if depth > max_depth:
        return []
    results = []
    for child in node.children:
        if child.type == "identifier":
            results.append(source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace"))
        else:
            results.extend(_collect_identifiers(child, source_bytes, depth + 1, max_depth))
    return results


def _get_member_name(node, source_bytes: bytes) -> str:
    """Extract the member access chain from an invocation_expression's callee."""
    # The callee is the first child that's not the argument_list
    for child in node.children:
        if child.type == "argument_list":
            continue
        # Collect identifiers from the callee expression
        ids = _collect_identifiers(child, source_bytes)
        return ".".join(ids) if ids else ""
    return ""


def _has_non_literal_arg(node, source_bytes: bytes) -> bool:
    """Check if any argument is not a string literal."""
    return not all(is_string_literal(a) for a in argument_values(node))


def _hardened_in_scope(node, source_bytes: bytes) -> bool:
    """True when the enclosing method turns off DTD processing or the resolver."""
    while node.parent is not None and node.type not in _METHOD_NODES:
        node = node.parent
    return bool(_HARDENED_RE.search(_get_snippet(node, source_bytes)))


def check(node, ctx=None) -> list:
    findings = []
    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    snippet = _get_snippet(node, source_bytes)

    if node.type == "assignment_expression":
        # Check: doc.XmlResolver = something (not null)
        ids = _collect_identifiers(node, source_bytes)
        full_name = ".".join(ids)
        if "XmlResolver" in full_name and "null" not in snippet:
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="XXE: XmlResolver set to non-null",
                severity="high",
                description=(
                    "XmlDocument.XmlResolver is set to a non-null value. "
                    "Set XmlResolver = null to disable DTD processing."
                ),
                line=_get_line(node),
                code=snippet,
                cwe=CWE,
                language="csharp",
                confidence=0.85,
                file_path="",
            ))

    elif node.type == "object_creation_expression":
        # Check: new XmlTextReader(input)
        ids = _collect_identifiers(node, source_bytes)
        for tid in ids:
            if tid == "XmlTextReader":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="XXE: new XmlTextReader()",
                    severity="high",
                    description=(
                        "XmlTextReader processes DTDs by default, enabling XXE. "
                        "Use XmlReader.Create() with DtdProcessing.Prohibit."
                    ),
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.9,
                    file_path="",
                ))
                break

    elif node.type == "invocation_expression":
        member = _get_member_name(node, source_bytes)
        # Check: doc.LoadXml(xml), doc.Load(xml) with dynamic input
        if member.endswith("Load") or member.endswith("LoadXml"):
            if _has_non_literal_arg(node, source_bytes) and not _hardened_in_scope(node, source_bytes):
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"XXE: {member}() with dynamic input",
                    severity="high",
                    description=(
                        f"{member}() called with a non-literal argument. "
                        "Ensure XmlResolver is set to null before loading XML."
                    ),
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.7,
                    file_path="",
                ))

    return findings


check.__ts_types__ = {"assignment_expression", "object_creation_expression", "invocation_expression"}
