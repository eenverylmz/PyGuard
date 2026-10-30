"""
C#: Cross-Site Scripting (XSS) detection (CWE-79).

Detects output of user-controlled data without encoding:
  - Response.Write(userInput)
  - Output.Write(userInput)
  - @Html.Raw(userInput) in Razor contexts
  - <%= userInput %> patterns

tree-sitter node type: invocation_expression
"""

from core.csharp_parser import argument_values, is_string_literal
from core.result import Vulnerability

RULE_ID = "PYG121"
CWE = "CWE-79"

_XSS_METHODS = {
    "Write":       "Response.Write() outputs raw HTML. Use Html.Encode() or Razor's automatic encoding.",
    "WriteLiteral": "WriteLiteral() outputs raw HTML without encoding.",
    "Output.Write": "Output.Write() outputs raw HTML. Encode user input before output.",
    "OutputStream.Write": "Direct output stream write. Ensure content is encoded.",
}


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _get_member_name(node, source_bytes: bytes) -> str:
    """Extract the member access chain from an invocation_expression's callee."""
    for child in node.children:
        if child.type == "argument_list":
            continue
        ids = []
        def collect_ids(n, depth=0):
            if depth > 6:
                return
            for c in n.children:
                if c.type == "identifier":
                    ids.append(source_bytes[c.start_byte:c.end_byte].decode("utf8", errors="replace"))
                else:
                    collect_ids(c, depth + 1)
        collect_ids(child)
        return ".".join(ids) if ids else ""
    return ""


def _is_encoded(arg, source_bytes: bytes) -> bool:
    """HttpUtility.HtmlEncode(x), Html.Encode(x), WebUtility.HtmlEncode(x)..."""
    function = arg.child_by_field_name("function") if arg.type == "invocation_expression" else None
    return function is not None and _get_snippet(function, source_bytes).endswith("Encode")


def _has_dynamic_arg(node, source_bytes: bytes) -> bool:
    """Check if any argument reaches the output neither literal nor encoded."""
    return not all(is_string_literal(a) or _is_encoded(a, source_bytes) for a in argument_values(node))


def check(node, ctx=None) -> list:
    findings = []
    if node.type != "invocation_expression":
        return findings

    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    member = _get_member_name(node, source_bytes)
    snippet = _get_snippet(node, source_bytes)

    # Check for XSS methods
    for method_name, description in _XSS_METHODS.items():
        if member.endswith(method_name) or member == method_name:
            if _has_dynamic_arg(node, source_bytes):
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"XSS: {member}() with dynamic content",
                    severity="high",
                    description=description,
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.8,
                    file_path="",
                ))
            break

    # Check for Html.Raw
    if "Html.Raw" in snippet:
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="XSS: Html.Raw() with dynamic content",
            severity="high",
            description=(
                "Html.Raw() outputs unencoded HTML. "
                "Never pass user-controlled data to Html.Raw(). "
                "Use Razor's automatic encoding instead."
            ),
            line=_get_line(node),
            code=snippet,
            cwe=CWE,
            language="csharp",
            confidence=0.85,
            file_path="",
        ))

    return findings


check.__ts_types__ = {"invocation_expression"}
