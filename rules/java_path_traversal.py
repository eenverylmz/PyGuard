"""Java: a file path built from runtime data (CWE-22).

Reports Paths.get / Path.of / new File and the file stream constructors when a path part
comes from runtime data, unless the method checks the result with normalize() and startsWith().
"""

import re

from core.java_parser import argument_values, text
from core.result import Vulnerability

RULE_ID = "PYG253"
_CALLS = {"Paths.get", "Path.of", "java.nio.file.Paths.get", "java.nio.file.Path.of"}
_TYPES = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile"}
_CONSTANT_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")  # static final by convention


def _runtime(node) -> bool:
    """True when node reads something other than literals and CONSTANT_NAMES."""
    if node.type in ("method_invocation", "array_access", "object_creation_expression"):
        return True
    if node.type == "identifier":
        return not _CONSTANT_NAME_RE.match(text(node))
    return any(_runtime(c) for c in node.named_children)


def _validated(node) -> bool:
    """The enclosing method normalizes the path and checks its prefix."""
    while node is not None and node.type not in ("method_declaration", "constructor_declaration"):
        node = node.parent
    # shortcut: any normalize()+startsWith() in the method counts, not only on this path
    return node is not None and "normalize()" in text(node) and ".startsWith(" in text(node)


def _tainted_part(args):
    """The argument that makes the path dynamic, or None. A lone variable is not enough:
    it is usually a path chosen elsewhere, so only concatenations and child parts report."""
    for i, arg in enumerate(args):
        concatenated = arg.type == "binary_expression" and arg.child_by_field_name("operator").type == "+"
        if (concatenated or i > 0) and _runtime(arg):
            return arg
    return None


def check(node, ctx=None) -> list:
    if node.type == "object_creation_expression":
        name = text(node.child_by_field_name("type")).removeprefix("java.io.")
        if name not in _TYPES:
            return []
        sink = f"new {name}()"
    else:
        receiver = node.child_by_field_name("object")
        name = (text(receiver) + "." if receiver is not None else "") + text(node.child_by_field_name("name"))
        if name not in _CALLS:
            return []
        sink = name.removeprefix("java.nio.file.") + "()"

    part = _tainted_part(argument_values(node))
    if part is None or _validated(node):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"Path traversal: {sink} with a path built from runtime data",
        severity="high",
        description="'../' in the input escapes the intended directory. Normalize the path and check it still starts with the base directory.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-22",
        confidence=0.9 if part.type == "binary_expression" else 0.7,
    )]


check.__ts_types__ = {"method_invocation", "object_creation_expression"}
check.__ts_langs__ = {"java"}
