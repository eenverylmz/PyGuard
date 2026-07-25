"""
C/C++: Path traversal via file operations (CWE-22).

Detects fopen, open, ifstream, etc. where the filename/path
argument is not a string literal.

tree-sitter node types: call_expression, declaration
"""

from core.result import Vulnerability

RULE_ID = "PYG113"
CWE = "CWE-22"

_FILE_OPEN_FUNCTIONS = {"fopen", "open", "openat", "freopen", "fopen_s"}
_STREAM_CTORS = {"ifstream", "ofstream", "fstream"}


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _extract_name_from_call(node, source_bytes: bytes) -> str:
    """Extract function name from a call_expression."""
    for child in node.children:
        if child.type == "identifier":
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
        if child.type == "qualified_identifier":
            for sub in child.children:
                if sub.type == "identifier":
                    return source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace")
    return ""


def _is_first_arg_dynamic_call(node, source_bytes: bytes) -> bool:
    """For call_expression: check if first arg is not a string literal."""
    for child in node.children:
        if child.type == "argument_list":
            for arg in child.children:
                if arg.type not in ("(", ",", ")"):
                    return arg.type not in ("string_literal", "concatenated_string", "raw_string_literal")
    return False


def _extract_type_name(node, source_bytes: bytes) -> str:
    """Extract type name from a declaration node (handles qualified_identifier)."""
    for child in node.children:
        if child.type == "qualified_identifier":
            for sub in child.children:
                if sub.type in ("type_identifier", "identifier"):
                    return source_bytes[sub.start_byte:sub.end_byte].decode("utf8", errors="replace")
        if child.type in ("type_identifier", "identifier"):
            return source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
    return ""


def _has_dynamic_params(node) -> bool:
    """
    For declaration nodes with function_declarator (constructor calls):
    check if the parameter list contains a non-literal argument.
    Handles: std::ifstream f(path);
    """
    for child in node.children:
        if child.type == "function_declarator":
            for sub in child.children:
                if sub.type == "parameter_list":
                    for param in sub.children:
                        if param.type not in ("(", ")", ","):
                            if param.type == "parameter_declaration":
                                # Check children: if it has an identifier/pointer_declarator
                                # as a declarator (not just a type), it's dynamic
                                has_declarator = False
                                for pchild in param.children:
                                    if pchild.type in ("identifier", "pointer_declarator",
                                                        "reference_declarator"):
                                        has_declarator = True
                                        break
                                if has_declarator:
                                    return True
                                # If parameter_declaration only has type_identifier,
                                # the "type" is actually the variable name (untyped param)
                                # e.g., "path" in: std::ifstream f(path);
                                # This is dynamic — it's a variable being passed
                                if len(param.children) == 1:
                                    return True
                                # Multiple children but all types — could still be dynamic
                                # Check if any child looks like a variable name (not a known type)
                                for pchild in param.children:
                                    if pchild.type == "identifier":
                                        return True
                            elif param.type == "identifier":
                                # Bare identifier in parameter list
                                return True
    return False


def check(node, ctx=None) -> list:
    findings = []
    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    language = (ctx or {}).get("language", "c")

    if node.type == "call_expression":
        callee = _extract_name_from_call(node, source_bytes)
        if callee in _FILE_OPEN_FUNCTIONS and _is_first_arg_dynamic_call(node, source_bytes):
            findings.append(_make_finding(
                "User-controlled path to file operation. Validate and sanitize the path.",
                node, source_bytes, language
            ))

    elif node.type == "declaration":
        type_name = _extract_type_name(node, source_bytes)
        # Check: stream constructors (std::ifstream f(path))
        if type_name in _STREAM_CTORS:
            if _has_dynamic_params(node):
                findings.append(_make_finding(
                    f"std::{type_name} initialized with non-literal path. Can lead to path traversal.",
                    node, source_bytes, language
                ))
        # Check: init_declarator with function call pattern (e.g., FILE *f = fopen(path, "r"))
        else:
            snippet = _get_snippet(node, source_bytes)
            for func in _FILE_OPEN_FUNCTIONS:
                if func + "(" in snippet and "fopen(\"" not in snippet:
                    findings.append(_make_finding(
                        f"User-controlled path to {func}(). Validate and sanitize the path.",
                        node, source_bytes, language
                    ))
                    break

    return findings


def _make_finding(description, node, source_bytes, language):
    return Vulnerability(
        rule_id=RULE_ID,
        name="Path traversal detected",
        severity="high",
        description=description,
        line=node.start_point[0] + 1,
        code=source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip(),
        cwe=CWE,
        language=language,
        confidence=0.75,
        file_path="",
    )


check.__ts_types__ = {"call_expression", "declaration"}
