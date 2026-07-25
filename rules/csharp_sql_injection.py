"""
C#: SQL Injection detection (CWE-89).

Detects string concatenation/interpolation in SQL contexts:
  - Binary expressions (+) with string literals containing SQL keywords
    assigned to variables used in ExecuteScalar/ExecuteReader/ExecuteNonQuery
  - String interpolation ($"SELECT ... {userInput}") in SQL variable contexts
  - Direct concatenation passed to SqlCommand

tree-sitter node types: binary_expression, interpolated_string_expression,
                        local_declaration_statement, invocation_expression
"""

from core.result import Vulnerability

RULE_ID = "PYG120"
CWE = "CWE-89"

_SQL_KEYWORDS = {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "UNION", "ALTER", "CREATE", "EXEC", "EXECUTE"}

# Dangerous SQL execution methods
_SQL_METHODS = {"ExecuteScalar", "ExecuteReader", "ExecuteNonQuery", "ExecuteXmlReader", "ExecuteScalarAsync", "ExecuteReaderAsync", "ExecuteNonQueryAsync"}


def _get_line(node) -> int:
    return node.start_point[0] + 1


def _get_snippet(node, source_bytes: bytes) -> str:
    try:
        return source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace").strip()
    except Exception:
        return ""


def _contains_sql_keyword(text: str) -> bool:
    upper = text.upper()
    return any(kw in upper for kw in _SQL_KEYWORDS)


def _is_string_literal_node(node) -> bool:
    return node.type in ("string_literal", "string_literal_content")


def check(node, ctx=None) -> list:
    findings = []
    source_bytes = (ctx or {}).get("source_bytes", b"")
    if not source_bytes:
        return findings

    if node.type == "binary_expression":
        # Check for string concatenation: "SELECT ..." + userInput
        snippet = _get_snippet(node, source_bytes)
        if "+" in snippet and _contains_sql_keyword(snippet):
            # Check if either side is a string literal with SQL
            has_string_literal = False
            for child in node.children:
                if _is_string_literal_node(child):
                    child_text = source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
                    if _contains_sql_keyword(child_text):
                        has_string_literal = True
                        break
            if has_string_literal:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="SQL Injection: string concatenation in SQL",
                    severity="critical",
                    description=(
                        "SQL query built via string concatenation. "
                        "Use parameterized queries: cmd.Parameters.AddWithValue(\"@id\", userInput);"
                    ),
                    line=_get_line(node),
                    code=snippet,
                    cwe=CWE,
                    language="csharp",
                    confidence=0.85,
                    file_path="",
                ))

    elif node.type == "interpolated_string_expression":
        snippet = _get_snippet(node, source_bytes)
        if _contains_sql_keyword(snippet):
            findings.append(Vulnerability(
                rule_id=RULE_ID,
                name="SQL Injection: string interpolation in SQL",
                severity="critical",
                description=(
                    "SQL query built via string interpolation ($\"...{var}\"). "
                    "Use parameterized queries instead."
                ),
                line=_get_line(node),
                code=snippet,
                cwe=CWE,
                language="csharp",
                confidence=0.85,
                file_path="",
            ))

    elif node.type == "invocation_expression":
        # Check for SQL execution methods
        snippet = _get_snippet(node, source_bytes)
        for method in _SQL_METHODS:
            if method + "(" in snippet:
                # Check if the argument contains concatenation or is a variable
                for child in node.children:
                    if child.type == "argument_list":
                        arg_text = source_bytes[child.start_byte:child.end_byte].decode("utf8", errors="replace")
                        if "+" in arg_text or "$" in arg_text or "{" in arg_text:
                            findings.append(Vulnerability(
                                rule_id=RULE_ID,
                                name=f"SQL Injection: {method}() with dynamic query",
                                severity="critical",
                                description=(
                                    f"{method}() called with a dynamically-built query. "
                                    "Use parameterized queries."
                                ),
                                line=_get_line(node),
                                code=snippet,
                                cwe=CWE,
                                language="csharp",
                                confidence=0.8,
                                file_path="",
                            ))
                            break
                break

    return findings


check.__ts_types__ = {"binary_expression", "interpolated_string_expression", "invocation_expression"}
