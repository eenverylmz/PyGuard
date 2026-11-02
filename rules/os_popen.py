import ast
from core.AST_parser import resolve_call_name
from core import taint
from core.result import Vulnerability

RULE_ID = "PYG026"

def check(node: ast.Call, ctx=None) -> list:
    if resolve_call_name(node, (ctx or {}).get("import_aliases")) != "os.popen":
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="Use of os.popen()",
        severity="high",
        description="os.popen() executes shell commands and is vulnerable to command injection. Use subprocess with shell=False.",
        line=getattr(node, "lineno", 1),
        cwe="CWE 78",
        confidence=taint.arg_confidence(node, ctx),
        code="",
    )]
