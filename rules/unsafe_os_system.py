import ast
import re
from core import taint
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG009"

_EXEC_CALL_RE = re.compile(r"os\.(system|(spawn|exec)[lv]p?e?)$")

def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if isinstance(node, ast.Call):
        call_name = resolve_call_name(node, aliases)

        if _EXEC_CALL_RE.match(call_name):
            findings.append(
                Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Unsafe {call_name}() Usage",
                    severity="high",
                    description=f"Use of {call_name}() may lead to command injection vulnerabilities.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 78",
                    confidence=taint.arg_confidence(node, ctx),
                    code=""
                )
            )

    return findings
