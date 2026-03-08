import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG009"

def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if isinstance(node, ast.Call):
        call_name = resolve_call_name(node, aliases)

        if call_name == "os.system":
            findings.append(
                Vulnerability(
                    rule_id=RULE_ID,
                    name="Unsafe os.system() Usage",
                    severity="high",
                    description="Use of os.system() may lead to command injection vulnerabilities.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 78",
                    code=""
                )
            )

    return findings
