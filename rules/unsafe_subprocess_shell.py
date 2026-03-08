import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG004"

def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if isinstance(node, ast.Call):
        call_name = resolve_call_name(node, aliases)

        if call_name in ("subprocess.run", "subprocess.Popen", "subprocess.call"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append(
                        Vulnerability(
                            rule_id=RULE_ID,
                            name="Unsafe subprocess usage with shell=True",
                            severity="high",
                            description="Using subprocess with shell=True may lead to command injection vulnerabilities.",
                            line=getattr(node, "lineno", 1),
                            cwe="CWE 78",
                            code=""
                        )
                    )

    return findings
