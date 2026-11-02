import ast
from core import taint
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG004"

_SHELL_ARG_CALLS = {
    "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_output", "subprocess.check_call",
}
_ALWAYS_SHELL_CALLS = {"subprocess.getoutput", "subprocess.getstatusoutput"}

def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if isinstance(node, ast.Call):
        call_name = resolve_call_name(node, aliases)

        shell = call_name in _ALWAYS_SHELL_CALLS or (call_name in _SHELL_ARG_CALLS and any(
            kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and not kw.value.value)
            for kw in node.keywords
        ))
        if shell:
            findings.append(
                Vulnerability(
                    rule_id=RULE_ID,
                    name="Unsafe subprocess usage with shell=True",
                    severity="high",
                    description="Using subprocess with shell=True may lead to command injection vulnerabilities.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 78",
                    confidence=taint.arg_confidence(node, ctx),
                    code=""
                )
            )

    return findings
