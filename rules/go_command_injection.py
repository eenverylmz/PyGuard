"""Go: exec.Command through a shell, or with a non-constant program (CWE-78)."""

import re

from core.go_parser import argument_values, callee, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG300"
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"}
_SHELL_FLAG_RE = re.compile(r"-[a-zA-Z]*c[a-zA-Z]*$|/[cC]$|-Command$")  # -c anywhere in a cluster: -ec, -lc, -ce


def _literal(node) -> str:
    return text(node).strip('"`')


def check(node, ctx=None) -> list:
    # shortcut: a renamed import of os/exec is missed, resolve import_spec names if that shows up
    name = callee(node)
    if name == "exec.Command":
        args = argument_values(node)
    elif name == "exec.CommandContext":
        args = argument_values(node)[1:]
    else:
        return []
    if not args:
        return []

    if not is_constant(args[0]):
        severity, confidence, title = "high", 0.6, "non-constant program"
    elif _literal(args[0]).rsplit("/", 1)[-1] in _SHELLS and (
            any(a.type == "variadic_argument" for a in args)  # the flag and command may be in the spread
            or (len(args) > 2 and _SHELL_FLAG_RE.match(_literal(args[1]))
                and not all(is_constant(a) for a in args[2:]))):
        severity, confidence, title = "critical", 0.9, "non-constant shell command"
    else:
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"Command injection: {name}() with a {title}",
        severity=severity,
        description="The command is built from runtime data. Call the program directly with a fixed name and validated arguments.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-78",
        confidence=confidence,
    )]


check.__ts_types__ = {"call_expression"}
check.__ts_langs__ = {"go"}
