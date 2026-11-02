"""Java: Runtime.exec and ProcessBuilder with a non-constant command (CWE-78)."""

import re

from core.java_parser import argument_values, confidence, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG250"
_RUNTIME_VAR_RE = re.compile(r"\bRuntime\s+(\w+)\s*=|(\w+)\s*=\s*(?:java\.lang\.)?Runtime\.getRuntime\(\)")
_BUILDER_VAR_RE = re.compile(r"\bProcessBuilder\s+(\w+)|(\w+)\s*=\s*new\s+(?:java\.lang\.)?ProcessBuilder\b")
_FQN = "java.lang."


def _vars(ctx, key, pattern) -> set:
    if key not in ctx:
        ctx[key] = {a or b for a, b in pattern.findall(ctx.get("source_code", ""))}
    return ctx[key]


def _is_runtime(receiver, ctx) -> bool:
    if receiver is None:
        return False
    name = text(receiver).removeprefix(_FQN)
    return name == "Runtime.getRuntime()" or name in _vars(ctx, "_runtime_vars", _RUNTIME_VAR_RE)


def _is_builder(receiver, ctx) -> bool:
    if receiver is None:
        return False
    name = text(receiver)
    return name.startswith(("new ProcessBuilder(", f"new {_FQN}ProcessBuilder(")) or name in _vars(ctx, "_builder_vars", _BUILDER_VAR_RE)


def check(node, ctx=None) -> list:
    if node.type == "object_creation_expression":
        if text(node.child_by_field_name("type")).removeprefix(_FQN) != "ProcessBuilder":
            return []
        name = "ProcessBuilder"
        dynamic = [a for a in argument_values(node) if not is_constant(a)]
    elif text(node.child_by_field_name("name")) == "command" and _is_builder(node.child_by_field_name("object"), ctx):
        name = "ProcessBuilder.command()"
        dynamic = [a for a in argument_values(node) if not is_constant(a)]
    else:
        if text(node.child_by_field_name("name")) != "exec" or not _is_runtime(node.child_by_field_name("object"), ctx):
            return []
        name = "Runtime.exec()"
        dynamic = [a for a in argument_values(node)[:1] if not is_constant(a)]

    if not dynamic:
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"Command injection: {name} with a non-constant command",
        severity="critical",
        description="The command is built from runtime data. Pass a fixed program with validated arguments.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-78",
        confidence=confidence(dynamic[0]),
    )]


check.__ts_types__ = {"method_invocation", "object_creation_expression"}
check.__ts_langs__ = {"java"}
