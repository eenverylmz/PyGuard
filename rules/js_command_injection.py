"""JS/TS: child_process exec/execSync with a non-constant command (CWE-78).

The callee is resolved through the file's imports: RegExp.prototype.exec shares
the name and must not fire.
"""

import re

from core.javascript_parser import argument_values, confidence, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG202"
_SINKS = ("exec", "execSync")
_MODULE = r"""['"](?:node:)?child_process['"]"""
_IMPORT_RE = re.compile(rf"import\s+(?:\*\s+as\s+)?(\w+)\s*(?:,\s*\{{[^{{}}]{{0,500}}\}}\s*)?from\s+{_MODULE}")
_NAMED_IMPORT_RE = re.compile(rf"\{{([^{{}}]{{0,500}})\}}\s*from\s+{_MODULE}")
# name or {destructuring} = [await] [promisify(] module-or-name [.member]
_ASSIGN_RE = re.compile(
    r"(?:\b(\w+)|\{([^{}]{0,500})\})\s*=\s*(?:await\s+)?(?:(?:\w+\.|require\(['\"](?:node:)?util['\"]\)\.)?promisify\(\s*)?"
    rf"((?:require|import)\(\s*{_MODULE}\s*\)|\w+)(?:\s*\.\s*(\w+))?"
)
_DIRECT_RE = re.compile(rf"^require\(\s*{_MODULE}\s*\)$")


def _named(group: str) -> set:
    """Local names of the exec functions in `{ exec, execSync: run }` or `{ exec as run }`."""
    pairs = (re.split(r"\s*(?::|\bas\b)\s*", item.strip()) for item in group.split(","))
    return {parts[-1] for parts in pairs if parts[0] in _SINKS}


def _bindings(ctx) -> tuple:
    """(names bound to the module, local names of its exec functions), parsed once per file.

    shortcut: bindings are text matches for the whole file, so shadowing is ignored and a
    binding passed through a function or another module is missed; resolve them on the CST if that matters.
    """
    if "_child_process" not in ctx:
        source = ctx.get("source_code", "")
        modules = {"child_process"} | set(_IMPORT_RE.findall(source))
        functions = set()
        for group in _NAMED_IMPORT_RE.findall(source):
            functions |= _named(group)
        # In source order, so `const cp = require(...)` resolves `const run = cp.exec` and `const r2 = run`
        for m in _ASSIGN_RE.finditer(source):
            name, group, base, member = m.groups()
            is_module = base in modules or base.startswith(("require(", "import("))
            if group is not None:
                if is_module and member is None:
                    functions |= _named(group)
            elif is_module and member is None:
                modules.add(name)
            elif (is_module and member in _SINKS) or (base in functions and member is None):
                functions.add(name)
        ctx["_child_process"] = (modules, functions)
    return ctx["_child_process"]


def _is_sink(callee, ctx) -> bool:
    modules, functions = _bindings(ctx)
    if callee.type == "identifier":
        return text(callee) in functions
    if callee.type == "member_expression" and text(callee.child_by_field_name("property")) in _SINKS:
        receiver = text(callee.child_by_field_name("object"))
        return receiver in modules or _DIRECT_RE.match(receiver) is not None
    return False


def check(node, ctx=None) -> list:
    args = argument_values(node)
    if not args or is_constant(args[0]) or not _is_sink(node.child_by_field_name("function"), ctx):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name="Command injection: child_process exec with a non-constant command",
        severity="critical",
        description="The command string runs through a shell. Use execFile or spawn with an argument array.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-78",
        confidence=confidence(args[0]),
    )]


check.__ts_types__ = {"call_expression"}
check.__ts_langs__ = {"javascript", "typescript"}
