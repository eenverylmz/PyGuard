"""JS/TS: child_process exec/execSync, or spawn/spawnSync with a shell, given a non-constant command (CWE-78).

The callee is resolved through the file's imports: RegExp.prototype.exec shares
the name and must not fire.
"""

import re

from core.javascript_parser import argument_values, confidence, is_constant, text
from core.result import Vulnerability

RULE_ID = "PYG202"
_SINKS = ("exec", "execSync", "spawn", "spawnSync")
_SHELL_ONLY = ("spawn", "spawnSync")  # sinks only with a truthy `shell` option
_FALSY = {"false", "null", "undefined", "0", "''", '""', "!1"}
_MODULE = r"""['"](?:node:)?child_process['"]"""
_IMPORT_RE = re.compile(rf"import\s+(?:\*\s+as\s+)?(\w+)\s*(?:,\s*\{{[^{{}}]{{0,500}}\}}\s*)?from\s+{_MODULE}")
_NAMED_IMPORT_RE = re.compile(rf"\{{([^{{}}]{{0,500}})\}}\s*from\s+{_MODULE}")
# name or {destructuring} = [await] [promisify(] module-or-name [.member]
_ASSIGN_RE = re.compile(
    r"(?:\b(\w+)|\{([^{}]{0,500})\})\s*=\s*(?:await\s+)?(?:(?:\w+\.|require\(['\"](?:node:)?util['\"]\)\.)?promisify\(\s*)?"
    rf"((?:require|import)\(\s*{_MODULE}\s*\)|\w+)(?:\s*\.\s*(\w+))?"
)
_DIRECT_RE = re.compile(rf"^require\(\s*{_MODULE}\s*\)$")


def _named(group: str) -> dict:
    """{local name: sink} for `{ exec, execSync: run }` or `{ exec as run }`."""
    pairs = (re.split(r"\s*(?::|\bas\b)\s*", item.strip()) for item in group.split(","))
    return {parts[-1]: parts[0] for parts in pairs if parts[0] in _SINKS}


def _bindings(ctx) -> tuple:
    """(names bound to the module, {local name: sink function}), parsed once per file.

    shortcut: bindings are text matches for the whole file, so shadowing is ignored and a
    binding passed through a function or another module is missed; resolve them on the CST if that matters.
    """
    if "_child_process" not in ctx:
        source = ctx.get("source_code", "")
        modules = {"child_process"} | set(_IMPORT_RE.findall(source))
        functions = {}
        for group in _NAMED_IMPORT_RE.findall(source):
            functions.update(_named(group))
        # In source order, so `const cp = require(...)` resolves `const run = cp.exec` and `const r2 = run`
        for m in _ASSIGN_RE.finditer(source):
            name, group, base, member = m.groups()
            is_module = base in modules or base.startswith(("require(", "import("))
            if group is not None:
                if is_module and member is None:
                    functions.update(_named(group))
            elif is_module and member is None:
                modules.add(name)
            elif is_module and member in _SINKS:
                functions[name] = member
            elif base in functions and member is None:
                functions[name] = functions[base]
        ctx["_child_process"] = (modules, functions)
    return ctx["_child_process"]


def _sink(callee, ctx):
    """The child_process function name the callee resolves to, or None."""
    modules, functions = _bindings(ctx)
    if callee.type == "identifier":
        return functions.get(text(callee))
    if callee.type == "member_expression" and text(callee.child_by_field_name("property")) in _SINKS:
        receiver = text(callee.child_by_field_name("object"))
        if receiver in modules or _DIRECT_RE.match(receiver):
            return text(callee.child_by_field_name("property"))
    return None


def _uses_shell(args) -> bool:
    """True when the last argument is an object literal whose `shell` is not a falsy literal.

    A constant string such as "/bin/sh" also runs a shell, so it counts.
    shortcut: options passed as a variable (`spawn(cmd, opts)`) or spread are not resolved, so they never report;
    track the object binding if that pattern shows up.
    """
    options = args[-1]
    while options.type in ("parenthesized_expression", "as_expression", "satisfies_expression") and options.named_children:
        options = options.named_children[0]  # `{ shell: true } as SpawnOptions` in TypeScript
    if options.type != "object":
        return False
    for prop in options.named_children:
        if prop.type == "shorthand_property_identifier" and text(prop) == "shell":
            return True
        if prop.type == "pair" and text(prop.child_by_field_name("key")).strip("'\"") == "shell":
            return text(prop.child_by_field_name("value")) not in _FALSY
    return False


def _constant(node) -> bool:
    if node.type == "array":
        return all(_constant(c) for c in node.named_children if c.type != "comment")
    return is_constant(node)


def check(node, ctx=None) -> list:
    args = argument_values(node)
    if not args:
        return []
    sink = _sink(node.child_by_field_name("function"), ctx)
    if sink is None:
        return []
    if sink in _SHELL_ONLY:
        # With a shell, Node joins the command and its argument array into one shell string
        if not _uses_shell(args):
            return []
        tainted = next((a for a in args[:-1] if not _constant(a)), None)
    else:
        tainted = None if is_constant(args[0]) else args[0]
    if tainted is None:
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"Command injection: child_process {sink} with a non-constant shell command",
        severity="critical",
        description="The command string runs through a shell. Use execFile, or spawn without `shell`, with an argument array.",
        line=node.start_point[0] + 1,
        code="",
        cwe="CWE-78",
        confidence=confidence(tainted),
    )]


check.__ts_types__ = {"call_expression"}
check.__ts_langs__ = {"javascript", "typescript"}
