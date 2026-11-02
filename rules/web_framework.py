"""Django/Flask misconfiguration: debug mode, CSRF off, mark_safe/Markup, ALLOWED_HOSTS wildcard."""
import ast
from pathlib import Path
from typing import Union

from core import taint
from core.AST_parser import resolve_call_name
from core.result import Vulnerability

DEBUG_RULE = "PYG040"
CSRF_RULE = "PYG041"
MARK_SAFE_RULE = "PYG042"
ALLOWED_HOSTS_RULE = "PYG043"

_CSRF_SETTINGS = {"WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT"}
_ESCAPING_CALLS = {"format_html", "escape", "conditional_escape", "render_to_string"}


def _finding(node, rule_id: str, name: str, severity: str, description: str, cwe: str, confidence: float) -> list:
    return [Vulnerability(rule_id=rule_id, name=name, severity=severity, description=description,
                          line=getattr(node, "lineno", 1), code="", cwe=cwe, confidence=confidence)]


def _setting_name(target) -> str:
    """DEBUG = x, app.debug = x and app.config["DEBUG"] = x all name a setting."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute) and getattr(target.value, "id", "") == "app":
        return target.attr.upper()
    if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
            and getattr(target.value, "attr", "") == "config"):
        return str(target.slice.value)
    return ""


def _debug(node, confidence: float) -> list:
    return _finding(node, DEBUG_RULE, "Debug mode enabled", "high",
                    "Debug mode exposes stack traces, settings and in Flask an interactive console. "
                    "Keep it off in production.", "CWE 489", confidence)


def _csrf(node, description: str) -> list:
    return _finding(node, CSRF_RULE, "CSRF protection disabled", "high", description, "CWE 352", 0.9)


def _is_web_file(ctx: dict) -> bool:
    aliases = ctx.get("import_aliases") or {}
    return "settings" in Path(ctx.get("file_path", "")).name or any(
        v.split(".")[0] in ("django", "flask", "flask_wtf") for v in aliases.values())


def _check_assign(node: ast.Assign, ctx: dict) -> list:
    value = node.value
    is_const = isinstance(value, ast.Constant)
    findings = []
    for target in node.targets:
        name = _setting_name(target)
        if name in _CSRF_SETTINGS and is_const and value.value is False:
            findings += _csrf(node, f"{name}=False turns off Flask-WTF CSRF protection.")
        # DEBUG is a common name, so a bare one must be a module-level setting of a web project
        elif not _is_web_file(ctx) or (isinstance(target, ast.Name) and node not in ctx["tree"].body):
            continue
        elif name == "DEBUG" and is_const and value.value is True:
            findings += _debug(node, 0.8)
        elif (name == "ALLOWED_HOSTS" and isinstance(value, (ast.List, ast.Tuple))
              and any(isinstance(e, ast.Constant) and e.value == "*" for e in value.elts)):
            findings += _finding(node, ALLOWED_HOSTS_RULE, "ALLOWED_HOSTS allows any host", "medium",
                                 "A '*' entry disables Host header validation.", "CWE 346", 0.85)
    return findings


def _check_call(node: ast.Call, ctx: dict) -> list:
    aliases = ctx.get("import_aliases") or {}
    name = resolve_call_name(node, aliases)
    short = name.rsplit(".", 1)[-1]

    if short in ("mark_safe", "Markup") and node.args:
        arg = node.args[0]
        if isinstance(arg, ast.Call) and resolve_call_name(arg, aliases).rsplit(".", 1)[-1] in _ESCAPING_CALLS:
            return []
        confidence = taint.arg_confidence(node, ctx)
        if confidence == taint.CONSTANT:
            return []
        return _finding(node, MARK_SAFE_RULE, f"{short}() on non-constant value", "high",
                        f"{short}() disables HTML escaping, so this value can inject scripts (XSS).",
                        "CWE 79", confidence)

    if short == "run" and any(v.split(".")[0] == "flask" for v in aliases.values()) and any(
            kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords):
        return _debug(node, 0.9)
    return []


def _is_exemption(node, aliases: dict) -> bool:
    """csrf_exempt as decorator or call (Django), csrf.exempt (Flask-WTF)."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id).rsplit(".", 1)[-1] == "csrf_exempt"
    return node.attr == "csrf_exempt" or (node.attr == "exempt" and getattr(node.value, "id", "") == "csrf")


def check(node: Union[ast.Assign, ast.Call, ast.Name, ast.Attribute], ctx=None) -> list:
    ctx = ctx or {}
    if isinstance(node, ast.Assign):
        return _check_assign(node, ctx)
    if isinstance(node, ast.Call):
        return _check_call(node, ctx)
    if _is_exemption(node, ctx.get("import_aliases") or {}):
        return _csrf(node, "csrf_exempt removes CSRF protection from this view.")
    return []
