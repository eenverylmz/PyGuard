import ast
from core.AST_parser import resolve_call_name
from core import taint
from core.result import Vulnerability

RULE_ID = "PYG022"

_PICKLE_MODULES = ("pickle", "cPickle", "_pickle", "dill")
_DANGEROUS = {f"{m}.{f}" for m in _PICKLE_MODULES for f in ("load", "loads", "Unpickler")} | {
    "Unpickler",
    "marshal.load", "marshal.loads",
    "shelve.open",
    "jsonpickle.decode",
    "torch.load",
}

def _weights_only(node: ast.Call) -> bool:
    return any(
        kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
        for kw in node.keywords
    )

def check(node: ast.Call, ctx=None) -> list:
    name = resolve_call_name(node, (ctx or {}).get("import_aliases"))

    if name not in _DANGEROUS or (name == "torch.load" and _weights_only(node)):
        return []

    return [Vulnerability(
        rule_id=RULE_ID,
        name=f"Unsafe deserialization ({name.split('.')[0]})",
        severity="critical",
        description="Deserializing untrusted data can lead to arbitrary code execution. Use json for safe serialization.",
        line=getattr(node, "lineno", 1),
        cwe="CWE 502",
        confidence=taint.arg_confidence(node, ctx),
        code="",
    )]
