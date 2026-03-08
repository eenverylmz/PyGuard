import ast
import inspect
from rules import load_rule_checks
from core.AST_parser import collect_import_aliases

RULE_CHECKS = load_rule_checks()

def _apply_location(v, node, file_path: str):
    v.file_path = file_path
    v.line = getattr(node, "lineno", v.line)
    v.col = getattr(node, "col_offset", None)
    v.end_line = getattr(node, "end_lineno", None)
    v.end_col = getattr(node, "end_col_offset", None)

def _apply_code_snippet(v, node, source_code: str):
    if not source_code:
        return
    try:
        seg = ast.get_source_segment(source_code, node)
        if seg:
            v.code = seg.strip()
    except Exception:
        pass

def run_rules(tree, source_code: str = "", file_path: str = "<memory>"):
    findings = []

    aliases = collect_import_aliases(tree)
    ctx = {
        "source_code": source_code,
        "file_path": file_path,
        "import_aliases": aliases,
    }

    for node in ast.walk(tree):
        for check in RULE_CHECKS:
            try:
                sig = inspect.signature(check)
                if len(sig.parameters) >= 2:
                    vulns = check(node, ctx)
                else:
                    vulns = check(node)
            except Exception:
                continue

            if not vulns:
                continue

            for v in vulns:
                _apply_location(v, node, file_path)
                _apply_code_snippet(v, node, source_code)
                findings.append(v)

    return findings

