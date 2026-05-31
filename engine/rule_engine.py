import ast
import inspect
from rules import load_rule_checks
from core.AST_parser import collect_import_aliases

# ── Pre-compute rule metadata at load time ────────────────────────────────────

class RuleMeta:
    __slots__ = ("fn", "takes_ctx", "node_types")
    def __init__(self, fn, takes_ctx: bool, node_types: set[type]):
        self.fn = fn
        self.takes_ctx = takes_ctx
        self.node_types = node_types

def _inspect_rules() -> tuple[list, dict[type, list]]:
    """
    Inspect all rules once. Returns:
      - all_rules: list of RuleMeta (for rules that accept any node type)
      - dispatch:  dict mapping AST node type -> list of RuleMeta
    """
    raw_checks = load_rule_checks()
    all_rules: list[RuleMeta] = []
    dispatch: dict[type, list[RuleMeta]] = {}

    for check_fn in raw_checks:
        sig = inspect.signature(check_fn)
        takes_ctx = len(sig.parameters) >= 2

        # Check for explicit node type filtering via type hints
        node_types: set[type] = set()
        try:
            for param in sig.parameters.values():
                ann = param.annotation
                if ann is inspect.Parameter.empty:
                    continue
                if isinstance(ann, type) and issubclass(ann, ast.AST):
                    node_types.add(ann)
                elif hasattr(ann, "__origin__"):
                    # Handle Union types
                    args = getattr(ann, "__args__", ())
                    for a in args:
                        if isinstance(a, type) and issubclass(a, ast.AST):
                            node_types.add(a)
        except Exception:
            pass

        meta = RuleMeta(check_fn, takes_ctx, node_types)

        if node_types:
            for nt in node_types:
                dispatch.setdefault(nt, []).append(meta)
        else:
            all_rules.append(meta)

    return all_rules, dispatch

_ALL_RULES, _DISPATCH = _inspect_rules()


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
        # Determine which rules to run for this node type.
        # Dispatch-specific rules run for their node type.
        # Catch-all rules (no node type annotation) run for every node.
        type_specific = _DISPATCH.get(type(node), [])
        applicable = type_specific + _ALL_RULES

        for meta in applicable:
            check_fn = meta.fn
            try:
                if meta.takes_ctx:
                    vulns = check_fn(node, ctx)
                else:
                    vulns = check_fn(node)
            except Exception:
                continue

            if not vulns:
                continue

            for v in vulns:
                _apply_location(v, node, file_path)
                _apply_code_snippet(v, node, source_code)
                findings.append(v)

    return findings
