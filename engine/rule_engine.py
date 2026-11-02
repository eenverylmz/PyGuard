"""
Unified rule engine: dispatches rules to either Python AST nodes or
tree-sitter CST nodes based on the source language.

For Python files → existing ast-based dispatch (unchanged).
For tree-sitter languages → CST dispatch with string-based node type matching,
scoped per language so a rule only sees the grammar it was written for.
"""

import ast
import inspect
import logging
from rules import load_rule_checks
from core.AST_parser import collect_import_aliases
from core.result import Vulnerability

logger = logging.getLogger("pyguard")

# ── Pre-compute rule metadata at load time ────────────────────────────────────

class RuleMeta:
    __slots__ = ("fn", "takes_ctx", "node_types", "ts_node_types")
    def __init__(self, fn, takes_ctx: bool, node_types: set, ts_node_types: set):
        self.fn = fn
        self.takes_ctx = takes_ctx
        self.node_types = node_types          # Python ast.AST subclasses
        self.ts_node_types = ts_node_types    # tree-sitter node type strings


# Rules without __ts_langs__ predate per-language dispatch and share these grammars' node names.
_C_FAMILY = ("c", "cpp", "csharp")


def _inspect_rules() -> tuple:
    """
    Inspect all rules once. Categorises each rule as:
      - Python-AST-only (has ast.AST type annotations)
      - tree-sitter-only (has string-based node type annotations via __ts_types__)
      - universal (no type annotation → runs on every Python AST node)
    """
    raw_checks = load_rule_checks()
    all_rules = []          # universal: runs for any Python AST node type
    dispatch = {}           # ast node type -> list of RuleMeta
    ts_dispatch = {}        # language -> tree-sitter node type string -> list of RuleMeta

    for check_fn in raw_checks:
        sig = inspect.signature(check_fn)
        takes_ctx = len(sig.parameters) >= 2

        # Python AST node types from annotations
        node_types: set = set()
        # tree-sitter node types from a special attribute
        ts_node_types: set = set()

        # Check for __ts_types__ attribute (set by C/C++ rules)
        if hasattr(check_fn, "__ts_types__"):
            ts_node_types = set(check_fn.__ts_types__)

        try:
            for param in sig.parameters.values():
                ann = param.annotation
                if ann is inspect.Parameter.empty:
                    continue
                if isinstance(ann, type) and issubclass(ann, ast.AST):
                    node_types.add(ann)
                elif hasattr(ann, "__origin__"):
                    args = getattr(ann, "__args__", ())
                    for a in args:
                        if isinstance(a, type) and issubclass(a, ast.AST):
                            node_types.add(a)
        except Exception:
            pass

        meta = RuleMeta(check_fn, takes_ctx, node_types, ts_node_types)

        if node_types and not ts_node_types:
            # Python-only rule
            for nt in node_types:
                dispatch.setdefault(nt, []).append(meta)
        elif ts_node_types and not node_types:
            # tree-sitter-only rule
            for lang in getattr(check_fn, "__ts_langs__", _C_FAMILY):
                for nt in ts_node_types:
                    ts_dispatch.setdefault(lang, {}).setdefault(nt, []).append(meta)
        else:
            # Universal rule (no type annotation, or both)
            all_rules.append(meta)

    return all_rules, dispatch, ts_dispatch


_ALL_RULES, _DISPATCH, _TS_DISPATCH = _inspect_rules()
_APPLICABLE = {}  # ast node type -> type-specific + universal rules, filled on first sight


# ── Helpers ───────────────────────────────────────────────────────────────────

def _walk(root):
    """Depth-first CST walk. A cursor is ~3x faster than materialising node.children per node."""
    cursor = root.walk()
    while True:
        yield cursor.node
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return


def _apply_location(v, node, file_path: str, is_ts: bool = False):
    v.file_path = file_path
    if is_ts:
        v.line = node.start_point[0] + 1
        v.col = node.start_point[1]
        v.end_line = node.end_point[0] + 1
        v.end_col = node.end_point[1]
    else:
        v.line = getattr(node, "lineno", v.line)
        v.col = getattr(node, "col_offset", None)
        v.end_line = getattr(node, "end_lineno", None)
        v.end_col = getattr(node, "end_col_offset", None)


def _apply_code_snippet_ast(v, node, lines: list):
    """ast.get_source_segment, minus re-splitting the whole file for every finding."""
    try:
        first, last = node.lineno - 1, node.end_lineno - 1
        if first == last:
            seg = lines[first][node.col_offset:node.end_col_offset]
        else:
            seg = b"".join([lines[first][node.col_offset:], *lines[first + 1:last],
                            lines[last][:node.end_col_offset]])
    except (AttributeError, IndexError, TypeError):
        return  # the node has no position
    if seg:
        v.code = seg.decode("utf8", errors="replace").strip()


def _apply_code_snippet_ts(v, node, source_bytes: bytes):
    if not source_bytes:
        return
    try:
        seg = source_bytes[node.start_byte:node.end_byte].decode("utf8", errors="replace")
        v.code = seg.strip()
    except Exception:
        pass


def _rule_failed(failed: dict, check_fn, error, line: int, file_path: str, language: str):
    """Record one PYGERR per crashed rule: a sink the rule never reached must not read as clean."""
    logger.warning("rule %s failed on %s: %r", check_fn.__module__, file_path, error)
    # Only the exception type goes in the finding: its message may quote source code
    failed.setdefault(check_fn.__module__, Vulnerability(
        rule_id="PYGERR",
        name="Rule crashed",
        severity="medium",
        description=f"Rule {check_fn.__module__} crashed ({type(error).__name__}), so this file was only partly analyzed.",
        line=line,
        code="",
        file_path=file_path,
        language=language,
    ))


# ── Python rule runner (unchanged logic) ──────────────────────────────────────

def run_rules(tree, source_code: str = "", file_path: str = "<memory>"):
    """Run Python AST rules. A crashed rule adds a PYGERR and the others keep going."""
    findings = []
    failed = {}
    aliases = collect_import_aliases(tree)
    ctx = {
        "source_code": source_code,
        "file_path": file_path,
        "import_aliases": aliases,
        "tree": tree,
    }
    # bytes.splitlines breaks on the same newlines Python does; str.splitlines also breaks on \f
    lines = source_code.encode("utf8", errors="replace").splitlines(keepends=True)

    for node in ast.walk(tree):
        node_type = type(node)
        applicable = _APPLICABLE.get(node_type)
        if applicable is None:
            applicable = _APPLICABLE[node_type] = _DISPATCH.get(node_type, []) + _ALL_RULES

        for meta in applicable:
            check_fn = meta.fn
            try:
                if meta.takes_ctx:
                    vulns = check_fn(node, ctx)
                else:
                    vulns = check_fn(node)
            except Exception as e:
                _rule_failed(failed, check_fn, e, getattr(node, "lineno", 1), file_path, "python")
                continue

            if not vulns:
                continue

            for v in vulns:
                _apply_location(v, node, file_path, is_ts=False)
                _apply_code_snippet_ast(v, node, lines)
                findings.append(v)

    findings.extend(failed.values())
    return findings


# ── tree-sitter rule runner ───────────────────────────────────────────────────

def run_ts_rules(tree, source_code: str, source_bytes: bytes,
                 file_path: str = "<memory>", language: str = "c"):
    """Run tree-sitter CST rules for one language. Universal rules guard on ast types, so they stay out."""
    findings = []
    failed = {}
    dispatch = _TS_DISPATCH.get(language, {})

    ctx = {
        "source_code": source_code,
        "file_path": file_path,
        "source_bytes": source_bytes,
        "language": language,
        "_tree_root": tree.root_node,
    }

    for node in _walk(tree.root_node):
        for meta in dispatch.get(node.type, ()):
            check_fn = meta.fn
            try:
                if meta.takes_ctx:
                    vulns = check_fn(node, ctx)
                else:
                    vulns = check_fn(node)
            except Exception as e:
                _rule_failed(failed, check_fn, e, node.start_point[0] + 1, file_path, language)
                continue

            if not vulns:
                continue

            for v in vulns:
                # A rule reporting away from the dispatched node sets its own location
                if v.col is None:
                    _apply_location(v, node, file_path, is_ts=True)
                    _apply_code_snippet_ts(v, node, source_bytes)
                else:
                    v.file_path = file_path
                v.language = language
                findings.append(v)

    findings.extend(failed.values())
    return findings
