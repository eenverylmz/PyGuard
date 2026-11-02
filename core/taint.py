"""Intra-function taint tracking: how much of a sink's argument comes from user input.

A state doubles as the finding's confidence, so joining states is max():
tainted beats unknown beats constant.

A name's state in a scope is the join of all its bindings there, whatever their order, which
covers loops, try blocks and closures. A name stays CONSTANT only if every binding of it in the
file is constant. A false negative is worse than a false positive here.
"""
import ast
from collections import ChainMap, deque

from core.AST_parser import resolve_call_name

TAINTED = 0.95
UNKNOWN = 0.6
CONSTANT = 0.2

# os.environ is deliberately absent: the deployer sets it, not the attacker.
_REQUEST_ATTRS = {"args", "form", "json", "values", "data", "get_json", "get_data", "GET", "POST",
                  "headers", "cookies", "files", "query_string", "META", "FILES", "COOKIES"}
_ARG_CALLS = {"str", "bytes", "os.path.join"}
_VALUE_CALLS = {"int", "float", "bool", "len"}  # their result cannot carry an injection
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_SCALARS = (ast.Constant, ast.JoinedStr)  # immutable, so no call can change them in place
_DYNAMIC_SCOPE = {"globals", "locals", "vars"}  # writes through these bind names no walk can see
_MAX_PASSES = 5


def _is_source(e: ast.Attribute, aliases: dict) -> bool:
    base = e.value
    if e.attr == "argv":
        return isinstance(base, ast.Name) and aliases.get(base.id, base.id) == "sys"
    if e.attr not in _REQUEST_ATTRS:
        return False
    name = aliases.get(base.id, base.id) if isinstance(base, ast.Name) else getattr(base, "attr", "")
    return name.rsplit(".", 1)[-1] == "request"


def _state(e, env: dict, aliases: dict) -> float:
    try:
        return _eval(e, env, aliases)
    except RecursionError:
        return UNKNOWN


def _eval(e, env: dict, aliases: dict) -> float:
    def join(*parts):
        return max((_state(p, env, aliases) for p in parts), default=UNKNOWN)

    if isinstance(e, ast.Constant):
        return CONSTANT
    if isinstance(e, ast.Name):
        return TAINTED if aliases.get(e.id) == "sys.argv" else env.get(e.id, UNKNOWN)
    if isinstance(e, ast.Attribute):
        return TAINTED if _is_source(e, aliases) else join(e.value)
    if isinstance(e, (ast.Subscript, ast.Starred, ast.FormattedValue, ast.NamedExpr)):
        return join(e.value)
    if isinstance(e, (ast.JoinedStr, ast.BoolOp)):
        return join(*e.values)
    if isinstance(e, ast.BinOp):
        return join(e.left, e.right)
    if isinstance(e, ast.IfExp):
        return join(e.body, e.orelse)
    if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
        return join(*e.elts)
    if isinstance(e, ast.Dict):
        return join(*e.values)
    if isinstance(e, ast.Call):
        name = resolve_call_name(e, aliases)
        if name in ("input", "builtins.input"):
            return TAINTED
        if name in _VALUE_CALLS:
            return CONSTANT
        if name in _ARG_CALLS:
            return join(*e.args)
        args = (*e.args, *(k.value for k in e.keywords))
        if isinstance(e.func, ast.Attribute):
            return join(e.func, *args)
        if join(*args) == TAINTED:  # shortcut: no sanitizer list, add one if this proves noisy
            return TAINTED
    return UNKNOWN


def _root(e):
    """The name a chain like d["a"].b hangs off, if any."""
    while isinstance(e, (ast.Subscript, ast.Attribute, ast.Starred)):
        e = e.value
    return e.id if isinstance(e, ast.Name) else None


def _unpack(target, value, binds: list, mutations: list):
    if isinstance(target, ast.Name):
        binds.append((target.id, value))
        if isinstance(value, ast.Name):  # b = a: writing through b also writes a
            mutations.append((value.id, target))
    elif isinstance(target, (ast.Tuple, ast.List)):
        pairwise = isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
        for t, v in zip(target.elts, value.elts if pairwise else [value] * len(target.elts)):
            _unpack(t, v, binds, mutations)
    elif isinstance(target, ast.Starred):
        _unpack(target.value, value, binds, mutations)
    else:
        mutations.append((_root(target), value))


def _collect(nodes) -> tuple:
    """Every (name, value) binding and in-place write in nodes; value None means unknown."""
    binds, mutations = [], []
    for n in nodes:
        if isinstance(n, ast.Assign):
            for target in n.targets:
                _unpack(target, n.value, binds, mutations)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and n.value is not None:
            _unpack(n.target, n.value, binds, mutations)
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            _unpack(n.target, n.iter, binds, mutations)
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            _unpack(n.optional_vars, n.context_expr, binds, mutations)
        elif isinstance(n, ast.Match):
            for p in (p for case in n.cases for p in ast.walk(case.pattern)):
                capture = getattr(p, "rest", None) or getattr(p, "name", None)
                if capture:
                    binds.append((capture, n.subject))
        elif isinstance(n, ast.arg):
            binds.append((n.arg, None))
        elif isinstance(n, (ast.ExceptHandler, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if n.name:
                binds.append((n.name, None))
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            binds.extend(((a.asname or a.name).split(".")[0], None) for a in n.names)
        elif isinstance(n, ast.Call):
            args = (*n.args, *(k.value for k in n.keywords))
            mutations.extend((_root(a), None) for a in args)  # the callee may fill it
            if isinstance(n.func, ast.Attribute):  # l.append(x), wherever the call sits
                mutations.extend((_root(n.func.value), a) for a in args)
    return binds, mutations


def _solve(nodes, env, aliases: dict, immutable: set = frozenset()) -> set:
    """Add the names bound in nodes to env, at the join of their bindings; returns the names only
    ever bound to immutable values. `immutable` is the same answer for names bound outside nodes."""
    binds, mutations = _collect(nodes)
    names = {name for name, _ in binds}
    env.update(dict.fromkeys(names, CONSTANT))
    scalars = names - {name for name, value in binds if not isinstance(value, _SCALARS)}
    pairs = binds + [m for m in mutations if m[0] in env and m[0] not in scalars | immutable]
    for _ in range(_MAX_PASSES):
        changed = False
        for name, value in pairs:
            state = UNKNOWN if value is None else _state(value, env, aliases)
            if state > env[name]:
                env[name] = state
                changed = True
        if not changed:
            return scalars
    # shortcut: long chains written bottom-up stop at UNKNOWN, upgrade to a worklist if taint is lost
    env.update({name: UNKNOWN for name in names if env[name] == CONSTANT})
    return scalars


def _own_nodes(scope):
    """The nodes of scope, leaving out the bodies of the scopes nested in it."""
    todo = deque(ast.iter_child_nodes(scope))
    while todo:
        n = todo.popleft()
        yield n
        if not isinstance(n, _SCOPES):
            todo.extend(ast.iter_child_nodes(n))


def _contains(outer, inner) -> bool:
    return ((outer.lineno, outer.col_offset) <= (inner.lineno, inner.col_offset)
            and (inner.end_lineno, inner.end_col_offset) <= (outer.end_lineno, outer.end_col_offset))


def _file_rule(tree, aliases: dict) -> tuple:
    """Join of every binding of each name in the file, the names only bound to immutable values,
    and the names shared across scopes."""
    nodes = list(ast.walk(tree))
    states = {}
    scalars = _solve(nodes, states, aliases)
    # shortcut: exec and setattr writes are not seen, upgrade if they hide findings
    if any(isinstance(n, ast.Name) and n.id in _DYNAMIC_SCOPE for n in nodes):
        states = {}
    return states, scalars, {name for n in nodes if isinstance(n, (ast.Global, ast.Nonlocal)) for name in n.names}


def _scope_env(scope, parent, ctx: dict, aliases: dict):
    """Cached state of every name at scope: one solve per scope, not per sink."""
    envs = ctx.setdefault("_taint_envs", {})
    if id(scope) not in envs:
        if "_taint_file" not in ctx:
            ctx["_taint_file"] = _file_rule(ctx["tree"], aliases)
        file_states, scalars, shared = ctx["_taint_file"]
        env = {} if parent is None else ChainMap({}, parent)
        _solve(_own_nodes(scope), env, aliases, scalars)
        own = env if parent is None else env.maps[0]
        for name, state in own.items():
            if state == CONSTANT:
                # Same name in an unrelated function: not constant, but not its taint either
                joined = file_states.get(name, UNKNOWN)
                own[name] = joined if name in shared else min(joined, UNKNOWN)
        envs[id(scope)] = env
    return envs[id(scope)]


def enclosing_scopes(sink, ctx: dict) -> list:
    """The function and lambda scopes around sink, outermost first."""
    # Cached: one walk per sink makes big files quadratic. ctx is rebuilt per run, so per tree.
    if "_taint_scopes" not in ctx:
        ctx["_taint_scopes"] = {}
        for n in ast.walk(ctx["tree"]):  # ast.walk is breadth-first, so outermost first
            if isinstance(n, _SCOPES):
                for line in range(n.lineno, n.end_lineno + 1):
                    ctx["_taint_scopes"].setdefault(line, []).append(n)
    return [n for n in ctx["_taint_scopes"].get(sink.lineno, ()) if _contains(n, sink)]


def confidence(expr, sink: ast.AST, ctx: dict = None) -> float:
    """State of expr at sink: TAINTED, CONSTANT or UNKNOWN."""
    # shortcut: inter-procedural flow is not tracked, parameters are UNKNOWN; upgrade with call summaries
    ctx = ctx if ctx is not None else {}
    aliases = ctx.get("import_aliases") or {}
    if ctx.get("tree") is None:
        return _state(expr, {}, aliases)
    try:
        env = _scope_env(ctx["tree"], None, ctx, aliases)
        for scope in enclosing_scopes(sink, ctx):
            env = _scope_env(scope, env, ctx, aliases)
        return _state(expr, env, aliases)
    except Exception:  # a crash here would drop the finding, so it reads as undetermined
        return UNKNOWN


def arg_confidence(call: ast.Call, ctx: dict = None) -> float:
    return confidence(call.args[0], call, ctx) if call.args else UNKNOWN
