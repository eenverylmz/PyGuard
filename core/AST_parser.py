import ast
from dataclasses import dataclass
from typing import Optional, Tuple, Dict, Any

@dataclass
class ASTParseResult:
    tree: Optional[ast.AST]
    error: Optional[str] = None
    error_line: Optional[int] = None
    error_col: Optional[int] = None

def safe_parse(source_code: str, filename: str = "<memory>") -> ASTParseResult:
    """
    On type analizinde kod yarım kalabileceği için parse her zaman güvenli olmalı.
    SyntaxError olursa crash etmez, None döner.
    """
    try:
        tree = ast.parse(source_code, filename=filename)
        return ASTParseResult(tree=tree)
    except SyntaxError as e:
        return ASTParseResult(
            tree=None,
            error=str(e),
            error_line=getattr(e, "lineno", None),
            error_col=getattr(e, "offset", None),
        )
    except Exception as e:
        return ASTParseResult(tree=None, error=str(e))

def get_node_range(node: ast.AST) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[int]]:
    """
    VSCode diagnostic için line and column aralığı döndürür.
    Python 3.12 AST node alanları lineno col_offset end_lineno end_col_offset içerir.
    """
    line = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    end_line = getattr(node, "end_lineno", None)
    end_col = getattr(node, "end_col_offset", None)
    return line, col, end_line, end_col

def get_source_segment(source_code: str, node: ast.AST) -> str:
    """
    Node'a karşılık gelen kod parçasını döndürür.
    Segment bulunamazsa boş string döner.
    """
    if not source_code:
        return ""
    try:
        seg = ast.get_source_segment(source_code, node)
        return (seg or "").strip()
    except Exception:
        return ""

def collect_import_aliases(tree: ast.AST) -> Dict[str, str]:
    """
    import ve from import satırlarından alias haritası üretir.
    Örnek:
    import subprocess as sp  -> {"sp": "subprocess"}
    from os import system as run -> {"run": "os.system"}
    """
    aliases: Dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for n in node.names:
                if n.asname:
                    aliases[n.asname] = n.name
                else:
                    root = n.name.split(".")[0]
                    aliases[root] = root

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for n in node.names:
                target = f"{mod}.{n.name}" if mod else n.name
                if n.asname:
                    aliases[n.asname] = target
                else:
                    aliases[n.name] = target

    return aliases

def resolve_call_name(node: ast.AST, import_aliases: Optional[Dict[str, str]] = None) -> str:
    """
    ast.Call node'u için fonksiyon adı çözmeye çalışır.
    Örnek:
    eval(x) -> "eval"
    subprocess.Popen(...) -> "subprocess.Popen"
    sp.Popen(...) ve sp -> subprocess alias ise -> "subprocess.Popen"
    """
    if not isinstance(node, ast.Call):
        return ""

    func = node.func
    aliases = import_aliases or {}

    if isinstance(func, ast.Name):
        name = func.id
        return aliases.get(name, name)

    if isinstance(func, ast.Attribute):
        parts = []
        cur = func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value

        if isinstance(cur, ast.Name):
            base = aliases.get(cur.id, cur.id)
            parts.append(base)
        else:
            return ""

        full = ".".join(reversed(parts))
        return full

    return ""

def extract_assign_targets(node: ast.AST) -> list[str]:
    """
    Assign veya AnnAssign target isimlerini toplar.
    password = "x"
    self.token = "y"
    a, b = "x", "y"
    """
    names: list[str] = []

    def walk_target(t: ast.AST):
        if isinstance(t, ast.Name):
            names.append(t.id)
        elif isinstance(t, ast.Attribute):
            names.append(t.attr)
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                walk_target(e)

    if isinstance(node, ast.Assign):
        for t in node.targets:
            walk_target(t)

    if isinstance(node, ast.AnnAssign):
        walk_target(node.target)

    return names
