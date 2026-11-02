"""Tree-sitter TypeScript adapter. Rule helpers live in core/javascript_parser.py."""

try:
    import tree_sitter_typescript as tsts
    from tree_sitter import Language, Parser
    _TS_LANG = Language(tsts.language_typescript())
    _TSX_LANG = Language(tsts.language_tsx())
    _TS_AVAILABLE = True
except Exception:
    _TS_AVAILABLE = False


def parse(source_code: str, tsx: bool = False):
    if not _TS_AVAILABLE:
        return None
    try:
        return Parser(_TSX_LANG if tsx else _TS_LANG).parse(bytes(source_code, "utf8"))
    except Exception:
        return None
