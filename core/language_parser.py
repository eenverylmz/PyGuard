"""
Unified language parser: dispatches to the correct backend based on
file extension or explicit language parameter.

Returns a standardized dict so the rest of the pipeline can work
uniformly regardless of whether the source is Python AST or tree-sitter CST.
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class ParseResult:
    language: str               # "python", "c", "cpp"
    tree: object                # ast.Module or tree-sitter Tree
    source_bytes: bytes         # raw source as bytes
    source_code: str            # raw source as str
    error: Optional[str] = None


# ── Extension-to-language mapping ──────────────────────────────────────────────

EXT_MAP = {
    ".py":   "python",
    ".c":    "c",
    ".h":    "c",
    ".cpp":  "cpp",
    ".cc":   "cpp",
    ".cxx":  "cpp",
    ".hpp":  "cpp",
    ".hxx":  "cpp",
    ".cs":   "csharp",
}

# Aliases accepted from the language field in the bridge request
LANG_ALIASES = {
    "python":  "python",
    "py":      "python",
    "c":       "c",
    "h":       "c",
    "cpp":     "cpp",
    "c++":     "cpp",
    "cxx":     "cpp",
    "hpp":     "cpp",
    "csharp":  "csharp",
    "c#":      "csharp",
    "cs":      "csharp",
}


def _detect_language(file_path: str, language: str) -> str:
    """Best-effort language detection."""
    # Explicit language always wins
    if language:
        lang = language.lower().strip()
        if lang in LANG_ALIASES:
            return LANG_ALIASES[lang]

    # Fall back to extension
    import os
    _, ext = os.path.splitext(file_path)
    ext = ext.lower()
    if ext in EXT_MAP:
        return EXT_MAP[ext]

    # Last resort: check the language string literally
    if "c++" in language.lower() or "cpp" in language.lower():
        return "cpp"
    if language.lower().strip() in ("c", "h"):
        return "c"

    return "python"


def parse_source(source_code: str, file_path: str = "<memory>",
                 language: str = "") -> ParseResult:
    """
    Parse source code using the appropriate parser.
    Returns a ParseResult with the tree and metadata.
    """
    lang = _detect_language(file_path, language)
    source_bytes = bytes(source_code, "utf8") if isinstance(source_code, str) else source_code

    if lang == "python":
        from core.AST_parser import safe_parse
        res = safe_parse(source_code, filename=file_path)
        return ParseResult(
            language="python",
            tree=res.tree,
            source_bytes=source_bytes,
            source_code=source_code,
            error=res.error,
        )

    if lang == "c":
        from core.c_parser import parse as c_parse
        tree = c_parse(source_code)
        return ParseResult(
            language="c",
            tree=tree,
            source_bytes=source_bytes,
            source_code=source_code,
            error=None if tree else "C parse failed",
        )

    if lang == "cpp":
        from core.cpp_parser import parse as cpp_parse
        tree = cpp_parse(source_code)
        return ParseResult(
            language="cpp",
            tree=tree,
            source_bytes=source_bytes,
            source_code=source_code,
            error=None if tree else "C++ parse failed",
        )

    if lang == "csharp":
        from core.csharp_parser import parse as cs_parse
        tree = cs_parse(source_code)
        return ParseResult(
            language="csharp",
            tree=tree,
            source_bytes=source_bytes,
            source_code=source_code,
            error=None if tree else "C# parse failed",
        )

    # Unknown language — try Python as fallback
    from core.AST_parser import safe_parse
    res = safe_parse(source_code, filename=file_path)
    return ParseResult(
        language="python",
        tree=res.tree,
        source_bytes=source_bytes,
        source_code=source_code,
        error=res.error,
    )
