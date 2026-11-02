"""
Unified source code analyzer with false positive reduction.

Features:
- Confidence threshold filtering (configurable, default 0.0 = report all)
- Comment-based suppression:
    // pyguard: disable PYG100       — suppresses from this line onward
    // pyguard: disable-next-line PYG100 — suppresses only the next line
    // pyguard: disable CWE-94       — suppresses all rules for that CWE
    // pyguard: disable-all          — suppresses everything from this line
    # pyguard: disable PYG100       — Python variant
"""

import ast
import io
import re
import tokenize

from engine.rule_engine import run_rules, run_ts_rules
from core.generic_scanner import scan_secrets, scan_injection
from core.language_parser import parse_source
from core.result import Vulnerability

# ── Comment suppression ───────────────────────────────────────────────────────

_ID = r'[A-Z][A-Z0-9\-]+\d+'
_DISABLE_RE = re.compile(
    rf'pyguard:\s*(disable-all|disable-next-line|disable)\s*({_ID}(?:\s*,\s*{_ID})*)?',
    re.IGNORECASE,
)

_LINE_COMMENT_RE = re.compile(r'(?:#|//|/\*)\s*pyguard:.*', re.IGNORECASE)

# Rule modules merged into one; the old IDs stay valid in suppression comments.
_RULE_ALIASES = {
    "PYG002": "PYG020",  # eval()
    "PYG008": "PYG020",  # exec()
    "PYG005": "PYG022",  # pickle
    "PYG024": "PYG001",  # hardcoded credential
}


def _normalize_cwe(cwe) -> str:
    digits = re.sub(r'\D', '', cwe or "")
    return f"CWE-{digits}" if digits else ""


def _resolve_rule_id(raw_id: str) -> str:
    """Map a directive ID to the form findings carry: a current rule ID or CWE-n."""
    if raw_id.startswith("CWE"):
        return _normalize_cwe(raw_id)
    return _RULE_ALIASES.get(raw_id, raw_id)


def _iter_comments(source_code: str, lang: str, tree):
    """Yield (line, text) per comment, so a directive inside a string never counts."""
    if lang == "python":
        try:
            for tok in tokenize.generate_tokens(io.StringIO(source_code).readline):
                if tok.type == tokenize.COMMENT:
                    yield tok.start[0], tok.string
        except (tokenize.TokenError, SyntaxError):
            pass  # unparsable file: the comments seen so far still count
    elif tree is not None:
        from core.c_parser import walk_tree
        for node in walk_tree(tree.root_node):
            if node.type.endswith("comment"):  # Java splits line_comment and block_comment
                yield node.start_point[0] + 1, node.text.decode("utf8", errors="replace")
    else:
        # shortcut: a string containing "// pyguard:" still matches, fix needs a real lexer per language
        for i, line in enumerate(source_code.split("\n"), 1):
            m = _LINE_COMMENT_RE.search(line)
            if m:
                yield i, m.group(0)


def _parse_disabled_rules(source_code: str, language: str, tree=None) -> dict:
    """
    Parse source code for pyguard disable comments.
    Returns {line_number: set_of_ids} for suppressed rule IDs and CWE-n IDs.
    Special key '__all__' suppresses all rules.
    """
    if not _DISABLE_RE.search(source_code):
        return {}

    comments = {}
    for line, text in _iter_comments(source_code, language, tree):
        comments.setdefault(line, []).append(text)

    disabled = {}
    active_suppressions = set()

    for i in range(1, source_code.count("\n") + 2):
        for text in comments.get(i, ()):
            for match in _DISABLE_RE.finditer(text):
                command = match.group(1).lower()

                if command == "disable-all":
                    active_suppressions.add("__all__")
                    continue

                if not match.group(2):
                    continue  # malformed, skip

                rule_ids = {_resolve_rule_id(r.strip().upper()) for r in match.group(2).split(",")}

                if "next-line" in command:
                    disabled.setdefault(i + 1, set()).update(rule_ids)
                else:
                    active_suppressions.update(rule_ids)

        if active_suppressions:
            disabled.setdefault(i, set()).update(active_suppressions)

    return disabled


def _filter_suppressed(findings, disabled_rules: dict):
    """Remove findings suppressed by comment directives."""
    if not disabled_rules:
        return findings
    kept = []
    for f in findings:
        ids = disabled_rules.get(f.line, ())
        if "__all__" not in ids and f.rule_id not in ids and _normalize_cwe(f.cwe) not in ids:
            kept.append(f)
    return kept


def _filter_by_confidence(findings, min_confidence: float = 0.0):
    """Filter out findings below the confidence threshold."""
    if min_confidence <= 0.0:
        return findings
    return [f for f in findings if (f.confidence or 0.0) >= min_confidence]


def _deduplicate_findings(findings) -> list:
    """Remove duplicates of (rule_id, file_path, line, code).
    PYG900 is the text-based fallback for secrets, so it yields to any rule that
    already reported CWE-798 on the same line.
    """
    seen = set()
    secret_lines = {
        (f.file_path, f.line) for f in findings
        if f.rule_id != "PYG900" and _normalize_cwe(f.cwe) == "CWE-798"
    }
    unique = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.code)
        if key in seen or (f.rule_id == "PYG900" and (f.file_path, f.line) in secret_lines):
            continue
        seen.add(key)
        unique.append(f)
    return unique


def _docstring_lines(tree) -> set:
    lines = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            lines.update(range(node.lineno, node.end_lineno + 1))
    return lines


def _not_analyzed(result, file_path: str, lang: str) -> Vulnerability:
    return Vulnerability(
        rule_id="PYGERR",
        name="File not analyzed",
        severity="medium",
        description=f"Security rules did not run on this {lang} file: {result.error}",
        line=result.error_line or 1,
        code="",
        file_path=file_path,
        language=lang,
    )


# ── Main analyzer ─────────────────────────────────────────────────────────────

_PARSED_LANGUAGES = ("python", "c", "cpp", "csharp", "javascript", "typescript", "java", "go")


def analyze_source(source_code: str, file_path: str = "<memory>",
                 language: str = "", min_confidence: float = 0.0,
                 enable_suppression: bool = True):
    """
    Analyze source code with false positive reduction.

    A file its parser rejects (or whose parser or grammar is missing) still gets
    the text-based scans and always carries an unsuppressible PYGERR finding, so it
    can never look clean. The regex scan for JS/TS, Java and Go is a thin fallback,
    not a replacement for their AST rules. A rule that crashes gets a PYGERR too.

    Args:
        source_code: Source code to analyze
        file_path: File path (for language detection)
        language: Explicit language override, empty to detect from file_path
        min_confidence: Minimum confidence threshold (0.0 = report all)
        enable_suppression: Enable comment-based suppression
    """
    if source_code.startswith("\ufeff"):
        source_code = source_code[1:]

    result = parse_source(source_code, file_path, language)
    lang = result.language
    not_analyzed = lang in _PARSED_LANGUAGES and result.tree is None

    # ── Python: AST pipeline ──────────────────────────────────────────────────
    if lang == "python" and not not_analyzed:
        findings = run_rules(result.tree, source_code=result.source_code, file_path=file_path)
        docstrings = _docstring_lines(result.tree)
        findings.extend(
            v for v in scan_secrets(result.source_code, file_path=file_path, language=lang)
            if v.line not in docstrings
        )
        for v in findings:
            v.language = "python"
    # ── tree-sitter CST pipeline; its rules replace the PYG950 regex overlap ──
    elif result.tree is not None:
        findings = run_ts_rules(
            result.tree,
            source_code=result.source_code,
            source_bytes=result.source_bytes,
            file_path=file_path,
            language=lang,
        )
        findings.extend(scan_secrets(result.source_code, file_path=file_path, language=lang))
        for v in findings:
            if not v.language:
                v.language = lang
    # ── Other, or a file the parser rejected: generic scanner only ────────────
    else:
        findings = []
        findings.extend(scan_secrets(result.source_code, file_path=file_path, language=lang))
        findings.extend(scan_injection(result.source_code, file_path=file_path, language=lang))
        for v in findings:
            v.language = lang

    # Crashed rules skip the steps below: two can share a line, and none may be silenced
    rule_errors = [v for v in findings if v.rule_id == "PYGERR"]
    findings = [v for v in findings if v.rule_id != "PYGERR"]

    # ── Post-processing: false positive reduction ─────────────────────────────

    # 1. Deduplicate first, so suppressing one rule cannot unmask its PYG900 twin
    findings = _deduplicate_findings(findings)

    # 2. Comment-based suppression
    if enable_suppression:
        disabled = _parse_disabled_rules(source_code, lang, result.tree)
        findings = _filter_suppressed(findings, disabled)

    # 3. Confidence threshold filtering
    findings = _filter_by_confidence(findings, min_confidence)

    findings.extend(rule_errors)
    if not_analyzed:
        findings.append(_not_analyzed(result, file_path, lang))

    return findings


def analyze_code(source_code: str, file_path: str = "<memory>",
                 language: str = ""):
    """Alias for backward compatibility."""
    return analyze_source(source_code, file_path, language)
