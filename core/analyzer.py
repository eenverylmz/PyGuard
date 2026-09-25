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

import re

from engine.rule_engine import run_rules, run_ts_rules
from core.generic_scanner import scan_secrets, scan_injection
from core.language_parser import parse_source

# ── Comment suppression ───────────────────────────────────────────────────────

_DISABLE_RE = re.compile(
    r'pyguard:\s*(disable-all|disable-next-line|disable)\s*([A-Z][A-Z0-9\-]+\d+)?',
    re.IGNORECASE,
)

# Map CWE IDs to all rule IDs that cover that CWE
_CWE_TO_RULES = {}

def _build_cwe_map():
    """Build a map from CWE IDs to rule IDs for CWE-based suppression."""
    if _CWE_TO_RULES:
        return
    import inspect
    from rules import load_rule_checks
    _cwe_re = re.compile(r'CWE[-\s]?(\d+)', re.IGNORECASE)
    for check_fn in load_rule_checks():
        mod = inspect.getmodule(check_fn)
        rule_id = getattr(mod, 'RULE_ID', None)
        if not rule_id:
            continue
        # Check explicit CWE attribute
        cwe = getattr(mod, 'CWE', None)
        if cwe:
            cwe_key = cwe.upper().replace(" ", "")
            _CWE_TO_RULES.setdefault(cwe_key, set()).add(rule_id)
        # Also scan source for CWE references
        try:
            src = inspect.getsource(mod)
        except Exception:
            continue
        for match in _cwe_re.finditer(src):
            cwe_num = match.group(1)
            cwe_key = f"CWE-{cwe_num}"
            _CWE_TO_RULES.setdefault(cwe_key, set()).add(rule_id)


def _resolve_rule_ids(raw_id: str) -> set:
    """Resolve a rule ID or CWE ID to a set of matching rule IDs."""
    _build_cwe_map()
    # Check if it's a CWE reference
    if raw_id.startswith("CWE") and not raw_id.startswith("CWE-"):
        raw_id = raw_id[:3] + "-" + raw_id[3:]
    cwe_key = raw_id.upper().replace(" ", "")
    if cwe_key in _CWE_TO_RULES:
        return _CWE_TO_RULES[cwe_key]
    return {raw_id}


def _parse_disabled_rules(source_code: str, language: str) -> dict:
    """
    Parse source code for pyguard disable comments.
    Returns {line_number: set_of_rule_ids} for suppressed rules.
    Special key '__all__' suppresses all rules.
    """
    disabled = {}
    lines = source_code.splitlines()
    active_suppressions = set()

    for i, line in enumerate(lines, 1):
        for match in _DISABLE_RE.finditer(line):
            command = match.group(1).lower()
            raw_id = (match.group(2) or "").upper()

            if command == "disable-all":
                active_suppressions.add("__all__")
                disabled.setdefault(i, set()).add("__all__")
                continue

            if not raw_id:
                continue  # malformed, skip

            rule_ids = _resolve_rule_ids(raw_id)

            if "next-line" in command:
                for rid in rule_ids:
                    disabled.setdefault(i + 1, set()).add(rid)
            else:
                active_suppressions.update(rule_ids)
                for rid in rule_ids:
                    disabled.setdefault(i, set()).add(rid)

        if active_suppressions:
            disabled.setdefault(i, set()).update(active_suppressions)

    return disabled


def _filter_suppressed(findings, disabled_rules: dict):
    """Remove findings suppressed by comment directives."""
    if not disabled_rules:
        return findings
    return [
        f for f in findings
        if f.rule_id not in disabled_rules.get(f.line, set())
        and "__all__" not in disabled_rules.get(f.line, set())
    ]


def _filter_by_confidence(findings, min_confidence: float = 0.0):
    """Filter out findings below the confidence threshold."""
    if min_confidence <= 0.0:
        return findings
    return [f for f in findings if (f.confidence or 0.0) >= min_confidence]


def _deduplicate_findings(findings) -> list:
    """Remove duplicate findings based on (rule_id, file_path, line, code).
    Also deduplicates by (CWE, file_path, line) for rules with different IDs but same issue.
    """
    seen = set()
    seen_by_cwe_line = set()
    unique = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.code)
        # Normalize CWE for comparison
        cwe = (f.cwe or "").upper().replace(" ", "").replace("-", "")
        cwe_key = (cwe, f.file_path, f.line)
        
        if key not in seen and cwe_key not in seen_by_cwe_line:
            seen.add(key)
            if cwe:  # Only add CWE key if CWE is present
                seen_by_cwe_line.add(cwe_key)
            unique.append(f)
    return unique


# ── Main analyzer ─────────────────────────────────────────────────────────────

def analyze_source(source_code: str, file_path: str = "<memory>",
                 language: str = "python", min_confidence: float = 0.0,
                 enable_suppression: bool = True):
    """
    Analyze source code with false positive reduction.

    Args:
        source_code: Source code to analyze
        file_path: File path (for language detection)
        language: Explicit language override
        min_confidence: Minimum confidence threshold (0.0 = report all)
        enable_suppression: Enable comment-based suppression
    """
    result = parse_source(source_code, file_path, language)
    lang = result.language

    if result.tree is None:
        return []

    # ── Python: AST pipeline ──────────────────────────────────────────────────
    if lang == "python":
        findings = run_rules(result.tree, source_code=result.source_code, file_path=file_path)
        for v in findings:
            v.language = "python"
    # ── C / C++ / C#: tree-sitter CST pipeline ─────────────────────────────────
    elif lang in ("c", "cpp", "csharp"):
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
    # ── Other: generic scanner only ───────────────────────────────────────────
    else:
        findings = []
        findings.extend(scan_secrets(result.source_code, file_path=file_path, language=lang))
        findings.extend(scan_injection(result.source_code, file_path=file_path, language=lang))
        for v in findings:
            v.language = lang

    # ── Post-processing: false positive reduction ─────────────────────────────

    # 1. Comment-based suppression
    if enable_suppression:
        disabled = _parse_disabled_rules(source_code, lang)
        findings = _filter_suppressed(findings, disabled)

    # 2. Confidence threshold filtering
    findings = _filter_by_confidence(findings, min_confidence)

    # 3. Deduplicate findings (same rule, file, line, code)
    findings = _deduplicate_findings(findings)

    return findings


def analyze_code(source_code: str, file_path: str = "<memory>",
                 language: str = "python"):
    """Alias for backward compatibility."""
    return analyze_source(source_code, file_path, language)
