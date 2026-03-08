from engine.rule_engine import run_rules
from core.generic_scanner import scan_secrets, scan_injection
from core.AST_parser import safe_parse

def analyze_source(source_code: str, file_path: str = "<memory>", language: str = "python"):
    lang = (language or "python").lower()

    if lang == "python" or (file_path and file_path.endswith(".py")):
        res = safe_parse(source_code, filename=file_path)
        if not res.tree:
            return []

        findings = run_rules(res.tree, source_code=source_code, file_path=file_path)
        for v in findings:
            v.language = "python"
        return findings

    generic_findings = []
    generic_findings.extend(scan_secrets(source_code, file_path=file_path, language=lang))
    generic_findings.extend(scan_injection(source_code, file_path=file_path, language=lang))

    for v in generic_findings:
        v.language = lang

    return generic_findings

def analyze_code(source_code: str, file_path: str = "<memory>", language: str = "python"):
    return analyze_source(source_code, file_path, language)