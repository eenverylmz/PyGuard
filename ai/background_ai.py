import os
import json
import sys

from ai.client import redact_findings


def _ensure_dirs() -> None:
    os.makedirs("AI_FINDINGS_JSON", exist_ok=True)
    os.makedirs("AI_FINDINGS_TXT", exist_ok=True)


def _next_filename(directory: str, extension: str) -> str:
    base = "AI_EXPLANATIONS"
    i = 0
    while True:
        name = f"{base}{extension}" if i == 0 else f"{base}_{i}{extension}"
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            return path
        i += 1


def _explanations(ai_results: list) -> dict:
    """Map finding position (1-based) to explanation text."""
    return {
        r["index"]: "\n".join(filter(None, (r["risk"], r["fix"], r["example"], r["notes"])))
        for r in ai_results
    }


def generate_txt_report(findings, ai_results: list) -> None:
    if not findings:
        return
    _ensure_dirs()
    path = _next_filename("AI_FINDINGS_TXT", ".txt")
    explanations = _explanations(ai_results)
    with open(path, "w", encoding="utf-8") as f:
        f.write("PyGuard AI Security Report\n")
        f.write("=" * 40 + "\n\n")
        for idx, v in enumerate(findings, start=1):
            f.write(f"{idx}. {v.name}\n")
            f.write(f"   Severity  : {v.severity}\n")
            f.write(f"   Language  : {getattr(v, 'language', None) or 'unknown'}\n")
            f.write(f"   File      : {getattr(v, 'file_path', None) or '<memory>'}\n")
            f.write(f"   Line      : {v.line}\n")
            f.write(f"   Rule      : {v.rule_id}\n")
            f.write(f"   CWE       : {getattr(v, 'cwe', None) or 'N/A'}\n")
            f.write(f"   Description:\n{v.description}\n\n")
            f.write("   AI Explanation:\n")
            f.write(explanations.get(idx, "(no AI explanation)") + "\n")
            f.write("-" * 40 + "\n\n")
    print(f"✅ TXT AI report saved to {path}", file=sys.stderr)


def generate_json_report(findings, ai_results: list) -> None:
    if not findings:
        return
    _ensure_dirs()
    path = _next_filename("AI_FINDINGS_JSON", ".json")
    explanations = _explanations(ai_results)
    report = []
    for idx, v in enumerate(findings, start=1):
        report.append({
            "rule_id": getattr(v, "rule_id", ""),
            "name": v.name,
            "severity": v.severity,
            "language": getattr(v, "language", None),
            "file_path": getattr(v, "file_path", None),
            "line": v.line,
            "cwe": getattr(v, "cwe", None),
            "description": v.description,
            "code": v.code,
            "ai_explanation": explanations.get(idx, "(no AI explanation)"),
        })
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"✅ JSON AI report saved to {path}", file=sys.stderr)


def generate_ai_reports(findings, ai_results: list) -> None:
    print("[AI] Generating AI reports...\n", file=sys.stderr)
    findings = redact_findings(findings)
    generate_txt_report(findings, ai_results)
    generate_json_report(findings, ai_results)
