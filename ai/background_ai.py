import os
import json

try:
    from ai.explainer import explain_vulnerability  # noqa: F401
    _AI_AVAILABLE = True
except Exception:  # google / ollama deps may be missing
    _AI_AVAILABLE = False
    explain_vulnerability = None  # type: ignore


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


def generate_txt_report(findings) -> None:
    if not findings:
        return
    _ensure_dirs()
    path = _next_filename("AI_FINDINGS_TXT", ".txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("PyGuard AI Security Report\n")
        f.write("=" * 40 + "\n\n")
        for idx, v in enumerate(findings, start=1):
            explanation = (explain_vulnerability(v) if _AI_AVAILABLE else "(AI unavailable)") if explain_vulnerability else "(AI unavailable)"
            f.write(f"{idx}. {v.name}\n")
            f.write(f"   Severity  : {v.severity}\n")
            f.write(f"   Language  : {getattr(v, 'language', None) or 'unknown'}\n")
            f.write(f"   File      : {getattr(v, 'file_path', None) or '<memory>'}\n")
            f.write(f"   Line      : {v.line}\n")
            f.write(f"   Rule      : {v.rule_id}\n")
            f.write(f"   CWE       : {getattr(v, 'cwe', None) or 'N/A'}\n")
            f.write(f"   Description:\n{v.description}\n\n")
            f.write("   AI Explanation:\n")
            f.write(str(explanation) + "\n")
            f.write("-" * 40 + "\n\n")
    print(f"✅ TXT AI report saved to {path}")


def generate_json_report(findings) -> None:
    if not findings:
        return
    _ensure_dirs()
    path = _next_filename("AI_FINDINGS_JSON", ".json")
    report = []
    for v in findings:
        explanation = (explain_vulnerability(v) if _AI_AVAILABLE else "(AI unavailable)") if explain_vulnerability else "(AI unavailable)"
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
            "ai_explanation": str(explanation),
        })
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"✅ JSON AI report saved to {path}")


def generate_ai_reports(findings) -> None:
    print("[AI] Generating AI reports...\n")
    generate_txt_report(findings)
    generate_json_report(findings)
