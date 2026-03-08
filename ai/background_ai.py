import os
import json
from ai.explainer import explain_vulnerability

JSON_DIR = "AI_FINDINGS_JSON"
TXT_DIR = "AI_FINDINGS_TXT"
BASE_NAME = "AI_EXPLANATIONS"


def ensure_dirs():
    os.makedirs(JSON_DIR, exist_ok=True)
    os.makedirs(TXT_DIR, exist_ok=True)


def get_next_filename(directory, extension):
    i = 0
    while True:
        name = f"{BASE_NAME}{extension}" if i == 0 else f"{BASE_NAME}_{i}{extension}"
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            return path
        i += 1


def generate_txt_report(findings):
    ensure_dirs()
    filename = get_next_filename(TXT_DIR, ".txt")

    with open(filename, "w") as f:
        f.write("PyGuard AI Security Report\n")
        f.write("=" * 30 + "\n\n")

        for idx, v in enumerate(findings, 1):
            explanation = explain_vulnerability(v)

            # Rate limit gelirse dur
            if explanation.startswith("⚠️ API Error") and "RESOURCE_EXHAUSTED" in explanation:
                f.write("\n[INFO] AI quota exhausted. Remaining explanations skipped.\n")
                break

            f.write(f"{idx}. Vulnerability\n")
            f.write(f"Rule      : {v.name}\n")
            f.write(f"Severity  : {v.severity}\n")
            f.write(f"Line      : {v.line}\n")
            f.write(f"Description:\n{v.description}\n\n")
            f.write("AI Explanation:\n")
            f.write(explanation + "\n")
            f.write("-" * 50 + "\n\n")

    print(f"✅ TXT AI report saved to {filename}")


def generate_json_report(findings):
    ensure_dirs()
    report = []

    for v in findings:
        explanation = explain_vulnerability(v)

        if explanation.startswith("⚠️ API Error") and "RESOURCE_EXHAUSTED" in explanation:
            report.append({
                "info": "AI quota exhausted. Remaining explanations skipped."
            })
            break

        report.append({
            "line": v.line,
            "rule": v.name,
            "severity": v.severity,
            "description": v.description,
            "code": v.code,
            "ai_explanation": explanation
        })

    filename = get_next_filename(JSON_DIR, ".json")

    with open(filename, "w") as f:
        json.dump(report, f, indent=2)

    print(f"✅ JSON AI report saved to {filename}")


def generate_ai_reports(findings):
    print("[AI] Generating AI reports...\n")
    generate_txt_report(findings)
    generate_json_report(findings)
