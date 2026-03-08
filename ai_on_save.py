import sys
import json
import os
from ai.batch_explainer import explain_findings_batch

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

def write_reports(findings, ai_results):
    ensure_dirs()

    txt_path = get_next_filename(TXT_DIR, ".txt")
    json_path = get_next_filename(JSON_DIR, ".json")

    with open(txt_path, "w", encoding="utf8") as f:
        f.write("PyGuard AI Security Report\n")
        f.write("================================\n\n")

        for i, v in enumerate(findings, start=1):
            f.write(f"{i}. Finding\n")
            f.write(f"Language: {v.get('language')}\n")
            f.write(f"File: {v.get('file_path')}\n")
            f.write(f"Line: {v.get('line')}\n")
            f.write(f"Rule: {v.get('name')}\n")
            f.write(f"Severity: {v.get('severity')}\n")
            f.write("Description:\n")
            f.write(f"{v.get('description')}\n\n")
            f.write("Code:\n")
            f.write(f"{v.get('code')}\n\n")

            ai = next((x for x in ai_results if x.get("index") == i), None)
            if ai:
                f.write("AI Risk:\n")
                f.write(f"{ai.get('risk','')}\n\n")
                f.write("AI Fix:\n")
                f.write(f"{ai.get('fix','')}\n\n")
                f.write("AI Example:\n")
                f.write(f"{ai.get('example','')}\n\n")
                f.write("AI Notes:\n")
                f.write(f"{ai.get('notes','')}\n\n")

            f.write("================================\n\n")

    payload = {
        "findings": findings,
        "ai_results": ai_results
    }
    with open(json_path, "w", encoding="utf8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return txt_path, json_path

def main():
    raw = sys.stdin.read().strip()
    if not raw:
        sys.exit(0)

    findings = json.loads(raw)

    ai_results = explain_findings_batch(
        [type("V", (), v) for v in findings]
    )

    txt_path, json_path = write_reports(findings, ai_results)

    sys.stdout.write(json.dumps({"txt": txt_path, "json": json_path}) + "\n")
    sys.stdout.flush()

if __name__ == "__main__":
    main()
