"""
PyGuard AI On Save
------------------
VSCode extension tarafından tetiklenir.
stdin'den JSON findings alır, AI açıklaması üretir, dosyaya yazar.
"""

import sys
import json
import os
from core.result import Vulnerability
from ai.client import explain_batch

JSON_DIR  = "AI_FINDINGS_JSON"
TXT_DIR   = "AI_FINDINGS_TXT"
BASE_NAME = "AI_EXPLANATIONS"


def _ensure_dirs():
    os.makedirs(JSON_DIR, exist_ok=True)
    os.makedirs(TXT_DIR, exist_ok=True)


def _next_filename(directory: str, extension: str) -> str:
    i = 0
    while True:
        name = f"{BASE_NAME}{extension}" if i == 0 else f"{BASE_NAME}_{i}{extension}"
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            return path
        i += 1


def _findings_from_dicts(raw: list[dict]) -> list[Vulnerability]:
    """
    JSON dict listesini Vulnerability listesine çevirir.
    Eski kod burada type("V", (), v) fake object kullanıyordu — temizlendi.
    """
    result = []
    for d in raw:
        try:
            v = Vulnerability(
                rule_id     = d.get("rule_id", ""),
                name        = d.get("name", ""),
                severity    = d.get("severity", ""),
                description = d.get("description", ""),
                line        = d.get("line", 0),
                code        = d.get("code", ""),
                file_path   = d.get("file_path"),
                language    = d.get("language"),
                col         = d.get("col"),
                end_line    = d.get("end_line"),
                end_col     = d.get("end_col"),
                cwe         = d.get("cwe"),
                confidence  = d.get("confidence"),
            )
            result.append(v)
        except Exception:
            continue
    return result


def _write_txt(findings: list, ai_results: list, path: str):
    ai_map = {r.get("index"): r for r in ai_results if r.get("index")}

    with open(path, "w", encoding="utf-8") as f:
        f.write("PyGuard AI Security Report\n")
        f.write("=" * 40 + "\n\n")

        for i, v in enumerate(findings, start=1):
            f.write(f"{i}. {v.name}\n")
            f.write(f"   Severity   : {v.severity}\n")
            f.write(f"   Language   : {v.language or 'unknown'}\n")
            f.write(f"   File       : {v.file_path or '<memory>'}\n")
            f.write(f"   Line       : {v.line}\n")
            f.write(f"   CWE        : {v.cwe or 'N/A'}\n")
            f.write(f"   Description: {v.description}\n")
            f.write(f"   Code       : {v.code}\n\n")

            ai = ai_map.get(i)
            if ai:
                note = ai.get("notes", "")
                if note.startswith("⚠️"):
                    f.write(f"   AI         : {note}\n")
                else:
                    f.write(f"   Risk       : {ai.get('risk', '')}\n")
                    f.write(f"   Fix        : {ai.get('fix', '')}\n")
                    if ai.get("example"):
                        f.write(f"   Example    : {ai.get('example')}\n")
                    if note:
                        f.write(f"   Notes      : {note}\n")

            f.write("-" * 40 + "\n\n")


def _write_json(findings: list, ai_results: list, path: str):
    ai_map = {r.get("index"): r for r in ai_results if r.get("index")}

    report = []
    for i, v in enumerate(findings, start=1):
        entry = v.to_dict()
        ai = ai_map.get(i)
        if ai:
            entry["ai_risk"]    = ai.get("risk", "")
            entry["ai_fix"]     = ai.get("fix", "")
            entry["ai_example"] = ai.get("example", "")
            entry["ai_notes"]   = ai.get("notes", "")
        report.append(entry)

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)


def main():
    raw = sys.stdin.read().strip()
    if not raw:
        sys.exit(0)

    try:
        raw_findings = json.loads(raw)
    except json.JSONDecodeError as e:
        sys.stderr.write(f"[ai_on_save] JSON parse error: {e}\n")
        sys.exit(1)

    findings = _findings_from_dicts(raw_findings)
    if not findings:
        sys.stdout.write(json.dumps({"error": "No valid findings received."}) + "\n")
        sys.exit(0)

    ai_results = explain_batch(findings)

    if ai_results and ai_results[0].get("index") == 0:
        note = ai_results[0].get("notes", "Unknown AI error")
        sys.stderr.write(f"[ai_on_save] {note}\n")
        sys.stdout.write(json.dumps({"error": note}) + "\n")
        sys.exit(0)

    _ensure_dirs()
    txt_path  = _next_filename(TXT_DIR, ".txt")
    json_path = _next_filename(JSON_DIR, ".json")

    _write_txt(findings, ai_results, txt_path)
    _write_json(findings, ai_results, json_path)

    sys.stdout.write(json.dumps({"txt": txt_path, "json": json_path}) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()