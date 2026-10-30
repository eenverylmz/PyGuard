"""
PyGuard AI On Save
------------------
VSCode extension tarafından tetiklenir.
stdin'den JSON findings alır, AI açıklaması üretir, sonucu stdout'a JSON yazar.
"""

import sys
import json
from core.result import Vulnerability
from ai.client import explain_batch, redact_findings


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


def _build_report(findings: list, ai_results: list) -> list[dict]:
    ai_map = {r["index"]: r for r in ai_results}

    report = []
    for i, v in enumerate(findings, start=1):
        entry = v.to_dict()
        ai = ai_map.get(i)
        if ai:
            entry["ai_risk"]    = ai["risk"]
            entry["ai_fix"]     = ai["fix"]
            entry["ai_example"] = ai["example"]
            entry["ai_notes"]   = ai["notes"]
        report.append(entry)
    return report


def main():
    raw = sys.stdin.read().strip()
    if not raw:
        sys.exit(0)

    try:
        raw_findings = json.loads(raw)
    except json.JSONDecodeError as e:
        sys.stderr.write(f"[ai_on_save] JSON parse error: {e}\n")
        sys.exit(1)

    findings = redact_findings(_findings_from_dicts(raw_findings))
    if not findings:
        sys.stdout.write(json.dumps({"error": "No valid findings received."}) + "\n")
        sys.exit(0)

    ai_results = explain_batch(findings)

    if ai_results and ai_results[0].get("index") == 0:
        note = ai_results[0].get("notes", "Unknown AI error")
        sys.stderr.write(f"[ai_on_save] {note}\n")
        sys.stdout.write(json.dumps({"error": note}) + "\n")
        sys.exit(0)

    sys.stdout.write(json.dumps({"findings": _build_report(findings, ai_results)}) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    # The extension writes UTF-8 whatever the OS locale says
    sys.stdin.reconfigure(encoding="utf-8")
    main()
