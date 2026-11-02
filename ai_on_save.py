"""
PyGuard AI On Save
------------------
VSCode extension tarafından tetiklenir.
stdin'den JSON findings alır, AI açıklaması üretir, sonucu stdout'a JSON yazar.

  --fix          stdin {"finding": {...}, "snippet": "..."} -> {"fix": "..."} veya {"error": "..."}
  --report PATH  stdin findings (sidebar'daki "ai" alanıyla) -> HTML rapor PATH'e, {"path": PATH}
"""

import sys
import json
from core.result import Vulnerability
from ai.client import explain_batch, redact_findings, suggest_fix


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

    if ai_results and ai_results[0].get("error"):
        note = ai_results[0].get("notes", "Unknown AI error")
        sys.stderr.write(f"[ai_on_save] {note}\n")
        sys.stdout.write(json.dumps({"error": note}) + "\n")
        sys.exit(0)

    sys.stdout.write(json.dumps({"findings": _build_report(findings, ai_results)}) + "\n")
    sys.stdout.flush()


def fix_main():
    req = json.loads(sys.stdin.read())
    found = _findings_from_dicts([req.get("finding") or {}])
    if not found:
        sys.stdout.write(json.dumps({"error": "Invalid finding."}) + "\n")
        return
    try:
        fix = suggest_fix(found[0], str(req.get("snippet") or ""), req.get("issue_line"))
        sys.stdout.write(json.dumps({"fix": fix}) + "\n")
    except RuntimeError as e:
        sys.stdout.write(json.dumps({"error": str(e)}) + "\n")


def report_main(output_path: str):
    from output.html_reporter import generate_html_report

    raw = json.loads(sys.stdin.read())
    findings = _findings_from_dicts(raw)
    # html_reporter numbers AI results 1-based over non-PYGERR findings
    explained = [d for d in raw if d.get("rule_id") != "PYGERR"]
    ai_results = [{"index": i, **{k: str((d.get("ai") or {}).get(k) or "") for k in ("risk", "fix", "example", "notes")}}
                  for i, d in enumerate(explained, start=1) if d.get("ai")]
    path = generate_html_report(redact_findings(findings, mask_literals=False), ai_results=ai_results, output_path=output_path)
    sys.stdout.write(json.dumps({"path": path}) + "\n")


if __name__ == "__main__":
    # The extension writes UTF-8 whatever the OS locale says
    sys.stdin.reconfigure(encoding="utf-8")
    if sys.argv[1:2] == ["--fix"]:
        fix_main()
    elif sys.argv[1:2] == ["--report"] and len(sys.argv) > 2:
        report_main(sys.argv[2])
    else:
        main()
