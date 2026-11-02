"""SARIF 2.1.0 report."""
import json
from pathlib import Path
from urllib.parse import quote

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _uri(file_path: str) -> str:
    path = Path(file_path)
    return path.as_uri() if path.is_absolute() else quote(path.as_posix())


def _region(v) -> dict:
    region = {"startLine": max(v.line or 1, 1)}
    # shortcut: columns stay UTF-8 bytes (SARIF wants characters), off on non-ASCII lines, fix needs the source text
    if v.col is not None:
        region["startColumn"] = v.col + 1
    if v.end_line:
        region["endLine"] = v.end_line
        if v.end_col is not None:
            region["endColumn"] = v.end_col + 1
    return region


def _result(v, rule_index: int) -> dict:
    # No region snippet: v.code can be the hardcoded secret itself.
    return {
        "ruleId": v.rule_id,
        "ruleIndex": rule_index,
        # PYGERR is a result, not a tool notification: consumers that read only results must not see a clean file.
        "level": "error" if v.rule_id == "PYGERR" else LEVELS.get(v.severity, "warning"),
        "message": {"text": f"{v.name}: {v.description}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": _uri(v.file_path or "<memory>")},
            "region": _region(v),
        }}],
    }


def write_sarif(findings: list, path: str, complete: bool):
    """complete=False marks a scan that hit a tool error, so an empty result list is not read as clean."""
    rules = {}
    for v in findings:
        rules.setdefault(v.rule_id, {
            "id": v.rule_id,
            "shortDescription": {"text": v.name},
            "properties": {"tags": ["security", v.cwe] if v.cwe else ["security"]},
        })
    rule_index = {rule_id: i for i, rule_id in enumerate(rules)}

    report = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "PyGuard", "rules": list(rules.values())}},
            "invocations": [{"executionSuccessful": complete}],
            "results": [_result(v, rule_index[v.rule_id]) for v in findings],
        }],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
