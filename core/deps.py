"""Known-vulnerability lookup for pinned requirements through OSV.

Sends package names and versions to api.osv.dev, so only cli.py --deps may call this.
"""
import re

import requests

from core.result import Vulnerability

OSV_URL = "https://api.osv.dev/v1/querybatch"
RULE_ID = "PYG400"

_PIN_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([^\s,;*=]+)")


def parse_requirements(path: str) -> tuple[list, int]:
    """Return ([(name, version, line_number, text)], unpinned_line_count)."""
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        lines = f.read().splitlines()

    pins = []
    skipped = 0
    joined = ""
    for number, raw in enumerate(lines, 1):
        if not joined:
            start = number
        joined += raw
        if joined.endswith("\\"):
            joined = joined[:-1]
            continue
        text = re.sub(r"(^|\s)#.*", "", joined).strip()
        joined = ""
        if not text:
            continue
        match = _PIN_RE.fullmatch(text.split(";")[0].split(" --hash")[0].strip())
        if match:
            pins.append((match.group(1), match.group(2), start, text))
        else:
            skipped += 1
    return pins, skipped


def _finding(vuln_id: str, pin: tuple, path: str) -> Vulnerability:
    name, version, line, text = pin
    # shortcut: querybatch returns only IDs, so severity is a flat "high" and GHSA/PYSEC aliases
    # of one issue both appear; fetching /v1/vulns/{id} per ID would give real values
    return Vulnerability(
        rule_id=RULE_ID,
        name=f"Vulnerable dependency: {name} {version} ({vuln_id})",
        severity="high",
        description=f"{name} {version} has a known vulnerability: https://osv.dev/vulnerability/{vuln_id}",
        line=line,
        code=text,
        file_path=path,
        cwe="CWE-1395",
        confidence=1.0,
    )


def scan_requirements(path: str) -> tuple[list, int, int]:
    """Return (findings, pinned_count, unpinned_line_count). Network and response errors
    propagate: a failed lookup must never read as clean."""
    pins, skipped = parse_requirements(path)
    findings = []
    # shortcut: OSV caps a batch at 1000 queries, a larger file fails loudly, chunk if that ever happens
    pending = [({"package": {"name": pin[0], "ecosystem": "PyPI"}, "version": pin[1]}, pin) for pin in pins]
    while pending:
        response = requests.post(OSV_URL, json={"queries": [query for query, _ in pending]}, timeout=30)
        response.raise_for_status()
        next_pages = []
        for (query, pin), result in zip(pending, response.json()["results"], strict=True):
            findings.extend(_finding(vuln["id"], pin, path) for vuln in result.get("vulns", []))
            if result.get("next_page_token"):
                next_pages.append(({**query, "page_token": result["next_page_token"]}, pin))
        pending = next_pages
    return findings, len(pins), skipped
