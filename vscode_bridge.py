#!/usr/bin/env python3
"""
Persistent stdin/stdout bridge for PyGuard VS Code extension.

Protocol (JSON lines, request-response):
  Request:  {"source": "...", "file_path": "...", "language": "...", "_tag": 1}
  Response: {"_tag": 1, "findings": [{"rule_id": "...", ...}, ...]}
            (a plain findings list when the request has no _tag)

The process stays alive for the lifetime of the extension, eliminating
Python interpreter startup overhead on every save.
"""
import sys
import json

def _bootstrap():
    """Import analyzer once at startup."""
    from core.analyzer import analyze_source
    return analyze_source

def main():
    # The extension writes UTF-8 whatever the OS locale says
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")

    analyze_source = _bootstrap()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("request must be an object")
        except Exception:
            sys.stdout.write(json.dumps({"error": "invalid json"}) + "\n")
            sys.stdout.flush()
            continue

        req_tag = req.get("_tag")
        source = req.get("source", "")
        file_path = req.get("file_path", "<memory>")
        language = req.get("language", "")

        try:
            findings = analyze_source(source, file_path=file_path, language=language)
            out = [v.to_dict() for v in findings]
        except Exception as e:
            out = [{"rule_id": "PYGERR", "name": "Analysis Error",
                    "severity": "medium", "description": str(e),
                    "line": 1, "code": "", "file_path": file_path,
                    "language": language}]

        # Echo back the tag so the caller can match response to request
        if req_tag:
            out = {"_tag": req_tag, "findings": out}

        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
