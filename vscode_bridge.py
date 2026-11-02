#!/usr/bin/env python3
"""
Persistent stdin/stdout bridge for PyGuard VS Code extension.

Protocol (JSON lines, request-response):
  Request:  {"source": "...", "file_path": "...", "language": "...", "_tag": 1,
             "min_confidence": 0.5, "scan_root": "/workspace"}
            min_confidence and scan_root are optional. scan_root marks a workspace
            scan, where the exclude list of .pyguard.toml applies relative to it.
  Response: {"_tag": 1, "findings": [{"rule_id": "...", ...}, ...]}
            (a plain findings list when the request has no _tag)
            "hidden": n is added when .pyguard.toml removed n findings.
            A finding gains "suppressible": false when a directive above its line
            would be ignored or would break the file.
            {"_tag": 1, "error": "..."} when .pyguard.toml is invalid or the
            analyzer cannot start

The process stays alive for the lifetime of the extension, eliminating
Python interpreter startup overhead on every save.
"""
import os
import sys
import json

def _bootstrap():
    """Import analyzer once at startup."""
    from core.analyzer import analyze_source
    return analyze_source

def _excluded(file_path: str, root: str, patterns: list) -> bool:
    """Check the path and each parent, as the CLI's directory walk prunes them."""
    from cli import is_excluded
    parts = os.path.relpath(file_path, root).split(os.sep)
    return any(is_excluded("/".join(parts[:i]), patterns) for i in range(1, len(parts) + 1))

def _parse_failed(result) -> bool:
    return result.tree is None or getattr(getattr(result.tree, "root_node", None), "has_error", False)

def _unsuppressible(source: str, file_path: str, language: str, lines: set) -> set:
    """Lines where the extension's suppress comment would not work, asked of the analyzer itself."""
    from core.analyzer import _parse_disabled_rules
    from core.language_parser import parse_source

    text = source.split("\n")
    lines = sorted(line for line in lines if 1 <= line <= len(text))
    # A comment after a backslash ends the statement, and what is left can still parse with another meaning.
    continued = {line for line in lines if line > 1 and text[line - 2].rstrip().endswith("\\")}
    candidates = [line for line in lines if line not in continued]

    base = parse_source(source, file_path, language)
    prefix = "#" if base.language == "python" else "//"
    for line in reversed(candidates):
        text.insert(line - 1, f"{prefix} pyguard: disable-next-line PYG000")
    edited = "\n".join(text)
    result = parse_source(edited, file_path, language)
    # shortcut: one line that breaks the parse withholds the action for the whole file, test lines singly if that shows up
    if _parse_failed(result) and not _parse_failed(base):
        return set(lines)
    # shortcut: languages without a parser match any "// pyguard:" text, so a multi-line PHP or Rust string passes here
    disabled = _parse_disabled_rules(edited, result.language, result.tree)
    return continued | {line for i, line in enumerate(candidates) if "PYG000" not in disabled.get(line + i + 1, ())}

def _reply(payload):
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()

def main():
    # The extension writes UTF-8 whatever the OS locale says
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")

    startup_error = None
    try:
        analyze_source = _bootstrap()
        from core.config import apply_config, load_config
    except Exception as e:  # e.g. too old a Python: answer each scan, so the extension can say why
        startup_error = f"cannot start on Python {sys.version.split()[0]} (PyGuard needs 3.11+): {e}"

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("request must be an object")
        except Exception:
            _reply({"error": "invalid json"})
            continue

        req_tag = req.get("_tag")
        source = req.get("source", "")
        file_path = req.get("file_path", "<memory>")
        language = req.get("language", "")
        scan_root = req.get("scan_root")

        if startup_error:
            _reply({"_tag": req_tag, "error": startup_error})
            continue

        try:
            # An unsaved file has no place in the tree; a relative name would resolve to our cwd.
            cfg = load_config(file_path) if os.path.isabs(file_path) else {}
        except ValueError as e:
            _reply({"_tag": req_tag, "error": str(e)})
            continue

        hidden = 0
        try:
            # shortcut: an excluded file is not counted as hidden, that needs scanning it anyway
            if scan_root and _excluded(file_path, scan_root, cfg.get("exclude", [])):
                out = []
            else:
                findings = analyze_source(source, file_path=file_path, language=language,
                                          min_confidence=float(req.get("min_confidence") or 0))
                kept = apply_config(findings, cfg)
                hidden = kept.hidden
                out = [v.to_dict() for v in kept]
                lines = {v.line for v in kept if v.rule_id != "PYGERR"}
                blocked = _unsuppressible(source, file_path, language, lines) if lines else ()
                for finding in out:
                    if finding["line"] in blocked:
                        finding["suppressible"] = False
        except Exception as e:
            out = [{"rule_id": "PYGERR", "name": "Analysis Error",
                    "severity": "medium", "description": str(e),
                    "line": 1, "code": "", "file_path": file_path,
                    "language": language}]

        # Echo back the tag so the caller can match response to request
        reply = {"_tag": req_tag, "findings": out}
        if hidden:
            reply["hidden"] = hidden
        _reply(reply if req_tag else out)

if __name__ == "__main__":
    main()
