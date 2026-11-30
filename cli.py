import argparse
import fnmatch
import re
import sys
import json
import os
from core.analyzer import analyze_code
from core.config import apply_config, find_config, load_config, validate_config
from core.language_parser import EXT_MAP
from core.redact import redact_findings

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__"}

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_TOOL_ERROR = 2


def printable(text) -> str:
    """Scanned code and file names are untrusted: drop terminal escapes and text-direction controls."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "", str(text))

def warn(message: str):
    """Status lines go to stderr so stdout stays parseable with --json."""
    print(printable(message), file=sys.stderr)

def print_findings(findings, complete: bool):
    if not findings:
        if complete:
            print("\n✅ No vulnerabilities found.\n")
        return

    print(f"\n=== PyGuard Static Analysis Results ===\n")
    for v in findings:
        cwe = getattr(v, "cwe", None)
        cwe_str = f" [{cwe}]" if cwe else ""
        print(printable(f"[{v.severity.upper()}] {v.name}{cwe_str}"))
        print(printable(f"  File : {getattr(v, 'file_path', '<memory>')}:{v.line}"))
        print(printable(f"  Code : {v.code}"))
        print(printable(f"  Info : {v.description}"))
        print("-" * 50)

    print(f"\n{len(findings)} finding(s) detected.\n")

def print_json(findings):
    report = [v.to_dict() for v in findings]
    print(json.dumps(report, indent=2))

def parse_args():
    parser = argparse.ArgumentParser(
        prog="pyguard",
        epilog="Exit codes: 0 clean, 1 findings, 2 tool error or a file that could not be analyzed",
    )
    parser.add_argument("target", help="file or directory to scan")
    parser.add_argument("--json", action="store_true", help="output results as JSON")
    parser.add_argument("--html", action="store_true", help="generate HTML report")
    parser.add_argument("--ai", action="store_true",
                        help="run AI explanation (uses PYGUARD_AI_PROVIDER, default ollama)")
    parser.add_argument("--severity", type=str.lower, metavar="LEVEL",
                        help="minimum severity: low, medium, high or critical")
    parser.add_argument("--exclude", metavar="A,B", help="comma-separated globs to skip, added to the config's")
    parser.add_argument("--min-confidence", type=float, metavar="N", help="minimum confidence, 0.0 to 1.0")
    parser.add_argument("--sarif", metavar="PATH", help="also write a SARIF 2.1.0 report to PATH")
    parser.add_argument("--no-config", action="store_true", help="ignore .pyguard.toml")
    parser.add_argument("--deps", action="store_true",
                        help="check pinned requirements.txt versions against OSV (sends names and versions to api.osv.dev)")
    return parser.parse_args()

def is_excluded(rel_path: str, patterns: list) -> bool:
    """Called per path during the walk, so a pattern naming a directory prunes all of it."""
    rel_path = rel_path.replace(os.sep, "/")
    name = rel_path.rsplit("/", 1)[-1]
    # shortcut: globs are relative to the scan target, not to the config file, matters only when scanning a subdirectory
    return any(fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(name, p.removeprefix("**/")) for p in patterns)

def collect_files(target: str, exclude=()) -> list[str]:
    """An explicitly named file is always scanned; exclude applies to directory walks."""
    if os.path.isfile(target):
        return [target]
    if os.path.isdir(target):
        result = []
        for root, dirs, files in os.walk(target):
            rel_root = os.path.relpath(root, target)
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS
                       and not is_excluded(os.path.normpath(os.path.join(rel_root, d)), exclude)]
            for fname in files:
                if os.path.splitext(fname)[1].lower() in EXT_MAP \
                        and not is_excluded(os.path.normpath(os.path.join(rel_root, fname)), exclude):
                    result.append(os.path.join(root, fname))
        return result
    warn(f"Error: '{target}' is not a file or directory.")
    sys.exit(EXIT_TOOL_ERROR)

def run():
    args = parse_args()

    config_path = None if args.no_config else find_config(args.target)
    cfg = load_config(args.target) if config_path else {}
    if args.severity:
        cfg["severity"] = args.severity
    if args.min_confidence is not None:
        cfg["min_confidence"] = args.min_confidence
    if args.exclude:
        cfg["exclude"] = cfg.get("exclude", []) + [p.strip() for p in args.exclude.split(",") if p.strip()]
    validate_config(cfg, "command line")

    files = collect_files(args.target, cfg.get("exclude", []))
    all_findings = []
    tool_error = not files
    if not files:
        warn(f"[WARN] No supported files found in {args.target}")

    for filepath in files:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                code = f.read()
            all_findings.extend(analyze_code(code, file_path=filepath))
        except Exception as e:
            warn(f"[WARN] Could not analyze {filepath}: {e}")
            tool_error = True

    if args.deps:
        from core.deps import scan_requirements
        base = args.target if os.path.isdir(args.target) else os.path.dirname(args.target)
        try:
            dep_findings, pinned, skipped = scan_requirements(os.path.join(base, "requirements.txt"))
            all_findings.extend(dep_findings)
            warn(f"[DEPS] {pinned} pinned package(s) checked, {skipped} unpinned line(s) skipped.")
            if skipped and not pinned:
                warn("[DEPS] No pinned packages, so nothing was checked.")
                tool_error = True
        except Exception as e:
            warn(f"[DEPS] Dependency check failed: {e}")
            tool_error = True

    all_findings = apply_config(all_findings, cfg)
    if config_path:
        excluded = len(collect_files(args.target)) - len(files)
        warn(f"[CONFIG] Using {config_path}: {all_findings.hidden} finding(s) hidden, "
             f"{excluded} file(s) excluded (counts include command-line filters).")

    # PYGERR entries go last: AI results are matched to findings by position
    all_findings.sort(key=lambda v: v.rule_id == "PYGERR")
    tool_error = tool_error or any(v.rule_id == "PYGERR" for v in all_findings)
    report = redact_findings(all_findings, mask_literals=False)  # 1:1, so the PYGERR order holds

    if args.json:
        print_json(report)
    else:
        print_findings(report, complete=not tool_error)

    if args.sarif:
        from core.sarif import write_sarif
        write_sarif(all_findings, args.sarif, complete=not tool_error)
        warn(f"SARIF report saved to {args.sarif}")

    ai_results = []
    if args.ai:
        explainable = [v for v in all_findings if v.rule_id != "PYGERR"]
        if not explainable:
            warn("[AI] No findings to explain.")
        else:
            from ai.background_ai import generate_ai_reports
            from ai.client import explain_batch
            ai_results = explain_batch(explainable)
            if ai_results and ai_results[0].get("error"):
                warn(f"[AI] {ai_results[0].get('notes')}")  # kept in ai_results: the HTML report shows it as a banner
            else:
                generate_ai_reports(explainable, ai_results)

    if args.html:
        if tool_error and not all_findings:
            warn("[HTML] Scan failed, no report written.")  # "0 findings" would read as clean
        else:
            from output.html_reporter import generate_html_report
            path = generate_html_report(report, ai_results=ai_results)
            warn(f"✅ HTML report saved to {path}")

    if tool_error:
        sys.exit(EXIT_TOOL_ERROR)
    sys.exit(EXIT_FINDINGS if all_findings else EXIT_CLEAN)

def main():
    try:
        run()
    except Exception as e:  # an uncaught traceback would exit 1, which means "findings"
        warn(f"Error: {e}")
        sys.exit(EXIT_TOOL_ERROR)

if __name__ == "__main__":
    main()
