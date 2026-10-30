import sys
import json
import os
from core.analyzer import analyze_code
from core.language_parser import EXT_MAP

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__"}

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_TOOL_ERROR = 2


def warn(message: str):
    """Status lines go to stderr so stdout stays parseable with --json."""
    print(message, file=sys.stderr)

def print_findings(findings, complete: bool):
    if not findings:
        if complete:
            print("\n✅ No vulnerabilities found.\n")
        return

    print(f"\n=== PyGuard Static Analysis Results ===\n")
    for v in findings:
        cwe = getattr(v, "cwe", None)
        cwe_str = f" [{cwe}]" if cwe else ""
        print(f"[{v.severity.upper()}] {v.name}{cwe_str}")
        print(f"  File : {getattr(v, 'file_path', '<memory>')}:{v.line}")
        print(f"  Code : {v.code}")
        print(f"  Info : {v.description}")
        print("-" * 50)

    print(f"\n{len(findings)} finding(s) detected.\n")

def print_json(findings):
    report = [v.to_dict() for v in findings]
    print(json.dumps(report, indent=2))

def usage(exit_code: int):
    out = sys.stdout if exit_code == EXIT_CLEAN else sys.stderr
    print("Usage: python3 cli.py <file_or_dir> [--json] [--html] [--ai]", file=out)
    print(file=out)
    print("  --json   Output results as JSON", file=out)
    print("  --html   Generate HTML report", file=out)
    print("  --ai     Run AI explanation (uses PYGUARD_AI_PROVIDER, default ollama)", file=out)
    print(file=out)
    print("Exit codes: 0 clean, 1 findings, 2 tool error or a file that could not be analyzed", file=out)
    sys.exit(exit_code)

def collect_files(target: str) -> list[str]:
    if os.path.isfile(target):
        return [target]
    if os.path.isdir(target):
        result = []
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                if os.path.splitext(fname)[1].lower() in EXT_MAP:
                    result.append(os.path.join(root, fname))
        return result
    warn(f"Error: '{target}' is not a file or directory.")
    sys.exit(EXIT_TOOL_ERROR)

def main():
    args = sys.argv[1:]
    if "-h" in args or "--help" in args:
        usage(EXIT_CLEAN)

    targets = [a for a in args if not a.startswith("-")]
    if not targets:
        usage(EXIT_TOOL_ERROR)

    json_mode  = "--json" in args
    html_mode  = "--html" in args
    ai_enabled = "--ai"   in args

    files = collect_files(targets[0])
    all_findings = []
    tool_error = not files
    if not files:
        warn(f"[WARN] No supported files found in {targets[0]}")

    for filepath in files:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                code = f.read()
            all_findings.extend(analyze_code(code, file_path=filepath))
        except Exception as e:
            warn(f"[WARN] Could not analyze {filepath}: {e}")
            tool_error = True

    # PYGERR entries go last: AI results are matched to findings by position
    all_findings.sort(key=lambda v: v.rule_id == "PYGERR")
    tool_error = tool_error or any(v.rule_id == "PYGERR" for v in all_findings)

    if json_mode:
        print_json(all_findings)
    else:
        print_findings(all_findings, complete=not tool_error)

    ai_results = []
    if ai_enabled:
        explainable = [v for v in all_findings if v.rule_id != "PYGERR"]
        if not explainable:
            warn("[AI] No findings to explain.")
        else:
            from ai.background_ai import generate_ai_reports
            from ai.client import explain_batch
            ai_results = explain_batch(explainable)
            if ai_results and ai_results[0].get("index") == 0:
                warn(f"[AI] {ai_results[0].get('notes')}")
                ai_results = []
            else:
                generate_ai_reports(explainable, ai_results)

    if html_mode:
        if not all_findings:
            warn("[HTML] No findings to report.")
        else:
            from output.html_reporter import generate_html_report
            path = generate_html_report(all_findings, ai_results=ai_results)
            warn(f"✅ HTML report saved to {path}")

    if tool_error:
        sys.exit(EXIT_TOOL_ERROR)
    sys.exit(EXIT_FINDINGS if all_findings else EXIT_CLEAN)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # an uncaught traceback would exit 1, which means "findings"
        warn(f"Error: {e}")
        sys.exit(EXIT_TOOL_ERROR)
