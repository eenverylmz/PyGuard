import sys
import json
import os
from core.analyzer import analyze_code
try:
    from ai.background_ai import generate_ai_reports
    _HAS_AI_REPORTS = True
except Exception as e:
    _HAS_AI_REPORTS = False
    _AI_IMPORT_ERROR = str(e)
from output.html_reporter import generate_html_report

EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".java": "java",
    ".php": "php",
    ".phtml": "php",
    ".go": "go",
    ".rs": "rust",
}

def detect_language(filepath: str) -> str:
    _, ext = os.path.splitext(filepath.lower())
    return EXT_TO_LANG.get(ext, "generic")

def print_findings(findings):
    if not findings:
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

def usage():
    print("Usage: python3 cli.py <file_or_dir> [--json] [--html] [--ai]")
    print()
    print("  --json   Output results as JSON")
    print("  --html   Generate HTML report")
    print("  --ai     Run AI explanation (requires GEMINI_API_KEY)")
    sys.exit(1)

def collect_files(target: str) -> list[str]:
    if os.path.isfile(target):
        return [target]
    if os.path.isdir(target):
        result = []
        for root, _, files in os.walk(target):
            for fname in files:
                result.append(os.path.join(root, fname))
        return result
    print(f"Error: '{target}' is not a file or directory.")
    sys.exit(1)

def main():
    if len(sys.argv) < 2:
        usage()

    target = sys.argv[1]
    if target in ("-h", "--help"):
        usage()

    json_mode  = "--json" in sys.argv
    html_mode  = "--html" in sys.argv
    ai_enabled = "--ai"   in sys.argv

    files = collect_files(target)
    all_findings = []

    for filepath in files:
        language = detect_language(filepath)
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                code = f.read()
        except Exception as e:
            print(f"[WARN] Could not read {filepath}: {e}")
            continue

        findings = analyze_code(code, file_path=filepath, language=language)
        all_findings.extend(findings)

    if json_mode:
        print_json(all_findings)
    else:
        print_findings(all_findings)

    ai_results = []
    if ai_enabled:
        if not all_findings:
            print("[AI] No findings to explain.")
        else:
            from ai.client import explain_batch
            ai_results = explain_batch(all_findings)
            generate_ai_reports(all_findings)

    if html_mode:
        if not all_findings:
            print("[HTML] No findings to report.")
        else:
            path = generate_html_report(all_findings, ai_results=ai_results if ai_enabled else [])
            print(f"✅ HTML report saved to {path}")

if __name__ == "__main__":
    main()