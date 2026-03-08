import sys
import json
import os
from core.analyzer import analyze_code
from ai.background_ai import generate_ai_reports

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
    print("\n=== Static Analysis Results ===\n")
    for v in findings:
        print(f"[{v.severity}] {v.name} (line {v.line})")
        print(v.description)
        print("-" * 50)
    print("\nAI Explanation is waiting, please wait...\n")

def print_json(findings):
    report = [v.to_dict() for v in findings]
    print(json.dumps(report, indent=2))

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 cli.py <file> [--json] [--no-ai]")
        sys.exit(1)

    filepath = sys.argv[1]
    json_mode = "--json" in sys.argv
    ai_enabled = "--no-ai" not in sys.argv

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        code = f.read()

    language = detect_language(filepath)

    # Static analysis
    findings = analyze_code(code, file_path=filepath, language=language)

    if json_mode:
        print_json(findings)
    else:
        print_findings(findings)

    # AI reports (sonradan)
    if ai_enabled:
        generate_ai_reports(findings)

if __name__ == "__main__":
    main()