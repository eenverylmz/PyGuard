import sys
import json
from core.analyzer import analyze_source

def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except Exception:
            continue

        source = req.get("source", "")
        file_path = req.get("file_path", "<memory>")
        language = req.get("language", "python")

        findings = analyze_source(source, file_path=file_path, language=language)
        out = [v.to_dict() for v in findings]

        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()

if __name__ == "__main__":
    main()
