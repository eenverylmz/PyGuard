# PyGuard 🛡️

**AST-based static security analysis tool for Python and more — with AI-powered explanations.**

PyGuard scans source code for security vulnerabilities without executing it. It combines deterministic rule-based detection with optional AI-assisted remediation suggestions via Google Gemini.

> 📦 Available on [VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=eenverylmz.pyguard)

---

## Features

- 🔍 **AST-based analysis** — structural code analysis, not text scanning
- 🎯 **16 built-in vulnerability rules** — covering OWASP Top 10 and CWE
- 🔌 **Modular rule engine** — add custom rules as standalone `.py` files
- 🤖 **AI explanations** — optional Gemini-powered remediation suggestions
- 🌐 **Multi-language support** — Python (AST) + JS, Java, Go, PHP, Rust (pattern-based)
- 💻 **VS Code extension** — real-time scanning with sidebar panel and Problems pane
- 📄 **JSON and human-readable output**

---

## Detected Vulnerability Classes

| Rule ID | Name | Severity | CWE |
|---------|------|----------|-----|
| PYG001 | Hardcoded Credential | High | CWE-798 |
| PYG002 | Use of eval() | Critical | CWE-94 |
| PYG003 | Use of exec() | Critical | CWE-94 |
| PYG004 | Unsafe yaml.load() | High | CWE-94 |
| PYG005 | Insecure Pickle Deserialization | Critical | CWE-502 |
| PYG006 | Weak Cryptographic Hash (MD5/SHA1) | Medium | CWE-328 |
| PYG007 | Insecure Random Usage | Medium | CWE-338 |
| PYG008 | Bare Except Clause | Low | CWE-703 |
| PYG009 | Unsafe os.system() | High | CWE-78 |
| PYG010 | Unsafe subprocess (shell=True) | High | CWE-78 |
| PYG011 | Unsafe Functions (compile, globals) | Medium | CWE-94 |
| PYG012 | SQL Injection | Critical | CWE-89 |
| PYG013 | Path Traversal | High | CWE-22 |
| PYG014 | Server-Side Request Forgery (SSRF) | High | CWE-918 |
| PYG015 | XML External Entity (XXE) Injection | High | CWE-611 |
| PYG016 | Insecure JWT (none algorithm / no verify) | Critical | CWE-347 |

---

## Installation

```bash
git clone https://github.com/eenverylmz/PyGuard.git
cd PyGuard
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Set up your `.env` file for AI features (optional):

```bash
cp .env.example .env
# Edit .env and add your GEMINI_API_KEY
```

---

## Usage

```bash
# Scan a single file
python cli.py path/to/your_file.py

# Scan an entire directory
python cli.py path/to/project/

# JSON output
python cli.py path/to/your_file.py --json

# With AI explanations (requires GEMINI_API_KEY in .env)
python cli.py path/to/your_file.py --ai
```

### Example Output

```
=== PyGuard Static Analysis Results ===

[CRITICAL] Use of eval() [CWE-94]
  File : samples/unsafe_eval.py:2
  Code : eval(user_input)
  Info : Use of eval() can lead to code injection vulnerabilities.

[HIGH] SQL Injection [CWE-89]
  File : app.py:14
  Code : cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
  Info : Dynamic SQL query constructed with string formatting. Use parameterized queries.

2 finding(s) detected.
```

---

## VS Code Extension

PyGuard is available as a VS Code extension on the marketplace.

**Install:** Search `PyGuard` in the VS Code Extensions panel or visit the [marketplace page](https://marketplace.visualstudio.com/items?itemName=eenverylmz.pyguard).

**Features:**
- Automatic scan on file save
- Manual scan via `PyGuard: Analyze Current File` command
- Findings shown in Problems pane with inline highlights
- Sidebar panel with severity badges, CWE references, and code snippets

---

## Writing Custom Rules

Rules are standalone Python files in the `rules/` directory. Each file exports a `check(node, ctx=None)` function.

```python
# rules/my_custom_rule.py
import ast
from core.result import Vulnerability

def check(node, ctx=None):
    findings = []
    if isinstance(node, ast.Call):
        # your detection logic here
        pass
    return findings
```

Drop the file in `rules/` — PyGuard picks it up automatically. No registration needed.

---

## Project Structure

```
PyGuard/
├── ai/               # Gemini AI explainer (client, explainer, batch)
├── core/             # AST parser, analyzer, scanner, result model
├── engine/           # Rule engine (dynamic loading + AST walking)
├── rules/            # 16 vulnerability check modules
├── output/           # Output formatters
├── samples/          # Test files for all supported languages
├── src/              # VS Code extension (TypeScript)
├── assets/           # Extension icons
├── cli.py            # CLI entry point
├── vscode_bridge.py  # VS Code extension bridge (stdin/stdout JSON)
├── ai_on_save.py     # AI report generator (triggered by extension)
└── .env.example      # Environment variable template
```

---

## How It Works

1. Source code is parsed into an AST via `core/AST_parser.py`
2. Import aliases are resolved (`import subprocess as sp` → tracked)
3. The rule engine walks every AST node and applies all loaded rules
4. Each matching rule returns a `Vulnerability` with location, severity, CWE, and code snippet
5. Results are formatted and optionally enriched with AI explanations via Gemini

---

## Requirements

- Python 3.10+
- Dependencies: see `requirements.txt`
- Gemini API key (optional, for AI explanations) — [Get one here](https://aistudio.google.com/apikey)

---

## Disclaimer

PyGuard is intended for educational and defensive security purposes only. Use it to analyze code you own or have explicit permission to scan.

---

## Author

**Enver Yılmaz**  
[LinkedIn](https://www.linkedin.com/in/enver-yılmaz-527b48237) · [GitHub](https://github.com/eenverylmz)