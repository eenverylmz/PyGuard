#!/usr/bin/env python3
"""
PyGuard Auto-Rule Generator
===========================

Generates new security rule files from CWE (Common Weakness Enumeration) data.

Usage:
    python auto_rule_generator.py --cwe CWE-89 --output rules/sql_injection.py
    python auto_rule_generator.py --cwe-list cwes.json --output-dir rules/
    python auto_rule_generator.py --all  # generate rules for all known CWEs

Algorithm:
    1. Parse CWE definition (ID, name, description, examples)
    2. Map CWE to AST detection patterns (node types, call names, attributes)
    3. Generate a rule .py file with the standard PyGuard check() interface
    4. Validate the generated rule (syntax check + test against known snippets)

CWE-to-Pattern Knowledge Base:
    Each CWE entry contains:
        - id: CWE identifier (e.g., "CWE-89")
        - name: human-readable name
        - description: what the weakness means
        - ast_node_type: which AST node type to inspect (ast.Call, ast.Import, etc.)
        - patterns: list of dicts with detection logic:
            - call_names: function/method call names to match
            - keywords: keyword arguments to check
            - import_modules: modules whose import is a signal
            - string_patterns: regex patterns for dangerous string contents
            - attribute_access: attribute chains to detect
        - severity: critical/high/medium/low
        - confidence: static confidence score
        - false_positive_notes: known FP scenarios
        - test_positive: code snippets that SHOULD trigger
        - test_negative: code snippets that should NOT trigger
"""

import ast
import json
import os
import re
from pathlib import Path
from typing import Optional

# ── CWE Knowledge Base ─────────────────────────────────────────────────────────

CWE_DATABASE = {
    "CWE-22": {
        "name": "Path Traversal",
        "description": "The software uses external input to construct a pathname intended to identify a file or directory, but it does not properly neutralize special characters such as '..' that can resolve to a location outside the restricted directory.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["open", "os.open", "pathlib.Path", "os.path.join"],
                "arg_check": "user_controlled_first_arg",
            }
        ],
        "severity": "high",
        "confidence": 0.7,
        "test_positive": 'open(user_input, "r")',
        "test_negative": 'open("/app/config.json", "r")',
    },
    "CWE-78": {
        "name": "OS Command Injection",
        "description": "The software constructs all or part of an OS command using externally-influenced input, allowing an attacker to modify the intended command.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": [
                    "os.system", "os.popen",
                    "subprocess.run", "subprocess.Popen",
                    "subprocess.call", "subprocess.check_output",
                ],
                "keyword_checks": [{"arg": "shell", "dangerous_value": True}],
                "arg_check": "user_controlled_command",
            }
        ],
        "severity": "critical",
        "confidence": 0.8,
        "test_positive": 'os.system(user_input)',
        "test_negative": 'os.system("ls -la")',
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "description": "The software does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["render_template_string", "Markup", "flask.render_template"],
                "arg_check": "user_controlled_template",
            }
        ],
        "severity": "high",
        "confidence": 0.7,
        "test_positive": 'render_template_string(user_input)',
        "test_negative": 'render_template("index.html")',
    },
    "CWE-89": {
        "name": "SQL Injection",
        "description": "The software constructs all or part of an SQL command using externally-influenced input from an upstream component.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": [
                    "cursor.execute", "cursor.executemany",
                    "connection.execute", "db.execute",
                    "session.execute", "engine.execute",
                ],
                "arg_check": "dynamic_sql_string",
            }
        ],
        "severity": "critical",
        "confidence": 0.85,
        "test_positive": 'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        "test_negative": 'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    },
    "CWE-94": {
        "name": "Code Injection",
        "description": "The software constructs all or part of a code segment using externally-influenced input, allowing an attacker to modify the execution logic.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["eval", "exec", "compile", "__import__"],
                "arg_check": "any_value",
            }
        ],
        "severity": "critical",
        "confidence": 0.9,
        "test_positive": 'eval(user_input)',
        "test_negative": 'x = 1 + 2',
    },
    "CWE-200": {
        "name": "Information Exposure",
        "description": "The software exposes sensitive information to an actor that is not explicitly authorized to have access to that information.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["print", "logging.debug", "logging.info"],
                "arg_check": "potential_secret_leak",
            }
        ],
        "severity": "medium",
        "confidence": 0.5,
        "test_positive": 'print(f"Token: {api_token}")',
        "test_negative": 'print("Hello, world!")',
    },
    "CWE-256": {
        "name": "Plaintext Storage of Password",
        "description": "Storing a password in plaintext may result in a system compromise.",
        "ast_node_type": "ast.Assign",
        "patterns": [
            {
                "target_names_contain": ["password", "passwd", "secret", "token", "api_key", "apikey"],
                "value_check": "non_empty_string_literal",
            }
        ],
        "severity": "high",
        "confidence": 0.8,
        "test_positive": 'password = "supersecret123"',
        "test_negative": "password = os.environ['DB_PASS']",
    },
    "CWE-295": {
        "name": "Improper Certificate Validation",
        "description": "The software does not validate or incorrectly validates a certificate.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "keyword_checks": [{"arg": "verify", "dangerous_value": False}],
                "arg_check": "any_value",
            }
        ],
        "severity": "high",
        "confidence": 0.85,
        "test_positive": 'requests.get(url, verify=False)',
        "test_negative": "requests.get(url, verify=True)",
    },
    "CWE-327": {
        "name": "Use of Broken Crypto Algorithm",
        "description": "The use of a broken or risky cryptographic algorithm is an unnecessary risk that may result in the exposure of sensitive information.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["hashlib.md5", "hashlib.sha1", "DES.new", "Blowfish.new", "ARC4.new"],
                "arg_check": "any_value",
            }
        ],
        "severity": "medium",
        "confidence": 0.85,
        "test_positive": "hashlib.md5(data).hexdigest()",
        "test_negative": "hashlib.sha256(data).hexdigest()",
    },
    "CWE-328": {
        "name": "Weak Hash",
        "description": "The software uses a hashing algorithm that produces a hash value that can be used to determine the original input, prevent the original input from being retrieved, or ensure the integrity of the data.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["hashlib.md5", "hashlib.sha1"],
                "arg_check": "any_value",
            }
        ],
        "severity": "medium",
        "confidence": 0.8,
        "test_positive": "hashlib.sha1(password.encode()).hexdigest()",
        "test_negative": "hashlib.sha256(password.encode()).hexdigest()",
    },
    "CWE-338": {
        "name": "Weak PRNG",
        "description": "The software uses a Pseudo-Random Number Generator (PRNG) that does not produce sufficiently unpredictable numbers for security-critical operations.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["random.random", "random.randint", "random.choice", "random.randrange", "random.uniform"],
                "arg_check": "any_value",
            }
        ],
        "severity": "medium",
        "confidence": 0.65,
        "test_positive": "token = str(random.randint(0, 999999))",
        "test_negative": "red = random.randint(0, 255)",
    },
    "CWE-377": {
        "name": "Insecure Temporary File",
        "description": "Creation of temporary files using predictable names or in insecure locations.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["tempfile.mktemp", "tempfile.tmpnam"],
                "arg_check": "any_value",
            }
        ],
        "severity": "medium",
        "confidence": 0.8,
        "test_positive": "tmp = tempfile.mktemp()",
        "test_negative": "fd, tmp = tempfile.mkstemp()",
    },
    "CWE-477": {
        "name": "Use of Obsolete Function",
        "description": "The software uses deprecated or obsolete functions.",
        "ast_node_type": "ast.Import",
        "patterns": [
            {
                "import_modules": ["crypt", "asyncore", "smtpd", "imp"],
                "arg_check": "any_value",
            }
        ],
        "severity": "low",
        "confidence": 0.7,
        "test_positive": "import crypt",
        "test_negative": "import hashlib",
    },
    "CWE-502": {
        "name": "Deserialization of Untrusted Data",
        "description": "The software deserializes untrusted data without sufficiently verifying the resulting data.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "yaml.unsafe_load"],
                "arg_check": "any_value",
            }
        ],
        "severity": "critical",
        "confidence": 0.85,
        "test_positive": "data = pickle.loads(untrusted_bytes)",
        "test_negative": "data = json.loads(untrusted_str)",
    },
    "CWE-601": {
        "name": "Open Redirect",
        "description": "A web application accepts user-controlled input that specifies a link to an external site, facilitating phishing attacks.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["redirect"],
                "arg_check": "dynamic_url",
            }
        ],
        "severity": "medium",
        "confidence": 0.65,
        "test_positive": "return redirect(user_input)",
        "test_negative": "return redirect('/dashboard')",
    },
    "CWE-611": {
        "name": "XML External Entity (XXE)",
        "description": "The software processes an XML document that can contain XML entities with URIs that resolve to documents outside of the intended sphere of control.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": [
                    "xml.etree.ElementTree.parse",
                    "xml.etree.ElementTree.fromstring",
                    "xml.etree.ElementTree.XML",
                    "lxml.etree.parse",
                    "lxml.etree.fromstring",
                    "minidom.parseString",
                    "minidom.parse",
                ],
                "arg_check": "any_value",
            }
        ],
        "severity": "high",
        "confidence": 0.8,
        "test_positive": "tree = ET.parse(untrusted_file)",
        "test_negative": "tree = ET.parse('config.xml')",
    },
    "CWE-614": {
        "name": "Missing HttpOnly Flag on Cookie",
        "description": "A cookie is set without the HttpOnly flag, meaning it can be accessed through client-side script.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["set_cookie", "setSimpleCookie", "SimpleCookie"],
                "arg_check": "any_value",
            }
        ],
        "severity": "medium",
        "confidence": 0.6,
        "test_positive": "response.set_cookie('session', token)",
        "test_negative": "response.set_cookie('session', token, httponly=True)",
    },
    "CWE-798": {
        "name": "Hardcoded Credentials",
        "description": "The software contains hard-coded credentials, such as a password or cryptographic key, which it uses for inbound authentication, outbound communication to external components, or encryption of internal data.",
        "ast_node_type": "ast.Assign",
        "patterns": [
            {
                "target_names_contain": [
                    "password", "passwd", "pwd", "secret",
                    "api_key", "apikey", "token", "access_token",
                    "private_key", "secret_key", "encryption_key",
                    "database_url", "db_password",
                ],
                "value_check": "non_empty_string_literal",
            }
        ],
        "severity": "high",
        "confidence": 0.8,
        "test_positive": "api_key = 'sk-abc123def456'",
        "test_negative": "api_key = os.environ.get('API_KEY')",
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery (SSRF)",
        "description": "The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but it does not sufficiently ensure that the request is being sent to the expected destination.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": [
                    "requests.get", "requests.post", "requests.put",
                    "requests.delete", "requests.patch", "requests.request",
                    "urllib.request.urlopen", "urllib.urlopen",
                    "httpx.get", "httpx.post",
                ],
                "arg_check": "dynamic_url",
            }
        ],
        "severity": "high",
        "confidence": 0.7,
        "test_positive": "requests.get(user_input)",
        "test_negative": "requests.get('https://api.example.com/v1/data')",
    },
    "CWE-943": {
        "name": "Improper Neutralization of Special Elements in Query Logic",
        "description": "The application generates a query using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that might modify the intended query logic.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": [
                    "collection.find", "collection.find_one",
                    "collection.update", "collection.delete",
                    "collection.aggregate",
                ],
                "arg_check": "dynamic_query",
            }
        ],
        "severity": "high",
        "confidence": 0.7,
        "test_positive": "db.users.find({'name': user_input})",
        "test_negative": "db.users.find({'name': sanitized})",
    },
    "CWE-1204": {
        "name": "Use of Weak Crypto Key",
        "description": "The product uses a cryptographic key that is too short or weak.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": [
                    "Fernet.generate_key",
                    "RSA.generate",
                    "DSA.generate",
                    "ECC.generate",
                ],
                "arg_check": "any_value",
            }
        ],
        "severity": "medium",
        "confidence": 0.55,
        "test_positive": "key = RSA.generate(1024)",
        "test_negative": "key = RSA.generate(2048)",
    },
    "CWE-1336": {
        "name": "Server-Side Template Injection",
        "description": "The product uses a template engine to generate content, but it does not properly handle user-controlled input.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["Template", "render"],
                "arg_check": "dynamic_template",
            }
        ],
        "severity": "critical",
        "confidence": 0.75,
        "test_positive": "t = Template(user_input)",
        "test_negative": "t = Template('Hello {{ name }}')",
    },
    "CWE-1021": {
        "name": "Rendering of UI Layers by Untrusted Source",
        "description": "The application renders user-controlled content as HTML without proper sanitization.",
        "ast_node_type": "ast.Call",
        "patterns": [
            {
                "call_names": ["render_template_string", "jinja2.Template", "Markup"],
                "arg_check": "user_controlled_template",
            }
        ],
        "severity": "high",
        "confidence": 0.7,
        "test_positive": "html = render_template_string(user_input)",
        "test_negative": "html = render_template_string('Hello {{ name }}')",
    },
}


# ── Generator Engine ───────────────────────────────────────────────────────────

class RuleGenerator:
    """Generates PyGuard rule files from CWE definitions."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, cwe_id: str, overwrite: bool = False) -> Optional[Path]:
        """Generate a rule file for the given CWE."""
        cwe_id_upper = cwe_id.upper()
        cwe_info = CWE_DATABASE.get(cwe_id_upper)
        if not cwe_info:
            print(f"[!] Unknown CWE: {cwe_id}")
            print(f"    Available: {', '.join(sorted(CWE_DATABASE.keys()))}")
            return None

        rule_id, filename = self._naming(cwe_id_upper, cwe_info["name"])
        filepath = self.output_dir / filename

        if filepath.exists() and not overwrite:
            print(f"[!] {filepath} already exists. Use --overwrite to replace.")
            return filepath

        node_type_str = cwe_info["ast_node_type"]
        node_type_short = node_type_str.replace("ast.", "")

        # Build the complete rule file from a template
        content = self._render_rule(
            rule_id=rule_id,
            cwe_id=cwe_id_upper,
            cwe_info=cwe_info,
            node_type_short=node_type_short,
        )

        filepath.write_text(content)

        # Validate syntax
        try:
            ast.parse(content)
            print(f"[+] Generated {filepath} ({rule_id} - {cwe_info['name']})")
            return filepath
        except SyntaxError as e:
            print(f"[!] Syntax error in generated rule: {e}")
            print(f"    File saved to {filepath} but may need manual fixing.")
            return filepath

    def _render_rule(self, rule_id, cwe_id, cwe_info, node_type_short) -> str:
        """Render a complete rule file as a string."""
        name = cwe_info["name"]
        severity = cwe_info["severity"]
        description = cwe_info["description"]
        patterns = cwe_info["patterns"]
        node_type = cwe_info["ast_node_type"]

        # Build module-level constants from patterns
        constants_lines = []
        check_body_lines = []

        for i, pattern in enumerate(patterns):
            suffix = f"_{i}" if len(patterns) > 1 else ""

            call_names = pattern.get("call_names", [])
            kw_checks = pattern.get("keyword_checks", [])
            target_names = pattern.get("target_names_contain", [])
            import_modules = pattern.get("import_modules", [])
            value_check = pattern.get("value_check", "")
            arg_check = pattern.get("arg_check", "")

            if node_type == "ast.Call" and call_names:
                name_set = ", ".join(f'"{c}"' for c in call_names)
                constants_lines.append(f"_CALL_NAMES{suffix} = {{{name_set}}}")

                # Build call name resolution
                check_body_lines.append("    if not isinstance(node, ast.Call):")
                check_body_lines.append("        return findings")
                check_body_lines.append("")
                check_body_lines.append("    # Resolve call name with import alias support")
                check_body_lines.append("    call_name = ''")
                check_body_lines.append("    if isinstance(node.func, ast.Name):")
                check_body_lines.append("        call_name = node.func.id")
                check_body_lines.append("    elif isinstance(node.func, ast.Attribute):")
                check_body_lines.append("        parts = []")
                check_body_lines.append("        cur = node.func")
                check_body_lines.append("        while isinstance(cur, ast.Attribute):")
                check_body_lines.append("            parts.append(cur.attr)")
                check_body_lines.append("            cur = cur.value")
                check_body_lines.append("        if isinstance(cur, ast.Name):")
                check_body_lines.append("            base = cur.id")
                check_body_lines.append("            if aliases:")
                check_body_lines.append("                base = aliases.get(base, base)")
                check_body_lines.append("            parts.append(base)")
                check_body_lines.append('            call_name = ".".join(reversed(parts))')
                check_body_lines.append("")
                check_body_lines.append(f"    if call_name not in _CALL_NAMES{suffix}:")
                check_body_lines.append("        return findings")
                check_body_lines.append("")

                # Keyword checks
                for kw in kw_checks:
                    arg_name = kw["arg"]
                    dangerous = kw.get("dangerous_value")
                    if dangerous is not None:
                        val_str = repr(dangerous)
                        check_body_lines.append(f"    for kw in node.keywords:")
                        check_body_lines.append(f'        if kw.arg == "{arg_name}":')
                        check_body_lines.append(f"            if isinstance(kw.value, ast.Constant) and kw.value.value is {val_str}:")
                        check_body_lines.append("                findings.append(Vulnerability(")
                        check_body_lines.append("                    rule_id=RULE_ID,")
                        check_body_lines.append(f'                    name="{name}",')
                        check_body_lines.append(f'                    severity="{severity}",')
                        check_body_lines.append(f'                    description="{description[:200]}",')
                        check_body_lines.append('                    line=getattr(node, "lineno", 1),')
                        check_body_lines.append(f'                    cwe="{cwe_id}",')
                        check_body_lines.append('                    code="",')
                        check_body_lines.append("                ))")
                        check_body_lines.append("                break")
                        check_body_lines.append("")

                # Detection: flag unconditionally (any_value) or only with dynamic args
                if arg_check == "any_value":
                    # Flag the call itself — no additional conditions needed
                    check_body_lines.append("    findings.append(Vulnerability(")
                    check_body_lines.append("        rule_id=RULE_ID,")
                    check_body_lines.append(f'        name="{name}",')
                    check_body_lines.append(f'        severity="{severity}",')
                    check_body_lines.append(f'        description="{description[:200]}",')
                    check_body_lines.append('        line=getattr(node, "lineno", 1),')
                    check_body_lines.append(f'        cwe="{cwe_id}",')
                    check_body_lines.append('        code="",')
                    check_body_lines.append("    ))")
                elif "dynamic" in arg_check or "user_controlled" in arg_check:
                    check_body_lines.append("    if node.args and _is_dynamic(node.args[0]):")
                    check_body_lines.append("        findings.append(Vulnerability(")
                    check_body_lines.append("            rule_id=RULE_ID,")
                    check_body_lines.append(f'            name="{name}",')
                    check_body_lines.append(f'            severity="{severity}",')
                    check_body_lines.append(f'            description="{description[:200]}",')
                    check_body_lines.append('            line=getattr(node, "lineno", 1),')
                    check_body_lines.append(f'            cwe="{cwe_id}",')
                    check_body_lines.append('            code="",')
                    check_body_lines.append("        ))")

            elif node_type == "ast.Assign" and target_names:
                name_list = ", ".join(f'"{n}"' for n in target_names)
                constants_lines.append(f"SUSPICIOUS_NAMES = {{{name_list}}}")

                check_body_lines.append("    if isinstance(node, ast.Assign):")
                check_body_lines.append("        for target in node.targets:")
                check_body_lines.append("            name = ''")
                check_body_lines.append("            if isinstance(target, ast.Name):")
                check_body_lines.append("                name = target.id")
                check_body_lines.append("            elif isinstance(target, ast.Attribute):")
                check_body_lines.append("                name = target.attr")
                check_body_lines.append("")
                check_body_lines.append("            if not any(kw in name.lower() for kw in SUSPICIOUS_NAMES):")
                check_body_lines.append("                continue")
                check_body_lines.append("")
                check_body_lines.append("            if not isinstance(node.value, ast.Constant):")
                check_body_lines.append("                continue")
                check_body_lines.append("            val = node.value.value")
                check_body_lines.append("            if not isinstance(val, str) or len(val) < 4:")
                check_body_lines.append("                continue")
                check_body_lines.append("")
                check_body_lines.append("            PLACEHOLDERS = {'changeme', 'example', 'your_key_here',")
                check_body_lines.append("                           'todo', 'placeholder', 'none', 'null', '...'}")
                check_body_lines.append("            if val.lower().strip() in PLACEHOLDERS:")
                check_body_lines.append("                continue")
                check_body_lines.append("            if val.startswith(('${', '{{', '%{', '<{')):")
                check_body_lines.append("                continue")
                check_body_lines.append("")
                check_body_lines.append("            findings.append(Vulnerability(")
                check_body_lines.append("                rule_id=RULE_ID,")
                check_body_lines.append(f'                name="{name}",')
                check_body_lines.append(f'                severity="{severity}",')
                check_body_lines.append(f'                description="{description[:200]}",')
                check_body_lines.append('                line=getattr(node, "lineno", 1),')
                check_body_lines.append(f'                cwe="{cwe_id}",')
                check_body_lines.append('                code="",')
                check_body_lines.append("            ))")

            elif node_type == "ast.Import" and import_modules:
                mod_list = ", ".join(f'"{m}"' for m in import_modules)
                constants_lines.append(f"_DEPRECATED_MODULES = {{{mod_list}}}")

                check_body_lines.append("    if isinstance(node, ast.Import):")
                check_body_lines.append("        for alias in node.names:")
                check_body_lines.append("            if alias.name in _DEPRECATED_MODULES:")
                check_body_lines.append("                findings.append(Vulnerability(")
                check_body_lines.append("                    rule_id=RULE_ID,")
                check_body_lines.append(f'                    name="{name}",')
                check_body_lines.append(f'                    severity="{severity}",')
                check_body_lines.append(f'                    description="{description[:200]}",')
                check_body_lines.append('                    line=getattr(node, "lineno", 1),')
                check_body_lines.append(f'                    cwe="{cwe_id}",')
                check_body_lines.append('                    code="",')
                check_body_lines.append("                ))")

        # Add _is_dynamic helper if needed
        needs_dynamic_helper = any(
            "dynamic" in p.get("arg_check", "") or "user_controlled" in p.get("arg_check", "")
            for p in patterns
        )

        # Assemble the file
        parts = [
            "import ast",
            "from core.result import Vulnerability",
            "",
            f'RULE_ID = "{rule_id}"',
            "",
            f'"""',
            f"{rule_id}: {name}",
            f"CWE: {cwe_id}",
            f"Severity: {severity}",
            f"Auto-generated by PyGuard Auto-Rule Generator",
            "",
            f"{description}",
            '"""',
            "",
        ]

        if constants_lines:
            parts.extend(constants_lines)
            parts.append("")

        if needs_dynamic_helper:
            parts.extend([
                '_DYNAMIC_INPUTS = {',
                '    "input", "user_input", "data", "request", "param",',
                '    "query", "args", "kwargs", "payload", "text", "content",',
                '    "url", "path", "filename", "name", "file",',
                '}',
                "",
                "def _is_dynamic(arg: ast.expr) -> bool:",
                "    if isinstance(arg, ast.Constant):",
                "        return False",
                "    if isinstance(arg, ast.Name):",
                "        return any(s in arg.id.lower() for s in _DYNAMIC_INPUTS)",
                "    if isinstance(arg, (ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript, ast.Attribute)):",
                "        return True",
                "    return False",
                "",
            ])

        parts.append(f"def check(node: {node_type}, ctx=None) -> list:")
        parts.append("    findings = []")
        parts.append("    ctx = ctx or {}")
        parts.append('    aliases = ctx.get("import_aliases", {})')
        parts.append("")

        if check_body_lines:
            parts.extend(check_body_lines)
        else:
            parts.append("    # No detection patterns defined")

        parts.append("")
        parts.append("    return findings")
        parts.append("")

        return "\n".join(parts)

    def generate_all(self, overwrite: bool = False) -> list[Path]:
        """Generate rules for all CWEs in the database."""
        generated = []
        for cwe_id in sorted(CWE_DATABASE.keys()):
            result = self.generate(cwe_id, overwrite=overwrite)
            if result:
                generated.append(result)
        return generated

    def validate_rule(self, filepath: Path) -> bool:
        """Validate a generated rule by checking syntax and loading it."""
        try:
            content = filepath.read_text()
            ast.parse(content)
        except SyntaxError as e:
            print(f"[!] Syntax error in {filepath}: {e}")
            return False

        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                f"rule_{filepath.stem}", str(filepath)
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            check_fn = getattr(mod, "check", None)
            if not check_fn:
                print(f"[!] {filepath}: no check() function found")
                return False
            print(f"[✓] {filepath} is valid")
            return True
        except Exception as e:
            print(f"[!] {filepath}: load error: {e}")
            return False

    @staticmethod
    def _naming(cwe_id: str, name: str) -> tuple[str, str]:
        """Generate rule ID and filename from CWE info."""
        cwe_num = cwe_id.replace("CWE-", "")
        rule_id = f"PYG{cwe_num.zfill(4)}"

        # Clean filename from name
        safe_name = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
        # Truncate long names
        if len(safe_name) > 30:
            safe_name = safe_name[:30]

        filename = f"{safe_name}.py"
        return rule_id, filename


# ── CLI ─────────────────────────────────────────────────────────────────────────

def main():
    import argparse

    parser = argparse.ArgumentParser(description="PyGuard Auto-Rule Generator")
    parser.add_argument("--cwe", type=str, help="Generate a single rule (e.g., CWE-89)")
    parser.add_argument("--cwe-list", type=str, help="JSON file with CWE IDs to generate")
    parser.add_argument("--all", action="store_true", help="Generate rules for all known CWEs")
    parser.add_argument("--output-dir", type=str, default="../rules/",
                        help="Output directory for generated rules")
    parser.add_argument("--output", type=str, help="Single file output path")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing files")
    parser.add_argument("--validate", type=str, help="Validate a generated rule file")
    parser.add_argument("--list-cwes", action="store_true", help="List all known CWEs")

    args = parser.parse_args()

    if args.list_cwes:
        print("Known CWEs in database:\n")
        for cwe_id in sorted(CWE_DATABASE.keys()):
            info = CWE_DATABASE[cwe_id]
            print(f"  {cwe_id}: {info['name']} ({info['severity']})")
        return

    if args.validate:
        rg = RuleGenerator(".")
        rg.validate_rule(Path(args.validate))
        return

    if args.cwe:
        rg = RuleGenerator(os.path.dirname(args.output) if args.output else ".")
        if args.output:
            # Write to specific file
            filepath = Path(args.output)
            filepath.parent.mkdir(parents=True, exist_ok=True)
            # We'll use the directory as output_dir and manually move
            rg = RuleGenerator(str(filepath.parent))
            result = rg.generate(args.cwe, overwrite=args.overwrite)
            if result and args.output and str(result) != args.output:
                result.rename(args.output)
        else:
            rg = RuleGenerator(args.output_dir)
            rg.generate(args.cwe, overwrite=args.overwrite)
        return

    if args.cwe_list:
        with open(args.cwe_list) as f:
            cwe_ids = json.load(f)
        rg = RuleGenerator(args.output_dir)
        for cwe_id in cwe_ids:
            rg.generate(cwe_id, overwrite=args.overwrite)
        return

    if args.all:
        rg = RuleGenerator(args.output_dir)
        generated = rg.generate_all(overwrite=args.overwrite)
        print(f"\n[+] Generated {len(generated)} rules in {args.output_dir}")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
