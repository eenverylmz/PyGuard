import ast
from core.result import Vulnerability

RULE_ID = "PYG024"

# Hardcoded credentials patterns
_SUSPICIOUS_NAMES = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "token", "access_token", "refresh_token", "auth_token",
    "private_key", "secret_key", "encryption_key",
    "database_url", "db_password", "db_pass",
}

def check(node: ast.Assign, ctx=None) -> list:
    findings = []
    source_code = (ctx or {}).get("source_code", "")

    for target in node.targets:
        name = ""
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr

        name_lower = name.lower()
        if not any(kw in name_lower for kw in _SUSPICIOUS_NAMES):
            continue

        # Check if the value is a non-empty string constant
        if not isinstance(node.value, ast.Constant):
            continue
        val = node.value.value
        if not isinstance(val, str) or len(val) < 4:
            continue

        # Skip obvious placeholders
        placeholders = {"", "none", "null", "xxx", "...", "changeme", "example",
                        "your_key_here", "todo", "placeholder", "secret",
                        "<password>", "{password}", "{{", "REPLACE"}
        if val.lower() in placeholders or val.strip() in placeholders:
            continue
        if val.startswith(("${", "{{", "%{", "<{")):
            continue

        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="Hardcoded credential",
            severity="high",
            description=f"Hardcoded sensitive value in '{name}'. Use environment variables or a secrets manager.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 798",
            code="",
        ))

    return findings
