import ast
from core.result import Vulnerability

RULE_ID = "PYG028"

_DANGEROUS_RE = {
    "re.compile": None,  # re.compile itself is fine, but re.match with user input is risky
}

_SUSPICIOUS_INPUT_NAMES = {"input", "user_input", "data", "request", "param", "text", "content"}

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    # Check for dangerous URL openers that could lead to SSRF
    if isinstance(node.func, ast.Attribute):
        if node.func.attr == "urlretrieve":
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "urllib":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="urllib.urlretrieve with potential untrusted URL",
                    severity="medium",
                    description="urllib.urlretrieve can be used for SSRF or arbitrary file write. Validate URLs before use.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 918",
                    code="",
                ))

        # Check for tempnam / mktemp (insecure temp file creation)
        if node.func.attr in ("tmpnam", "mktemp"):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "tempfile":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Insecure temp file: tempfile.{node.func.attr}()",
                    severity="medium",
                    description=f"tempfile.{node.func.attr}() creates predictable filenames vulnerable to race conditions. Use mkstemp().",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 377",
                    code="",
                ))

        # Check for random.random() for security purposes
        if node.func.attr == "random" and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "random":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="Insecure PRNG: random.random()",
                    severity="medium",
                    description="random.random() is not cryptographically secure. Use secrets module or os.urandom() for security-sensitive operations.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 338",
                    code="",
                ))

        # Check for random.randint for security
        if node.func.attr in ("randint", "choice", "randrange") and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "random":
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name=f"Insecure PRNG: random.{node.func.attr}()",
                    severity="medium",
                    description=f"random.{node.func.attr}() is not cryptographically secure. Use secrets module for tokens/passwords.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 338",
                    code="",
                ))

    # Check for input() function (unsanitized user input)
    if isinstance(node.func, ast.Name) and node.func.id == "input":
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="Unsanitized user input",
            severity="medium",
            description="input() captures raw user input. Always validate and sanitize before use in queries, commands, or file operations.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 20",
            code="",
        ))

    return findings
