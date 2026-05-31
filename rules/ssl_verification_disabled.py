import ast
from core.result import Vulnerability

RULE_ID = "PYG025"

# Functions that disable SSL/TLS verification
_SSL_BYPASS_CALLS = {
    "urllib3.disable_warnings",
    "requests.packages.urllib3.disable_warnings",
}

_SSL_BYPASS_KEYWORDS = {
    "verify": False,    # requests.get(url, verify=False)
    "ssl_context": None,  # Custom SSL context manipulation
    "cert_reqs": "ssl.CERT_NONE",
}

_SUSPICIOUS_SSL_ATTRS = {"CERT_NONE", "CERT_OPTIONAL"}

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    # Check for verify=False in keyword arguments
    for kw in node.keywords:
        if kw.arg == "verify":
            if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="SSL/TLS certificate verification disabled",
                    severity="high",
                    description="verify=False disables SSL certificate validation, enabling man-in-the-middle attacks.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 295",
                    code="",
                ))
        if kw.arg == "cert_reqs":
            if isinstance(kw.value, ast.Attribute) and kw.value.attr in _SUSPICIOUS_SSL_ATTRS:
                findings.append(Vulnerability(
                    rule_id=RULE_ID,
                    name="SSL certificate verification bypassed",
                    severity="high",
                    description="cert_reqs set to CERT_NONE bypasses SSL certificate validation.",
                    line=getattr(node, "lineno", 1),
                    cwe="CWE 295",
                    code="",
                ))

    # Check for CERT_NONE usage in assignments
    # (handled via attribute assignment patterns)

    return findings
