import ast
from core.AST_parser import resolve_call_name
from core.result import Vulnerability

RULE_ID = "PYG025"

_SUSPICIOUS_SSL_ATTRS = {"CERT_NONE", "CERT_OPTIONAL"}

def check(node: ast.Call, ctx=None) -> list:
    findings = []

    if resolve_call_name(node, (ctx or {}).get("import_aliases")) == "ssl._create_unverified_context":
        findings.append(Vulnerability(
            rule_id=RULE_ID,
            name="SSL/TLS certificate verification disabled",
            severity="high",
            description="ssl._create_unverified_context() disables certificate validation, enabling man-in-the-middle attacks.",
            line=getattr(node, "lineno", 1),
            cwe="CWE 295",
            confidence=0.95,
            code="",
        ))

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
                    confidence=0.95,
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
                    confidence=0.95,
                    code="",
                ))

    return findings
