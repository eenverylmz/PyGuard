import ast
import math
import re
from core.result import Vulnerability

RULE_ID = "PYG001"

SUSPICIOUS_NAMES = {
    "password", "passwd", "pwd",
    "secret", "apikey", "api_key", "token",
    "access_token", "refresh_token",
    "private_key", "client_secret",
    "bearer", "auth", "authorization",
    "key"
}

TOKEN_PATTERNS = [
    re.compile(r"^sk_(live|test)_[0-9a-zA-Z]{10,}$"),
    re.compile(r"^ghp_[0-9A-Za-z]{30,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}$")
]

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    length = len(s)
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return ent

def is_suspicious_name(name: str) -> bool:
    n = name.lower()
    if n in SUSPICIOUS_NAMES:
        return True
    for key in SUSPICIOUS_NAMES:
        if key in n:
            return True
    return False

def looks_like_token(value: str) -> bool:
    v = value.strip()
    for pat in TOKEN_PATTERNS:
        if pat.match(v):
            return True
    return False

def should_flag(value: str, var_names: list[str]) -> bool:
    v = value.strip()

    if len(v) < 8:
        return False

    if looks_like_token(v):
        return True

    if any(is_suspicious_name(n) for n in var_names):
        return True

    ent = shannon_entropy(v)
    if len(v) >= 20 and ent >= 3.6:
        return True

    return False

def extract_target_names(target) -> list[str]:
    names = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(extract_target_names(elt))
    elif isinstance(target, ast.Attribute):
        names.append(target.attr)
    return names

def check(node):
    vulns = []

    if isinstance(node, ast.Assign):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            value = node.value.value
            target_names = []
            for t in node.targets:
                target_names.extend(extract_target_names(t))

            if should_flag(value, target_names):
                vulns.append(
                    Vulnerability(
                        rule_id=RULE_ID,
                        name="Hardcoded Credential",
                        severity="high",
                        description="Hardcoded credentials may expose sensitive information and should be stored securely.",
                        line=getattr(node, "lineno", 1),
                        cwe="CWE 798",
                        code=value
                    )
                )

    if isinstance(node, ast.AnnAssign):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            value = node.value.value
            target_names = extract_target_names(node.target)

            if should_flag(value, target_names):
                vulns.append(
                    Vulnerability(
                        rule_id=RULE_ID,
                        name="Hardcoded Credential",
                        severity="high",
                        description="Hardcoded credentials may expose sensitive information and should be stored securely.",
                        line=getattr(node, "lineno", 1),
                        code=value
                    )
                )

    return vulns
