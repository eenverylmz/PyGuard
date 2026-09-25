import re
import math
from core.result import Vulnerability

RULE_SECRET = "PYG900"
RULE_INJECTION = "PYG950"

SUSPICIOUS_KEYWORDS = (
    "password", "passwd", "pwd",
    "secret", "token", "apikey", "api_key",
    "access_token", "refresh_token",
    "client_secret", "private_key",
    "authorization", "bearer", "auth"
)

TOKEN_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[0-9A-Za-z]{30,}\b"),
    re.compile(r"\bsk_(live|test)_[0-9a-zA-Z]{10,}\b"),
    re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b"),
]

ASSIGN_RE = re.compile(r"(?i)\b([A-Za-z_][A-Za-z0-9_]*)\b\s*[:=]\s*([\"'])(.+?)\2")

LANG_ALIASES = {
    "js": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "javascriptreact": "javascript",
    "typescript": "javascript",
    "typescriptreact": "javascript",
}

INJECTION_PATTERNS_RAW = {
    "javascript": [
        r"\beval\s*\(",
        r"\bnew\s+Function\s*\(",
        r"\bchild_process\.exec\s*\(",
        r"\bchild_process\.execSync\s*\(",
    ],
    "php": [
        r"\beval\s*\(",
        r"\bshell_exec\s*\(",
        r"\bexec\s*\(",
        r"\bsystem\s*\(",
        r"\bpopen\s*\(",
        r"\bproc_open\s*\(",
    ],
    "java": [
        r"Runtime\.getRuntime\(\)\.exec\s*\(",
        r"ProcessBuilder\s*\(",
    ],
    "go": [
        r"\bexec\.Command\s*\(",
    ],
    "rust": [
        r"\bCommand::new\s*\(",
    ],
    "c": [
        r"\bsystem\s*\(",
        r"\bpopen\s*\(",
        r"\bexecl\w*\s*\(",
        r"\bexecv\w*\s*\(",
        r"\bwordexp\s*\(",
    ],
    "cpp": [
        r"\bsystem\s*\(",
        r"\bpopen\s*\(",
        r"\bexecl\w*\s*\(",
        r"\bexecv\w*\s*\(",
    ],
}

INJECTION_PATTERNS = {
    lang: [re.compile(p) for p in pats]
    for lang, pats in INJECTION_PATTERNS_RAW.items()
}

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = 0.0
    n = len(s)
    for count in freq.values():
        p = count / n
        ent -= p * math.log2(p)
    return ent

def looks_suspicious_name(name: str) -> bool:
    n = name.lower()
    return any(k in n for k in SUSPICIOUS_KEYWORDS)

def normalize_language(language: str) -> str:
    if not language:
        return "generic"
    l = language.lower()
    return LANG_ALIASES.get(l, l)

def scan_secrets(source_code: str, file_path: str = "<memory>", language: str = "generic"):
    findings = []
    seen = set()  # (line, start_col, end_col)

    lines = source_code.splitlines()

    for i, line in enumerate(lines, start=1):
        raw = line.strip()
        if not raw:
            continue

        # 1) Token pattern detection
        for pat in TOKEN_PATTERNS:
            m = pat.search(raw)
            if not m:
                continue

            key = (i, m.start(), m.end())
            if key not in seen:
                seen.add(key)
                findings.append(
                    Vulnerability(
                        rule_id=RULE_SECRET,
                        name="Potential hardcoded secret",
                        severity="high",
                        description="A token like string was detected. Secrets should not be hardcoded.",
                        line=i,
                        code=raw,
                        file_path=file_path,
                        col=m.start(),
                        end_line=i,
                        end_col=m.end(),
                        confidence=0.9,
                        cwe="CWE-798",
                    )
                )
            break

        # 2) Assignment heuristic detection
        m2 = ASSIGN_RE.search(raw)
        if not m2:
            continue

        var_name = m2.group(1)
        value = m2.group(3)

        if len(value) < 8:
            continue

        suspicious_by_name = looks_suspicious_name(var_name)
        ent = shannon_entropy(value)
        suspicious_by_entropy = len(value) >= 20 and ent >= 3.6

        if suspicious_by_name or suspicious_by_entropy:
            start = m2.start(3)
            end = m2.end(3)
            key = (i, start, end)
            if key in seen:
                continue

            seen.add(key)
            conf = 0.8 if suspicious_by_name else 0.6
            findings.append(
                Vulnerability(
                    rule_id=RULE_SECRET,
                    name="Potential hardcoded secret",
                    severity="high",
                    description="A hardcoded value assigned to a security sensitive variable was detected.",
                    line=i,
                    code=raw,
                    file_path=file_path,
                    col=start,
                    end_line=i,
                    end_col=end,
                    confidence=conf,
                    cwe="CWE-798",
                )
            )

    return findings

def scan_injection(source_code: str, file_path: str = "<memory>", language: str = "generic"):
    findings = []
    lang = normalize_language(language)
    patterns = INJECTION_PATTERNS.get(lang, [])
    if not patterns:
        return findings

    lines = source_code.splitlines()
    for i, line in enumerate(lines, start=1):
        raw = line.rstrip("\n")
        for pat in patterns:
            m = pat.search(raw)
            if not m:
                continue

            findings.append(
                Vulnerability(
                    rule_id=RULE_INJECTION,
                    name="Potential command injection pattern",
                    severity="high",
                    description="Potential dangerous command execution pattern detected.",
                    line=i,
                    code=raw.strip(),
                    file_path=file_path,
                    col=m.start(),
                    end_line=i,
                    end_col=m.end(),
                    confidence=0.7,
                )
            )
            break

    return findings