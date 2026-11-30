import re
import math
from core.result import Vulnerability

RULE_SECRET = "PYG900"
RULE_INJECTION = "PYG950"

# Matched against whole name tokens, so "monkey" or "author" never count.
_SECRET_WORDS = {"pwd", "pass", "auth", "bearer", "authorization"}
_SECRET_SUFFIXES = ("password", "passwd", "secret", "token", "apikey")
_SECRET_KEY_NAMES = ("apikey", "privatekey", "secretkey", "accesskey", "encryptionkey", "signingkey")

_PLACEHOLDERS = {
    "none", "null", "xxx", "...", "changeme", "example", "your_key_here",
    "todo", "placeholder", "secret", "<password>", "{password}",
}

_URL_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
_ENCODED_RE = re.compile(r"[A-Za-z0-9+/=_.\-]+")  # the alphabet of real tokens; rules out code and prose
_URL_USERINFO_RE = re.compile(r"://[^/\s:@]*:[^/\s@]+@")
_LINE_END_RE = re.compile(r"\r\n?|\n")  # what rules count as lines; str.splitlines also breaks on \f

TOKEN_PATTERNS = [
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"),
    re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}"),
    re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\b[sr]k_(live|test)_[0-9a-zA-Z]{10,}\b"),
    re.compile(r"\bsk-(?:ant|proj|or|svcacct)-[0-9A-Za-z_\-]{16,}"),
    re.compile(r"\bsk-[0-9A-Za-z]{32,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"\bAQ\.[0-9A-Za-z_\-]{30,}"),
    re.compile(r"\bxox[abeoprs]-[0-9A-Za-z\-]{10,}"),
    re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b"),
]

ASSIGN_RE = re.compile(r"(?i)\b([A-Za-z_][A-Za-z0-9_]*)\b[\"']?\s*[:=]\s*([\"'])(.+?)\2")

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

# Text that opens with a real statement, so "Select an option: " + x does not count.
SQL_TEXT_RE = re.compile(
    r"\W*(?:SELECT\b.{0,200}?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\S+\s+SET\b|DELETE\s+FROM\b|DROP\s+TABLE\b)",
    re.IGNORECASE | re.DOTALL,
)

# A literal ending in a colon right before the value is a message: "select a from b: %s".
_MESSAGE_TEXT_RE = re.compile(r"""(["'`])[^"'`]*?:\s*(?:\1|%\w|\$\{)""")
# A string assigned or appended to a name; the optional parts are TS and Go type annotations and Java builders.
_SQL_VAR_RE = re.compile(
    r"""\b(\w+)(?:\s*:?\s*string)?\s*(?::=|\+?=|\.append\(|\.WriteString\()\s*"""
    r"""(?:new\s+String(?:Builder|Buffer)\(\s*)?(\"\"\"|["'`])"""
)
_EXTENDED_VAR_RE = re.compile(r"(\w+)\s*(?:\+|$)")
_MESSAGE_CALLEE_RE = re.compile(
    r"(?i)(?:^|\.)(?:console|log|logger|logging|slog|errors|system\.(?:out|err))\."
    r"|(?:error|errorf|exception)$|(?:^|\.)(?:print\w*|panic\w*|fatal\w*)$"
)
# Receivers that make an ambiguous method name (query, execute, Exec) a database sink.
DB_RECEIVER_RE = re.compile(
    r"(?i)(?:db|database|datasource|conn|connection|pool|sql|mysql|postgres|knex|sequelize"
    r"|stmt|statement|tx|trx|transaction|session|cursor|(?:db|sql|pg)client)$"
    r"|(?:^|\.)(?:pg|st|cur|client)$"
)


def opens_sql(built: str) -> bool:
    return SQL_TEXT_RE.match(built) is not None and _MESSAGE_TEXT_RE.match(built) is None


def builds_sql(built: str, ctx: dict) -> bool:
    """`built` opens a SQL statement, or extends a variable that holds one (q += x).

    shortcut: variables are matched by name across the whole file, so scopes and reassignment
    are ignored; move to per-function tracking if false positives show up.
    """
    if opens_sql(built):
        return True
    if "_sql_vars" not in ctx:
        source = ctx.get("source_code", "")
        ctx["_sql_vars"] = names = set()
        for m in _SQL_VAR_RE.finditer(source):
            end = source.find(m[2], m.end())
            if end > 0 and opens_sql(source[m.start(2):end + len(m[2])]):
                names.add(m[1])
    extended = _EXTENDED_VAR_RE.match(built)
    return extended is not None and extended[1] in ctx["_sql_vars"]


def in_message_call(node) -> bool:
    """True for a direct argument of a logger, print or error constructor."""
    if node.parent.type not in ("arguments", "argument_list"):
        return False
    callee = node.parent.parent.text.split(b"(", 1)[0].decode("utf8", errors="replace")
    return _MESSAGE_CALLEE_RE.search(callee) is not None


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

def _name_tokens(name: str) -> list[str]:
    return re.findall(r"[a-z]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower())

def looks_suspicious_name(name: str, bare_key: bool = False) -> bool:
    tokens = _name_tokens(name)
    compact = "".join(tokens)
    return (any(k in compact for k in _SECRET_KEY_NAMES)
            or any(t in _SECRET_WORDS or t.endswith(_SECRET_SUFFIXES) for t in tokens)
            or (bare_key and "key" in tokens))

def is_secret_value(value: str, name: str, bare_key: bool = False) -> bool:
    """Decide whether a string assigned to `name` is a hardcoded secret."""
    v = value.strip()
    named = looks_suspicious_name(name, bare_key)
    if len(v) < (4 if named else 8):
        return False
    if any(pat.search(v) for pat in TOKEN_PATTERNS) or _URL_USERINFO_RE.search(v):
        return True
    if v.lower() in _PLACEHOLDERS or v.startswith(("${", "{", "%{", "<{")) or _URL_RE.match(v):
        return False
    if " " in v:
        # Prose such as PASSWORD_HELP_TEXT, unless the name itself ends in the secret word
        return looks_suspicious_name("".join(_name_tokens(name)[-1:]), bare_key)
    return named or (len(v) >= 20 and _ENCODED_RE.fullmatch(v) is not None and shannon_entropy(v) >= 4.0)

def normalize_language(language: str) -> str:
    if not language:
        return "generic"
    l = language.lower()
    return LANG_ALIASES.get(l, l)

def _byte_col(line: str, index: int) -> int:
    """Columns are UTF-8 bytes everywhere, matching Python AST and tree-sitter."""
    return len(line[:index].encode("utf-8", errors="replace"))

def scan_secrets(source_code: str, file_path: str = "<memory>", language: str = "generic"):
    findings = []
    seen = set()  # (line, start_col, end_col)

    lines = _LINE_END_RE.split(source_code)

    for i, line in enumerate(lines, start=1):
        raw = line.strip()
        if not raw:
            continue

        # 1) Token pattern detection
        for pat in TOKEN_PATTERNS:
            m = pat.search(line)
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
                        col=_byte_col(line, m.start()),
                        end_line=i,
                        end_col=_byte_col(line, m.end()),
                        confidence=0.9,
                        cwe="CWE-798",
                    )
                )
            break

        # 2) Assignment heuristic detection
        m2 = ASSIGN_RE.search(line)
        if not m2:
            continue

        var_name = m2.group(1)
        value = m2.group(3)

        if len(value) < 8:
            continue

        suspicious_by_name = looks_suspicious_name(var_name)

        if is_secret_value(value, var_name):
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
                    col=_byte_col(line, start),
                    end_line=i,
                    end_col=_byte_col(line, end),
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

    lines = _LINE_END_RE.split(source_code)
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
                    col=_byte_col(line, m.start()),
                    end_line=i,
                    end_col=_byte_col(line, m.end()),
                    confidence=0.7,
                )
            )
            break

    return findings