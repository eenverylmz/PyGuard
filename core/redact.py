"""Secret redaction for finding code: AI prompts mask every literal, local reports keep non-secret ones."""

import dataclasses
import re

from core.generic_scanner import ASSIGN_RE, TOKEN_PATTERNS, _URL_USERINFO_RE, is_secret_value

REDACTED = "<redacted secret>"
_QUOTED_RE = re.compile(r"""(["'`])((?:\\.|(?!\1).)*)\1""")


def _is_secret_finding(vuln) -> bool:
    return re.sub(r"\D", "", getattr(vuln, "cwe", None) or "") == "798"


def _mask_secrets(code: str, mask_literals=True) -> str:
    """Remove what the secret scanner's patterns match, every quoted value assigned to a name, and any
    other quoted word: a key passed by position has no name to go on. Text with spaces stays for the model.
    mask_literals=False keeps unnamed quoted words and masks an assigned value only when the secret scanner
    would call it a secret (local reports and fix prompts, where `query = "SELECT ..."` must stay readable)."""
    # shortcut: an unnamed literal with a space in it still passes, masking every literal would close that
    for pattern in TOKEN_PATTERNS:
        code = pattern.sub(REDACTED, code)
    code = _URL_USERINFO_RE.sub(f"://{REDACTED}@", code)
    if mask_literals:
        code = _QUOTED_RE.sub(lambda m: f"{m[1]}{REDACTED}{m[1]}" if len(m[2]) >= 4 and " " not in m[2] else m[0], code)
    def assigned(m):
        if not mask_literals and not is_secret_value(m[3], m[1]):
            return m[0]
        return m[0][:m.start(3) - m.start()] + REDACTED + m[2]
    return ASSIGN_RE.sub(assigned, code)


def _redact(vuln, secret_lines=frozenset(), mask_literals=True):
    """A CWE-798 finding's code is the secret itself, and any finding on its lines repeats it."""
    file_path = getattr(vuln, "file_path", None)
    span = range(vuln.line, (getattr(vuln, "end_line", None) or vuln.line) + 1)
    if _is_secret_finding(vuln) or any((file_path, line) in secret_lines for line in span):
        return dataclasses.replace(vuln, code=REDACTED)
    masked = _mask_secrets(vuln.code or "", mask_literals)
    return vuln if masked == vuln.code else dataclasses.replace(vuln, code=masked)


def redact_findings(findings: list, mask_literals=True) -> list:
    """Call before findings reach a prompt or an AI report file (default), or with mask_literals=False before
    terminal, --json and --html output: secrets go, other quoted words stay. Order and length are kept."""
    secret_lines = {(getattr(v, "file_path", None), v.line) for v in findings if _is_secret_finding(v)}
    return [_redact(v, secret_lines, mask_literals) for v in findings]
