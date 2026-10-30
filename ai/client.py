"""
PyGuard AI Client
-----------------
Unified AI backend: Gemini (cloud) or Ollama (local).

Provider is selected via environment variable:
    PYGUARD_AI_PROVIDER=ollama|gemini   (default: ollama)

For Ollama:
    PYGUARD_OLLAMA_URL=http://localhost:11434
    PYGUARD_OLLAMA_MODEL=llama3.2

For Gemini:
    GEMINI_API_KEY=...
    GEMINI_MODEL=models/gemini-2.5-flash-lite
"""

import dataclasses
import json
import os
import re

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # .env support is optional; the environment still works

_DEFAULT_PROVIDER = "ollama"


def _get_provider() -> str:
    return (os.environ.get("PYGUARD_AI_PROVIDER") or _DEFAULT_PROVIDER).lower()


def _redact(vuln):
    """A hardcoded-secret finding's code is the secret itself."""
    if re.sub(r"\D", "", getattr(vuln, "cwe", None) or "") == "798":
        return dataclasses.replace(vuln, code="<redacted secret>")
    return vuln


def redact_findings(findings: list) -> list:
    """Call before findings reach a prompt or an AI report file."""
    return [_redact(v) for v in findings]


def _normalize_results(data) -> list[dict]:
    """Model output is untrusted: pass on only dicts with an int index and str fields."""
    if not isinstance(data, list) or (data and not any(isinstance(r, dict) for r in data)):
        return _err(f"Unexpected AI response format: {str(data)[:100]}")
    return [
        {"index": r["index"], **{k: str(r.get(k) or "") for k in ("risk", "fix", "example", "notes")}}
        for r in data if isinstance(r, dict) and isinstance(r.get("index"), int)
    ]


# ── Public API (used by ai_on_save.py) ────────────────────────────────────────

def explain_single(vuln) -> str:
    """Explain a single vulnerability. Routes to selected provider."""
    vuln = _redact(vuln)
    if _get_provider() == "ollama":
        from ai.ollama_client import explain_single as _ollama_single
        return _ollama_single(vuln)
    return _explain_single_gemini(vuln)


def explain_batch(findings: list) -> list[dict]:
    """Batch-explain findings. Routes to selected provider."""
    findings = redact_findings(findings)
    if _get_provider() == "ollama":
        from ai.ollama_client import explain_batch as _ollama_batch
        return _normalize_results(_ollama_batch(findings))
    return _normalize_results(_explain_batch_gemini(findings))


# ── Gemini implementation ─────────────────────────────────────────────────────

_DEFAULT_MODEL = "models/gemini-2.5-flash-lite"


def _get_client():
    from google import genai  # not installed for Ollama-only setups

    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY not found. "
            "Set it via .env or use Ollama: PYGUARD_AI_PROVIDER=ollama"
        )
    return genai.Client(api_key=api_key)


def _get_model() -> str:
    return os.environ.get("GEMINI_MODEL", _DEFAULT_MODEL)


def _clean(text: str) -> str:
    text = text.strip()
    fence = re.match(r"^```(?:json)?\s*([\s\S]*?)```$", text)
    if fence:
        return fence.group(1).strip()
    return text


def _explain_single_gemini(vuln) -> str:
    prompt = f"""You are a security expert.

Analyze the following security issue:

Rule: {vuln.name}
Severity: {vuln.severity}
Description: {vuln.description}

Code:
{vuln.code}

Explain:
1. Why this is a security risk
2. How to fix it safely

Return a short, clear explanation in plain text. No markdown."""
    try:
        client = _get_client()
        resp = client.models.generate_content(model=_get_model(), contents=prompt)
        return (resp.text or "").strip() or "AI response could not be generated."
    except RuntimeError as e:
        return f"⚠️ Configuration Error: {e}"
    except Exception as e:
        if "RESOURCE_EXHAUSTED" in str(e):
            return "⚠️ AI quota exhausted. Try again later."
        return f"⚠️ AI unavailable: {e}"


def _explain_batch_gemini(findings: list) -> list[dict]:
    if not findings:
        return []

    items = []
    for i, v in enumerate(findings, start=1):
        # Only the file name: the local path is nobody else's business
        loc = f"{os.path.basename(getattr(v, 'file_path', None) or '<memory>')} line {getattr(v, 'line', '?')}"
        items.append(
            f"Finding {i}\nLocation: {loc}\nRule: {v.name}\n"
            f"Severity: {v.severity}\nDescription: {v.description}\nCode:\n{v.code}"
        )

    body = "\n\n".join(items)
    prompt = f"""You are a software security expert.

For each finding:
1. Explain the security risk
2. Provide a safe fix strategy
3. If it might be a false positive, note the condition

Return ONLY valid JSON:
[{{"index":1,"risk":"text","fix":"text","example":"text","notes":"text"}}]

Findings:
{body}"""

    try:
        client = _get_client()
        resp = client.models.generate_content(model=_get_model(), contents=prompt)
        text = (resp.text or "").strip()
        if not text:
            return _err("Empty AI response")
        return json.loads(_clean(text))
    except json.JSONDecodeError as e:
        return _err(f"JSON parse failed: {e}")
    except RuntimeError as e:
        return _err(f"Configuration Error: {e}")
    except Exception as e:
        if "RESOURCE_EXHAUSTED" in str(e):
            return _err("AI quota exhausted")
        return _err(f"AI unavailable: {e}")


def _err(msg: str) -> list[dict]:
    return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"⚠️ {msg}"}]


# ── Backward compat (re-export at module level) ────────────────────────────────
# Keeps old import paths working:
#   from ai.client import explain_single, explain_batch
# These now route through the provider selector above.
