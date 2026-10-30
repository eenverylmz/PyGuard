"""
PyGuard AI Ollama Client
-------------------------
Local LLM inference via Ollama. No API key needed.

Prerequisites:
    1. Install Ollama: https://ollama.com
    2. Pull a model: ollama run llama3.2 (or codellama, mistral, etc.)
    3. Ollama must be running on localhost:11434

Supports any Ollama-compatible model. Tested with llama3.2 and codellama.
"""

import json
import urllib.request
import urllib.error

_OLLAMA_URL = "http://localhost:11434"
_DEFAULT_MODEL = "llama3.2"
_TIMEOUT_S = 120  # src/extension.ts AI_KILL_MS must stay above this


def _get_model() -> str:
    import os
    return os.environ.get("PYGUARD_OLLAMA_MODEL", _DEFAULT_MODEL)


def _get_url() -> str:
    import os
    return os.environ.get("PYGUARD_OLLAMA_URL", _OLLAMA_URL)


def _check_ollama() -> tuple[bool, str]:
    """Returns (is_running, message)."""
    url = _get_url()
    try:
        req = urllib.request.Request(f"{url}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())
            models = [m.get("name", "") for m in data.get("models", [])]
            model = _get_model()
            base_model = model.split(":")[0]
            installed = any(base_model in m for m in models)
            if not installed:
                return False, f"Model '{model}' not found. Run: ollama pull {model}"
            return True, "OK"
    except urllib.error.URLError:
        return False, f"Ollama not reachable at {url}. Start with: ollama serve"
    except Exception as e:
        return False, f"Ollama check failed: {e}"


def _call_ollama(prompt: str, num_predict: int = 512) -> str:
    """Call Ollama generate API and return the response text."""
    model = _get_model()
    url = f"{_get_url()}/api/generate"

    body = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.2,
            "num_predict": num_predict,
        },
    }).encode()

    req = urllib.request.Request(url, data=body, method="POST",
                                  headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as resp:
        result = json.loads(resp.read().decode())
        return (result.get("response") or "").strip()


def explain_single(vuln) -> str:
    """Explain a single vulnerability using local Ollama model."""
    prompt = (
        "You are a security expert. Analyze this issue concisely.\n\n"
        f"Rule: {vuln.name}\n"
        f"Severity: {vuln.severity}\n"
        f"Description: {vuln.description}\n"
        f"Code: {vuln.code}\n\n"
        "Answer in 2-3 short sentences: "
        "1) Why it is a security risk. "
        "2) How to fix it safely. "
        "Be direct, no markdown."
    )
    try:
        return _call_ollama(prompt) or "AI response could not be generated."
    except urllib.error.URLError as e:
        return f"Ollama unreachable: {e.reason}"
    except Exception as e:
        return f"AI error: {e}"


def explain_batch(findings: list) -> list[dict]:
    """Batch-explain multiple vulnerabilities using local Ollama model."""
    if not findings:
        return []

    running, msg = _check_ollama()
    if not running:
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"⚠️ {msg}"}]

    items = []
    for i, v in enumerate(findings, start=1):
        items.append(
            f"Finding {i}\n"
            f"Rule: {v.name}\n"
            f"Severity: {v.severity}\n"
            f"Description: {v.description}\n"
            f"Code: {v.code}"
        )

    body = "\n\n".join(items)

    prompt = (
        "You are a software security expert. A static analyzer found these issues.\n"
        "For each finding, provide: 1) the security risk, 2) how to fix it.\n"
        "Keep each explanation to 2-3 sentences. Be direct.\n\n"
        "Return ONLY valid JSON, no markdown:\n"
        '[{"index":1,"risk":"...","fix":"...","notes":"..."}]\n\n'
        f"Findings:\n{body}"
    )

    try:
        # The whole JSON array must fit, or the reply is cut off mid-string
        raw = _call_ollama(prompt, num_predict=min(4096, 256 * len(findings) + 256))
        if not raw:
            return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": "⚠️ Empty Ollama response"}]

        # Strip code fences if model wraps in ```
        raw = raw.strip()
        if raw.startswith("```"):
            lines = raw.split("\n")
            raw = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])

        data = json.loads(raw)
        if isinstance(data, list):
            return data
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"⚠️ Unexpected format: {str(data)[:100]}"}]
    except json.JSONDecodeError:
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": "⚠️ Ollama reply was not valid JSON (possibly cut off)"}]
    except urllib.error.URLError as e:
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"⚠️ Ollama unreachable: {e.reason}"}]
    except Exception as e:
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"⚠️ AI error: {e}"}]
