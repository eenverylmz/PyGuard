"""
PyGuard AI OpenRouter Client
----------------------------
Sends a prompt to OpenRouter's OpenAI-compatible chat API. Prompts, reply
parsing and error reporting live in ai/client.py and are shared with Gemini.

The RuntimeError / other Exception split below is what ai/client.py turns into
"Configuration Error" / "AI unavailable". Messages never carry the API key.
"""

import os

from ai.client import DEFAULT_OPENROUTER_MODEL

_URL = "https://openrouter.ai/api/v1/chat/completions"
_TIMEOUT_S = 120  # src/extension.ts AI_KILL_MS must stay above this


def generate(prompt: str) -> str:
    import requests  # only cloud setups need it

    key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if not key:
        raise RuntimeError(
            "OPENROUTER_API_KEY not found. "
            "Set it with 'PyGuard: Set AI API Key' or in the environment."
        )

    try:
        resp = requests.post(
            _URL,
            headers={"Authorization": f"Bearer {key}"},
            json={
                "model": os.environ.get("PYGUARD_OPENROUTER_MODEL") or DEFAULT_OPENROUTER_MODEL,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=_TIMEOUT_S,
        )
    except requests.Timeout:
        raise ConnectionError(f"OpenRouter did not answer within {_TIMEOUT_S}s") from None
    except requests.RequestException as e:
        raise ConnectionError(f"could not reach OpenRouter ({type(e).__name__})") from None

    if resp.status_code == 401:
        raise RuntimeError("OpenRouter rejected the API key (401). Check OPENROUTER_API_KEY.")
    if resp.status_code == 402:
        raise ConnectionError("OpenRouter account is out of credits (402).")
    if resp.status_code == 429:
        raise ConnectionError("OpenRouter rate limit reached (429). Try again later.")
    if resp.status_code != 200:
        raise ConnectionError(f"OpenRouter returned HTTP {resp.status_code}")

    try:
        return resp.json()["choices"][0]["message"]["content"] or ""
    except (ValueError, LookupError, TypeError):
        raise ConnectionError("OpenRouter sent an unreadable response") from None
