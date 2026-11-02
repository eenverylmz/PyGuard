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


def chat(url: str, key_env: str, model: str, name: str, prompt: str) -> str:
    """One user message to an OpenAI-compatible chat API; ai/openai_client.py uses it too."""
    import requests  # only cloud setups need it

    key = (os.environ.get(key_env) or "").strip()
    if not key:
        raise RuntimeError(
            f"{key_env} not found. "
            "Set it with 'PyGuard: Set AI API Key' or in the environment."
        )

    try:
        resp = requests.post(
            url,
            headers={"Authorization": f"Bearer {key}"},
            json={"model": model, "messages": [{"role": "user", "content": prompt}]},
            timeout=_TIMEOUT_S,
        )
    except requests.Timeout:
        raise ConnectionError(f"{name} did not answer within {_TIMEOUT_S}s") from None
    except requests.RequestException as e:
        raise ConnectionError(f"could not reach {name} ({type(e).__name__})") from None

    if resp.status_code == 401:
        raise RuntimeError(f"{name} rejected the API key (401). Check {key_env}.")
    if resp.status_code == 402:
        raise ConnectionError(f"{name} account is out of credits (402).")
    if resp.status_code == 404:
        raise RuntimeError(f"{name} has no model '{model}' (404). Pick another with 'PyGuard: Select AI Model'.")
    if resp.status_code == 429:
        raise ConnectionError(f"{name} rate limit or quota reached (429). Try again later.")
    if resp.status_code != 200:
        raise ConnectionError(f"{name} returned HTTP {resp.status_code}")

    try:
        return resp.json()["choices"][0]["message"]["content"] or ""
    except (ValueError, LookupError, TypeError):
        raise ConnectionError(f"{name} sent an unreadable response") from None


def generate(prompt: str) -> str:
    model = os.environ.get("PYGUARD_OPENROUTER_MODEL") or DEFAULT_OPENROUTER_MODEL
    return chat(_URL, "OPENROUTER_API_KEY", model, "OpenRouter", prompt)
