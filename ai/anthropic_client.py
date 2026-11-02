"""
PyGuard AI Anthropic Client
---------------------------
Claude models through the Anthropic API, with the official SDK. Needs an API key from
platform.claude.com; a Claude Pro subscription does not include API access.

Errors follow ai/openrouter_client.py: RuntimeError for configuration, other
exceptions for "AI unavailable". Messages never carry the API key.
"""

import os

from ai.client import DEFAULT_ANTHROPIC_MODEL

_TIMEOUT_S = 120  # src/extension.ts AI_KILL_MS must stay above this
# Models that accept server-side refusal fallbacks: a declined request is retried on another model
_FALLBACK_MODELS = {"claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}


def generate(prompt: str) -> str:
    try:
        import anthropic  # only Claude setups need it
    except ImportError:
        raise RuntimeError("The anthropic package is not installed. Run: pip install anthropic") from None

    key = (os.environ.get("ANTHROPIC_API_KEY") or "").strip()
    if not key:
        raise RuntimeError(
            "ANTHROPIC_API_KEY not found. "
            "Set it with 'PyGuard: Set AI API Key' or in the environment."
        )
    model = os.environ.get("PYGUARD_ANTHROPIC_MODEL") or DEFAULT_ANTHROPIC_MODEL
    # No retries: they would outlast the extension's kill timer
    client = anthropic.Anthropic(api_key=key, timeout=_TIMEOUT_S, max_retries=0)
    params = {"model": model, "max_tokens": 16000, "messages": [{"role": "user", "content": prompt}]}

    try:
        if model in _FALLBACK_MODELS:
            resp = client.beta.messages.create(**params, betas=["server-side-fallback-2026-07-01"], fallbacks="default")
        else:
            resp = client.messages.create(**params)
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
        raise RuntimeError("Anthropic rejected the API key. Check ANTHROPIC_API_KEY.") from None
    except anthropic.NotFoundError:
        raise RuntimeError(f"Anthropic has no model '{model}'. Pick another with 'PyGuard: Select AI Model'.") from None
    except anthropic.RateLimitError:
        raise ConnectionError("Anthropic rate limit reached (429). Try again later.") from None
    except anthropic.APIStatusError as e:
        raise ConnectionError(f"Anthropic returned HTTP {e.status_code}") from None
    except anthropic.APIConnectionError:
        raise ConnectionError("could not reach Anthropic") from None

    if resp.stop_reason == "refusal":
        raise ConnectionError("Claude declined this request.")
    return "".join(block.text for block in resp.content if block.type == "text")
