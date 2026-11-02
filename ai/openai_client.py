"""
PyGuard AI OpenAI Client
------------------------
ChatGPT models through the OpenAI API. Needs an API key from platform.openai.com;
a ChatGPT Plus subscription does not include API access.
"""

import os

from ai.client import DEFAULT_OPENAI_MODEL
from ai.openrouter_client import chat

_URL = "https://api.openai.com/v1/chat/completions"


def generate(prompt: str) -> str:
    model = os.environ.get("PYGUARD_OPENAI_MODEL") or DEFAULT_OPENAI_MODEL
    return chat(_URL, "OPENAI_API_KEY", model, "OpenAI", prompt)
