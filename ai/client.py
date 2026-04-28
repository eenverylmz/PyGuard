"""
PyGuard AI Client
-----------------
Gemini API üzerinden vulnerability açıklaması ve batch analiz yapar.
Model adı .env içinden okunur, fallback gemini-2.5-flash-lite.
"""

import os
import json
import re
from dotenv import load_dotenv
from google import genai
from google.genai import errors

load_dotenv()

_DEFAULT_MODEL = "models/gemini-2.5-flash-lite"


def _get_client() -> genai.Client:
    api_key = os.environ.get("GEMINI_API_KEY", "")
    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY bulunamadı. "
            ".env dosyasına GEMINI_API_KEY=... satırını ekle."
        )
    return genai.Client(api_key=api_key)


def _get_model() -> str:
    return os.environ.get("GEMINI_MODEL", _DEFAULT_MODEL)


def _clean_json_response(text: str) -> str:
    text = text.strip()
    fence = re.match(r"^```(?:json)?\s*([\s\S]*?)```$", text)
    if fence:
        return fence.group(1).strip()
    return text


def explain_single(vuln) -> str:
    prompt = f"""You are a security expert.

Analyze the following Python security issue:

Rule: {vuln.name}
Severity: {vuln.severity}
Description: {vuln.description}

Code:
{vuln.code}

Explain:
1. Why this is a security risk
2. How it can be fixed safely

Return a short, clear explanation in plain text. No markdown formatting."""

    try:
        client = _get_client()
        response = client.models.generate_content(
            model=_get_model(),
            contents=prompt,
        )
        if response and response.text:
            return response.text.strip()
        return "AI response could not be generated."

    except errors.ClientError as e:
        msg = str(e)
        if "RESOURCE_EXHAUSTED" in msg:
            return "⚠️ AI quota exhausted. Try again later."
        return f"⚠️ API Error: {msg}"
    except RuntimeError as e:
        return f"⚠️ Configuration Error: {e}"
    except Exception as e:
        return f"⚠️ AI explanation unavailable: {e}"


def explain_batch(findings: list) -> list[dict]:
    if not findings:
        return []

    items = []
    for i, v in enumerate(findings, start=1):
        loc = f"{getattr(v, 'file_path', '<memory>')} line {getattr(v, 'line', '?')}"
        col = getattr(v, "col", None)
        if col is not None:
            loc = f"{loc} col {col}"
        lang = getattr(v, "language", "unknown") or "unknown"

        items.append(f"""Finding {i}
Language: {lang}
Location: {loc}
Rule: {v.name}
Severity: {v.severity}
Description: {v.description}
Code:
{v.code}""")

    body = "\n\n".join(items)

    prompt = f"""You are a software security expert.

You will be given security findings from a static analyzer.

For each finding:
1. Explain why it is risky in practical terms
2. Provide a safe fix strategy
3. Provide a short code example or replacement when possible
4. If the finding might be a false positive, explain the condition

Return ONLY valid JSON. No markdown, no explanation outside JSON.

JSON format:
[
  {{
    "index": 1,
    "risk": "text",
    "fix": "text",
    "example": "text",
    "notes": "text"
  }}
]

Findings:
{body}"""

    try:
        client = _get_client()
        response = client.models.generate_content(
            model=_get_model(),
            contents=prompt,
        )
        text = (response.text or "").strip()
        if not text:
            return _error_result("Empty response from AI.")

        cleaned = _clean_json_response(text)
        return json.loads(cleaned)

    except json.JSONDecodeError as e:
        return _error_result(f"AI output could not be parsed as JSON: {e}")
    except errors.ClientError as e:
        msg = str(e)
        if "RESOURCE_EXHAUSTED" in msg:
            return _error_result("AI quota exhausted. Try again later.")
        return _error_result(f"API Error: {msg}")
    except RuntimeError as e:
        return _error_result(f"Configuration Error: {e}")
    except Exception as e:
        return _error_result(f"Unexpected error: {e}")


def _error_result(message: str) -> list[dict]:
    return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"⚠️ {message}"}]