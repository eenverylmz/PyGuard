import os
import json
from dotenv import load_dotenv
from google import genai
from google.genai import errors

load_dotenv()

client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))

def build_prompt(findings):
    items = []
    for i, v in enumerate(findings, start=1):
        loc = f"{v.file_path} line {v.line}"
        if v.col is not None:
            loc = f"{loc} col {v.col}"
        lang = v.language or "unknown"

        items.append(
            f"""
Finding {i}
Language: {lang}
Location: {loc}
Rule: {v.name}
Severity: {v.severity}
Description: {v.description}
Code:
{v.code}
""".strip()
        )

    body = "\n\n".join(items)

    prompt = f"""
You are a software security expert.

You will be given security findings from a static analyzer across multiple programming languages.

For each finding, do the following:
1 Explain why it is risky in practical terms
2 Provide a safe fix strategy
3 Provide a short code level example or replacement idea when possible
4 If the finding might be a false positive, explain the condition

Return the result as JSON only.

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
{body}
""".strip()

    return prompt

def explain_findings_batch(findings, model_name="models/gemini-2.5-flash-lite"):
    if not findings:
        return []

    prompt = build_prompt(findings)

    try:
        response = client.models.generate_content(
            model=model_name,
            contents=prompt
        )
        text = (response.text or "").strip()
        if not text:
            return []

        return json.loads(text)

    except errors.ClientError as e:
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"API Error {str(e)}"}]
    except Exception as e:
        return [{"index": 0, "risk": "", "fix": "", "example": "", "notes": f"AI output parse failed {str(e)}"}]
