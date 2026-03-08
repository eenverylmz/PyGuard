
import os
from google import genai
from dotenv import load_dotenv
from google.genai import errors
load_dotenv()
AI_CALL_DELAY= 3.5
MAX_RETRIES= 2
client = genai.Client(
    api_key=os.environ.get("GEMINI_API_KEY")
)

def explain_vulnerability(vuln):
    prompt = f"""
You are a security expert.

Analyze the following Python security issue:

Rule: {vuln.name}
Severity: {vuln.severity}
Description: {vuln.description}

Code:
{vuln.code}

Explain:
1. Why this is a security risk
2. How it can be fixed safely
Return a short, clear explanation.
"""

    try:
        response = client.models.generate_content(
            model="models/gemini-2.5-flash-lite",
            contents=prompt
        )

        if response and response.text:
            return response.text.strip()
        return "AI response could not be generated."

    except errors.ClientError as e:
        return f"⚠️ API Error: {str(e)}"
    except Exception:
        return "⚠️ AI explanation unavailable."
