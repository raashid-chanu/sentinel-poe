import os
import time
from google import genai
from google.genai import types
from google.genai.errors import ClientError
from app.schemas import BugReportInput, NormalizedExploit


class ReportNormalizer:
    def __init__(self, models: list[str] | None = None):
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY environment variable is not set.")
        self.client = genai.Client(api_key=api_key)
        self.models = models or [
            "gemini-3.1-flash-lite",
            "gemini-3.5-flash-lite",
            "gemini-3.5-flash",
        ]

    def normalize(self, report: BugReportInput) -> NormalizedExploit:
        prompt = (
            "You are a security triage parser. Extract the structured vulnerability details "
            "and a minimal, self-contained executable Proof-of-Concept (PoC) from the bug report.\n"
            "Rules by language:\n"
            "- If Python (`language='python'`): the PoC must import from `target_app`.\n"
            "- If C/C++ (`language='c'` or `'cpp'`): the PoC is compiled alongside `target_app.c` into one binary. "
            "Declare the target function prototype (`extern ...` or standard signature), define `int main(void)`, "
            "and invoke the vulnerable function with the exploit input. Do NOT redefine the target function inside `poc_script`.\n\n"
            f"Report ID: {report.report_id}\n"
            f"Raw Markdown:\n{report.raw_markdown}"
        )

        last_err = None
        for model_name in self.models:
            for attempt in range(3):
                try:
                    response = self.client.models.generate_content(
                        model=model_name,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            response_mime_type="application/json",
                            response_schema=NormalizedExploit,
                            temperature=0.0,
                        ),
                    )
                    raw = response.text.strip()
                    if raw.startswith("```"):
                        raw = raw.split("\n", 1)[1].rsplit("```", 1)[0].strip()
                    return NormalizedExploit.model_validate_json(raw)
                except ClientError as e:
                    last_err = e
                    break
                except Exception as e:
                    last_err = e
                    time.sleep(2 ** attempt)

        raise RuntimeError(f"All models failed. Last error: {last_err}")
