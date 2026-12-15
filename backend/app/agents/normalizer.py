import os
import time
from google import genai
from google.genai import types
from google.genai.errors import ServerError, ClientError
from app.schemas import BugReportInput, NormalizedExploit


class ReportNormalizer:
    def __init__(self, models: list[str] | None = None):
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise ValueError("GEMINI_API_KEY environment variable is not set.")
        self.client = genai.Client(api_key=api_key)

        if models:
            self.models = models
        else:
            # Discover active Gemini 3+ models enabled on this API key
            available = [
                m.name.replace("models/", "")
                for m in self.client.models.list()
                if "gemini-3" in m.name and "generateContent" in (m.supported_actions or [])
            ]
            # Prioritize flash-lite / flash first for fast structured triage
            available.sort(key=lambda x: (0 if "flash-lite" in x else 1 if "flash" in x else 2, x))
            self.models = available or ["gemini-3.5-flash-lite"]
            print("Active Gemini models detected:", self.models)

    def normalize(self, report: BugReportInput) -> NormalizedExploit:
        prompt = (
            "You are a security triage parser. Extract the structured vulnerability details "
            "and a minimal, self-contained executable Proof-of-Concept (PoC) script from the "
            "following bug report. The PoC must import from `target_app`.\n\n"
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
                except ServerError as e:
                    # 503 temporary demand spike -> wait with backoff and retry same model
                    last_err = e
                    time.sleep(2 ** attempt)
                except ClientError as e:
                    # 404/400 -> move immediately to next model
                    last_err = e
                    break

        raise RuntimeError(f"All models failed. Last error: {last_err}")
