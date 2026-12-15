import os
import time
from google import genai
from google.genai import types
from google.genai.errors import ClientError
from app.schemas import NormalizedExploit, PatchProposal, SandboxTelemetry


class AutoPatcher:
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

    def synthesize_patch(
        self,
        vulnerable_code: str,
        exploit: NormalizedExploit,
        telemetry: SandboxTelemetry,
    ) -> PatchProposal:
        prompt = (
            "You are an expert application security engineer. Fix the vulnerability below with minimal, "
            "idiomatic Python changes while preserving normal functionality for legitimate inputs.\n"
            "Security rules:\n"
            "- For path traversal fixes, resolve paths with `os.path.realpath` and enforce boundary containment "
            "using `os.path.commonpath([base_dir, target_path]) == base_dir` (never `startswith` without a trailing separator).\n"
            "- Preserve existing function signatures and return values for valid inputs.\n\n"
            f"Vulnerability Category: {exploit.vuln_category.value}\n"
            f"Target Function: {exploit.target_function}\n"
            f"PoC Script That Exploited It:\n{exploit.poc_script}\n\n"
            f"Sandbox Telemetry:\nCanary Compromised: {telemetry.canary_compromised}\n"
            f"Stdout: {telemetry.stdout}\nStderr: {telemetry.stderr}\n\n"
            f"Vulnerable Source Code (`target_app.py`):\n```python\n{vulnerable_code}\n```"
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
                            response_schema=PatchProposal,
                            temperature=0.0,
                        ),
                    )
                    raw = response.text.strip()
                    if raw.startswith("```"):
                        raw = raw.split("\n", 1)[1].rsplit("```", 1)[0].strip()
                    return PatchProposal.model_validate_json(raw)
                except ClientError as e:
                    last_err = e
                    break
                except Exception as e:
                    last_err = e
                    time.sleep(2 ** attempt)

        raise RuntimeError(f"Patch synthesis failed across all models. Last error: {last_err}")
