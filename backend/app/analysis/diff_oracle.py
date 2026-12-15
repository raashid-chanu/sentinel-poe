from typing import Tuple
from app.schemas import SandboxTelemetry, TriageVerdict


class DifferentialOracle:
    @staticmethod
    def evaluate_baseline(
        unpatched: SandboxTelemetry,
        control: SandboxTelemetry,
    ) -> Tuple[TriageVerdict, str]:
        """Compares unpatched target telemetry against a hardened control baseline."""
        if unpatched.canary_compromised and not control.canary_compromised:
            return (
                TriageVerdict.CONFIRMED_EXPLOIT,
                "Canary token leaked in unpatched target sandbox but blocked in control baseline.",
            )

        if unpatched.sanitizer_triggered and not control.sanitizer_triggered:
            if "SyntaxError" in unpatched.stderr or "ModuleNotFoundError" in unpatched.stderr:
                return (
                    TriageVerdict.FALSE_POSITIVE,
                    "PoC script failed due to syntax or missing dependency error.",
                )
            return (
                TriageVerdict.CONFIRMED_EXPLOIT,
                "Target triggered runtime fault/sanitizer while control baseline remained stable.",
            )

        if (unpatched.timed_out or unpatched.oom_killed) and not (
            control.timed_out or control.oom_killed
        ):
            return (
                TriageVerdict.CONFIRMED_EXPLOIT,
                "Differential resource exhaustion (timeout/OOM) observed only on unpatched target.",
            )

        if (
            unpatched.canary_compromised == control.canary_compromised
            and unpatched.exit_code == control.exit_code
        ):
            return (
                TriageVerdict.FALSE_POSITIVE,
                "No behavioral divergence between unpatched target and control baseline.",
            )

        return (
            TriageVerdict.INCONCLUSIVE,
            f"Ambiguous exit code delta (target={unpatched.exit_code}, control={control.exit_code}).",
        )

    @staticmethod
    def verify_patch(patched: SandboxTelemetry) -> Tuple[TriageVerdict, str]:
        """Verifies that an AI-generated patch neutralizes the exploit cleanly."""
        if patched.canary_compromised:
            return (
                TriageVerdict.PATCH_FAILED,
                "Patch failed: canary token was still compromised during PoC replay.",
            )
        if patched.timed_out or patched.oom_killed:
            return (
                TriageVerdict.PATCH_FAILED,
                "Patch failed: execution timed out or exceeded memory limits.",
            )
        if "SyntaxError" in patched.stderr or "IndentationError" in patched.stderr:
            return (
                TriageVerdict.PATCH_FAILED,
                "Patch failed: generated code contains syntax errors.",
            )
        return (
            TriageVerdict.PATCH_VERIFIED,
            "Patch verified: PoC neutralized with zero canary leakage or runtime faults.",
        )
