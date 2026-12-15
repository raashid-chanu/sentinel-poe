from typing import Optional, Tuple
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
    def verify_patch(
        patched_exploit_run: SandboxTelemetry,
        patched_functional_run: Optional[SandboxTelemetry] = None,
    ) -> Tuple[TriageVerdict, str]:
        """Verifies exploit neutralization and functional preservation."""
        if patched_exploit_run.canary_compromised:
            return (
                TriageVerdict.PATCH_FAILED,
                "Patch failed: canary token was still compromised during PoC replay.",
            )
        if patched_exploit_run.timed_out or patched_exploit_run.oom_killed:
            return (
                TriageVerdict.PATCH_FAILED,
                "Patch failed: execution timed out or exceeded memory limits.",
            )
        if "SyntaxError" in patched_exploit_run.stderr or "IndentationError" in patched_exploit_run.stderr:
            return (
                TriageVerdict.PATCH_FAILED,
                "Patch failed: generated code contains syntax errors.",
            )
        if patched_functional_run is not None and patched_functional_run.exit_code != 0:
            return (
                TriageVerdict.PATCH_FAILED,
                f"Patch broke legitimate functionality (exit={patched_functional_run.exit_code}): "
                f"{patched_functional_run.stderr.strip()}",
            )
        return (
            TriageVerdict.PATCH_VERIFIED,
            "Patch verified: PoC neutralized and legitimate functionality preserved.",
        )
