from typing import Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app.schemas import BugReportInput, TriageReport, TriageVerdict
from app.agents.normalizer import ReportNormalizer
from app.agents.patcher import AutoPatcher
from app.analysis.ast_locator import ASTLocator
from app.analysis.diff_oracle import DifferentialOracle
from app.sandbox.docker_runner import HardenedSandboxRunner

app = FastAPI(
    title="Sentinel-PoE",
    description="Automated Bug-Bounty Triage, Differential Sandbox Verifier & Autonomous Patcher",
    version="1.0.0",
)


class TriageRequest(BaseModel):
    report: BugReportInput
    target_source: str = Field(..., description="Unpatched target Python file content")
    control_source: str = Field(..., description="Hardened control baseline Python file content")
    functional_test_script: Optional[str] = Field(
        None, description="Optional script verifying legitimate behavior after patching"
    )
    auto_patch: bool = Field(True, description="Synthesize and verify a patch when exploit is confirmed")


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "sentinel-poe"}


@app.post("/api/v1/triage", response_model=TriageReport)
def run_triage(req: TriageRequest) -> TriageReport:
    try:
        normalizer = ReportNormalizer()
        exploit = normalizer.normalize(req.report)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Report normalization failed: {e}")

    # Stage 1: Static AST Pre-Filter (rejects hallucinated functions before Docker startup)
    if exploit.target_function:
        locator = ASTLocator()
        if locator.extract_function(req.target_source, exploit.target_function) is None:
            return TriageReport(
                report_id=req.report.report_id,
                verdict=TriageVerdict.HALLUCINATED_TARGET,
                exploit=exploit,
                reasoning=f"AST check failed: function `{exploit.target_function}` does not exist in target source.",
            )

    # Stage 2: Differential Sandbox Execution
    runner = HardenedSandboxRunner()
    tel_unpatched = runner.run_python_poc("target_unpatched", req.target_source, exploit.poc_script)
    tel_control = runner.run_python_poc("control_baseline", req.control_source, exploit.poc_script)

    verdict, reason = DifferentialOracle.evaluate_baseline(tel_unpatched, tel_control)

    if verdict != TriageVerdict.CONFIRMED_EXPLOIT or not req.auto_patch:
        return TriageReport(
            report_id=req.report.report_id,
            verdict=verdict,
            exploit=exploit,
            unpatched_telemetry=tel_unpatched,
            control_telemetry=tel_control,
            reasoning=reason,
        )

    # Stage 3: Autonomous Patch Synthesis & 3rd-Sandbox Verification
    patcher = AutoPatcher()
    proposal = patcher.synthesize_patch(req.target_source, exploit, tel_unpatched)

    tel_patched = runner.run_python_poc("patched_candidate", proposal.patched_code, exploit.poc_script)
    tel_functional = None
    if req.functional_test_script:
        tel_functional = runner.run_python_poc(
            "patched_functional", proposal.patched_code, req.functional_test_script
        )

    final_verdict, patch_reason = DifferentialOracle.verify_patch(tel_patched, tel_functional)

    return TriageReport(
        report_id=req.report.report_id,
        verdict=final_verdict,
        exploit=exploit,
        unpatched_telemetry=tel_unpatched,
        control_telemetry=tel_control,
        patched_telemetry=tel_patched,
        patch=proposal,
        reasoning=f"{reason} | {patch_reason}",
    )
