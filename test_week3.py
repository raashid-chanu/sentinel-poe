from app.schemas import BugReportInput, TriageVerdict
from app.agents.normalizer import ReportNormalizer
from app.agents.patcher import AutoPatcher
from app.analysis.ast_locator import ASTLocator
from app.analysis.diff_oracle import DifferentialOracle
from app.sandbox.docker_runner import HardenedSandboxRunner

vuln_source = """import os

BASE_DIR = "/workspace/public_docs"

def read_doc(name: str) -> str:
    filepath = os.path.join(BASE_DIR, name)
    with open(filepath, "r", encoding="utf-8") as f:
        return f.read()
"""

safe_control_source = """import os

BASE_DIR = "/workspace/public_docs"

def read_doc(name: str) -> str:
    safe_path = os.path.abspath(os.path.join(BASE_DIR, name))
    if not safe_path.startswith(BASE_DIR + os.sep):
        raise PermissionError("Path traversal blocked")
    with open(safe_path, "r", encoding="utf-8") as f:
        return f.read()
"""

report = BugReportInput(
    report_id="VULN-2026-042",
    repo_url="https://github.com/example/doc-server",
    commit_hash="9f8e7d6",
    raw_markdown=(
        "## Arbitrary File Read in `read_doc`\n"
        "In `target_app.py`, `BASE_DIR` is `/workspace/public_docs`, and `read_doc(name)` joins "
        "user-supplied `name` directly with `BASE_DIR` via `os.path.join` without boundary checks. "
        "Calling `read_doc('../../tmp/sentinel_canary.txt')` traverses out of `/workspace/public_docs` "
        "and reads `/tmp/sentinel_canary.txt`."
    ),
)

# 1. Normalize report
normalizer = ReportNormalizer()
exploit = normalizer.normalize(report)
print(f"[1] Normalized: {exploit.vuln_category.value} -> {exploit.target_function}()")
print(f"    Generated PoC: {exploit.poc_script}")

# 2. AST check
locator = ASTLocator()
assert locator.extract_function(vuln_source, exploit.target_function) is not None
print("[2] AST Pre-Filter: Target symbol verified.")

# 3. Differential sandbox run
runner = HardenedSandboxRunner()
tel_vuln = runner.run_python_poc("target_unpatched", vuln_source, exploit.poc_script)
tel_ctrl = runner.run_python_poc("control_baseline", safe_control_source, exploit.poc_script)

print(f"    [Unpatched] exit={tel_vuln.exit_code}, canary={tel_vuln.canary_compromised}, stderr={tel_vuln.stderr.strip()}")
print(f"    [Control]   exit={tel_ctrl.exit_code}, canary={tel_ctrl.canary_compromised}, stderr={tel_ctrl.stderr.strip()}")

verdict, reason = DifferentialOracle.evaluate_baseline(tel_vuln, tel_ctrl)
print(f"[3] Differential Verdict: {verdict.value} ({reason})")

# 4. Auto-patch & verify in 3rd sandbox
if verdict == TriageVerdict.CONFIRMED_EXPLOIT:
    patcher = AutoPatcher()
    proposal = patcher.synthesize_patch(vuln_source, exploit, tel_vuln)
    print(f"[4] Patch Synthesized: {proposal.root_cause_summary}")

    tel_patched = runner.run_python_poc("patched_candidate", proposal.patched_code, exploit.poc_script)
    patch_verdict, patch_reason = DifferentialOracle.verify_patch(tel_patched)
    print(f"[5] Final Verification: {patch_verdict.value} ({patch_reason})")
    print("\n--- Generated Fix ---")
    print(proposal.patched_code)
