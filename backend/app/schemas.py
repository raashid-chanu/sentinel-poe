from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class VulnCategory(str, Enum):
    MEMORY_CORRUPTION = "memory_corruption"
    PATH_TRAVERSAL = "path_traversal"
    AUTH_BYPASS = "auth_bypass"
    INJECTION = "injection"
    OTHER = "other"


class BugReportInput(BaseModel):
    report_id: str = Field(..., description="Unique identifier for the triage ticket")
    repo_url: str = Field(..., description="Target Git repository URL")
    commit_hash: str = Field(..., description="Vulnerable commit SHA")
    raw_markdown: str = Field(..., description="Unstructured vulnerability report")


class NormalizedExploit(BaseModel):
    vuln_category: VulnCategory
    target_file: str = Field(..., description="Relative path to target file in repo")
    target_function: Optional[str] = Field(None, description="Function or symbol name")
    language: str = Field(..., pattern="^(python|c|cpp)$")
    poc_script: str = Field(..., description="Executable Proof-of-Concept script")
    confidence_score: float = Field(..., ge=0.0, le=1.0)


class SandboxTelemetry(BaseModel):
    sandbox_label: str  # "target_unpatched" or "control_baseline"
    exit_code: int
    timed_out: bool = False
    oom_killed: bool = False
    duration_ms: float
    stdout: str
    stderr: str
    canary_compromised: bool = False
    sanitizer_triggered: bool = False
