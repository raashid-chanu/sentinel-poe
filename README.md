# Sentinel-PoE

**Polyglot Automated Bug-Bounty Triage, Differential Sandbox Verifier & Autonomous Patcher**

Sentinel-PoE is a security engineering pipeline that turns unstructured Python and C/C++ vulnerability reports into verified Proof-of-Concept (PoC) executions, filters out false positives and LLM target hallucinations, and synthesizes and verifies security patches inside ephemeral, hardened Docker sandboxes.

## Architecture

```text
Unstructured Bug Report (Markdown)
        |
        v
[1] Gemini Structured Normalizer (Pydantic Schema + Model Fallback)
        |
        v
[2] Tree-sitter AST Pre-Filter (Python & C/C++) --(Missing Symbol)--> HALLUCINATED_TARGET
        |
        v
[3] Differential Sandbox Execution (Python Canary or GCC AddressSanitizer)
    |-- Target Sandbox (Unpatched Commit)
    +-- Control Sandbox (Hardened Baseline)
        |
        v
[4] Differential Telemetry Oracle --(No Divergence)--> FALSE_POSITIVE
        | (CONFIRMED_EXPLOIT)
        v
[5] Autonomous Patcher Agent (Gemini)
        |
        v
[6] Verification Sandboxes (PoC Replay + Functional Regression Test)
        |
        v
  PATCH_VERIFIED / PATCH_FAILED
```

## Sandbox Defense-in-Depth Controls

Every untrusted PoC executes inside an ephemeral `python:3.11-slim` or `gcc:13-bookworm` container configured with strict kernel and runtime isolation:
- **Network Isolation:** `network_mode="none"` (zero external exfiltration or C2 traffic).
- **Filesystem Immutability:** `read_only=True` root filesystem with read-only `/workspace` bind mount and a size-capped `tmpfs` (`/tmp`).
- **Privilege Dropping:** `cap_drop=["ALL"]` and `security_opt=["no-new-privileges"]` with `64` PID ceiling.
- **Memory Corruption & Canary Oracles:** Compiles C/C++ targets with `-fsanitize=address` (ASan) and seeds read-only canary tokens (`/tmp/sentinel_canary.txt`) for Python.

## Evaluation Benchmark Results (`evals/run_evals.py`)

| Test Case | Language | Expected Verdict | Actual Verdict |
| :--- | :--- | :--- | :--- |
| Path Traversal + Auto-Patch + Functional Regression | Python | `PATCH_VERIFIED` | `PATCH_VERIFIED` |
| Hallucinated Target Function (AST Pre-Filter) | Python | `HALLUCINATED_TARGET` x `HALLUCINATED_TARGET` x
| Benign / Already-Patched Report (False Positive) | Python | `FALSE_POSITIVE` | `FALSE_POSITIVE` |
| Stack Buffer Overflow (ASan) + Bounds-Checked Patch | C/C++ | `PATCH_VERIFIED` | `PATCH_VERIFIED` |
| **Overall Suite (4/4 Passed)** | Polyglot | — | **4/4 Passed (100.0%)** |

## Quickstart

```bash
# 1. Activate virtual environment and load API key
source .venv/bin/activate
export GEMINI_API_KEY="your_api_key_here"

# 2. Run the polyglot end-to-end evaluation benchmark
PYTHONPATH=backend python evals/run_evals.py

# 3. Start the FastAPI triage server
PYTHONPATH=backend uvicorn app.main:app --host 0.0.0.0 --port 8000
```
