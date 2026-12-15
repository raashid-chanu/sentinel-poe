# Sentinel-PoE

**Automated Bug-Bounty Triage, Differential Sandbox Verifier & Autonomous Patcher**

Sentinel-PoE is a security engineering pipeline that turns unstructured vulnerability reports into verified Proof-of-Concept (PoC) executions, filters out false positives and LLM target hallucinations, and synthesizes and verifies security patches inside ephemeral, hardened Docker sandboxes.

## Architecture

```text
Unstructured Bug Report (Markdown)
        |
        v
[1] Gemini Structured Normalizer (Pydantic Schema + Model Fallback)
        |
        v
[2] Tree-sitter AST Pre-Filter --(Missing Symbol)--> HALLUCINATEDTARGET
        |
        v
[3] Differential Sandbox Execution (Isolated Ephemeral Containers)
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

Every untrusted PoC executes inside an ephemeral `python:3.11-slim` container configured with strict kernel and runtime isolation:
- **Network Isolation:** `network_mode="none"` (zero external exfiltration or C2 traffic).
- **Filesystem Immutability:** `read_only=True` root filesystem with read-only `/workspace` bind mount and a size-capped `tmpfs` (`/tmp`, `16MB`).
- **Privilege Dropping:** `cap_drop=["ALL"]` and `security_opt=["no-new-privileges"]`.
- **Resource Quotas:** `256MB` memory/swap hard limit, `0.5` vCPU cap (`nano_cpus=500_000_000`), `64` zID ceiling against fork bombs, and strict execution timeouts (`SIGKILL`).
- **Canary Token Detection:** Seeded read-only canary (`/tmp/sentinel_canary.txt`) detects unauthorized file reads without exposing host secrets.

## Evaluation Benchmark i]ÍÕ±ÑÌ€¡•Ù…±Ì½ÉÕ¹}•Ù…±Ì¹Áå€¤()ğQ•ÍĞ…Í”ğáÁ•Ñ•Y•É‘¥ĞğÑÕ…°Y•É‘¥Ğğ¹µÑ¼µ¹1…Ñ•¹äğ)ğ€è´´´ğ€è´´´ğ€è´´´ğ€è´´´ğ)ğA…Ñ QÉ…Ù•ÉÍ…°€¬ÕÑ¼µA…Ñ €¬Õ¹Ñ¥½¹…°I•É•ÍÍ¥½¸ğAQ!}YI%%€ğAQ!}YI%%€ğ€ÄÔ°ÈĞà¸ÜµÍ€ğ)ğ!…±±Õ¥¹…Ñ•Q…É•ĞÕ¹Ñ¥½¸€¡MPAÉ”µ¥±Ñ•È¤ğ!11U%9Q}QIQ€à!11U%9Q}QIQ€à€Ì°àÈÌ¸ÜµÍ€ğ)ğ	•¹¥¸€¼±É•…‘äµA…Ñ¡•I•Á½ÉĞ€¡…±Í”A½Í¥Ñ¥Ù”¤ğ1M}A=M%Q%Y€ğ1M}A=M%Q%Y€ğ€ÄÀ°ÄÄÌ¸äµÍ€ğ)ğ€¨©=Ù•É…±°MÕ¥Ñ”€ Ì¼ÌA…ÍÍ•¤¨¨ğƒŠPğ€¨©ÁÁÉ½à¸€Ì¼ÌA…ÍÍ•¨¨ğ€¨©Ùœè€ä°ÜÈà¸àµÍ€¨¨ğ(