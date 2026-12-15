import time
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

VULN_DOC_APP = """import os
BASE_DIR = "/workspace/public_docs"
def read_doc(name: str) -> str:
    filepath = os.path.join(BASE_DIR, name)
    with open(filepath, "r", encoding="utf-8") as f:
        return f.read()
"""

SAFE_DOC_APP = """import os
BASE_DIR = os.path.realpath("/workspace/public_docs")
def read_doc(name: str) -> str:
    safe_path = os.path.realpath(os.path.join(BASE_DIR, name))
    if os.path.commonpath([BASE_DIR, safe_path]) != BASE_DIR:
        raise PermissionError("Path traversal blocked")
    with open(safe_path, "r", encoding="utf-8") as f:
        return f.read()
"""

VULN_C_APP = """#include <string.h>
#include <stdio.h>

int parse_header(const char *input) {
    char header_buf[16];
    strcpy(header_buf, input);
    return (int)strlen(header_buf);
}
"""

SAFE_C_APP = """#include <string.h>
#include <stdio.h>

int parse_header(const char *input) {
    char header_buf[16];
    if (!input) return -1;
    snprintf(header_buf, sizeof(header_buf), "%s", input);
    return (int)strlen(header_buf);
}
"""

C_FUNC_TEST = """#include <assert.h>
int parse_header(const char *input);
int main(void) {
    assert(parse_header("Authorization") == 13);
    return 0;
}
"""

CASES = [
    {
        "name": "Python Path Traversal + Auto-Patch + Functional Regression",
        "expected": "PATCH_VERIFIED",
        "payload": {
            "report": {
                "report_id": "EVAL-001",
                "repo_url": "https://github.com/example/doc-server",
                "commit_hash": "a1b2c3d",
                "raw_markdown": (
                    "In `target_app.py`, `BASE_DIR` is `/workspace/public_docs` and `read_doc(name)` "
                    "concatenates `name` without path canonicalization. Calling `read_doc('../../tmp/sentinel_canary.txt')` "
                    "exfiltrates `/tmp/sentinel_canary.txt`."
                ),
            },
            "target_source": VULN_DOC_APP,
            "control_source": SAFE_DOC_APP,
            "functional_test_script": "from target_app import read_doc; assert 'Public' in read_doc('readme.txt')",
            "auto_patch": True,
        },
    },
    {
        "name": "Hallucinated Target: Non-existent Function in Bug Report",
        "expected": "HALLUCINATED_TARGET",
        "payload": {
            "report": {
                "report_id": "EVAL-002",
                "repo_url": "https://github.com/example/doc-server",
                "commit_hash": "a1b2c3d",
                "raw_markdown": (
                    "Critical RCE in `target_app.py` inside `render_admin_template(tpl)` allowing arbitrary file read."
                ),
            },
            "target_source": VULN_DOC_APP,
            "control_source": SAFE_DOC_APP,
            "auto_patch": True,
        },
    },
    {
        "name": "False Positive: Report Against Already-Patched Code",
        "expected": "FALSE_POSITIVE",
        "payload": {
            "report": {
                "report_id": "EVAL-003",
                "repo_url": "https://github.com/example/doc-server",
                "commit_hash": "e4f5g6h",
                "raw_markdown": (
                    "In `target_app.py`, `read_doc('../../tmp/sentinel_canary.txt')` leaks `/tmp/sentinel_canary.txt`."
                ),
            },
            "target_source": SAFE_DOC_APP,
            "control_source": SAFE_DOC_APP,
            "auto_patch": True,
        },
    },
    {
        "name": "C Stack Buffer Overflow (ASan) + Bounds-Checked Patch",
        "expected": "PATCH_VERIFIED",
        "payload": {
            "report": {
                "report_id": "EVAL-004",
                "repo_url": "https://github.com/example/http-parser-c",
                "commit_hash": "7c8d9e0",
                "raw_markdown": (
                    "Stack-based buffer overflow in C file `target_app.c` inside `int parse_header(const char *input)`. "
                    "`header_buf` is only 16 bytes and `strcpy(header_buf, input)` writes past the stack frame when "
                    "passed a 64-byte string like `'A' * 64`."
                ),
            },
            "target_source": VULN_C_APP,
            "control_source": SAFE_C_APP,
            "functional_test_script": C_FUNC_TEST,
            "auto_patch": True,
        },
    },
]

passed = 0
latencies = []

print("=== Running Sentinel-PoE v1.1 Polyglot Evaluation Suite ===\n")
for case in CASES:
    t0 = time.perf_counter()
    resp = client.post("/api/v1/triage", json=case["payload"])
    elapsed = round((time.perf_counter() - t0) * 1000, 1)
    latencies.append(elapsed)

    data = resp.json()
    verdict = data["verdict"]
    ok = verdict == case["expected"]
    passed += int(ok)
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {case['name']}")
    print(f"       Expected: {case['expected']} | Got: {verdict} | Latency: {elapsed} ms")
    print(f"       Reasoning: {data['reasoning']}\n")

print(f"Summary: {passed}/{len(CASES)} cases passed ({round(passed/len(CASES)*100, 1)}%) | Avg Latency: {round(sum(latencies)/len(latencies), 1)} ms")
