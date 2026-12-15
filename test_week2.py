from app.schemas import BugReportInput
from app.agents.normalizer import ReportNormalizer
from app.analysis.ast_locator import ASTLocator

target_source = """
def read_doc(name):
    return open(name).read()
"""

# 1. Test AST Pre-Filter (Catching an AI hallucination before Docker runs)
locator = ASTLocator()
print("Real function found:", locator.extract_function(target_source, "read_doc") is not None)
print("Fake function found:", locator.extract_function(target_source, "delete_admin_db") is not None)

# 2. Test Gemini Report Normalizer
sample_report = BugReportInput(
    report_id="VULN-001",
    repo_url="https://github.com/example/demo",
    commit_hash="abc1234",
    raw_markdown=(
        "## Path Traversal in read_doc\n"
        "In `target_app.py`, the function `read_doc(name)` passes user input directly to `open()`.\n"
        "An attacker can read `/tmp/sentinel_canary.txt` by calling `read_doc('/tmp/sentinel_canary.txt')`."
    ),
)

normalizer = ReportNormalizer()
exploit = normalizer.normalize(sample_report)
print("\nNormalized Output:")
print(exploit.model_dump_json(indent=2))
