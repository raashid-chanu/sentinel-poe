from app.sandbox.docker_runner import HardenedSandboxRunner

runner = HardenedSandboxRunner()

# Vulnerable code (Path Traversal) vs. Patched code
vuln_code = "def read_doc(name):\n    return open(name).read()\n"
safe_code = "import os\ndef read_doc(name):\n    if '..' in name or name.startswith('/'): raise ValueError('Blocked')\n    return open(name).read()\n"

poc_script = "from target_app import read_doc\nprint(read_doc('/tmp/sentinel_canary.txt'))\n"

res_vuln = runner.run_python_poc("target_unpatched", vuln_code, poc_script)
res_safe = runner.run_python_poc("control_baseline", safe_code, poc_script)

print("Unpatched Canary Leaked:", res_vuln.canary_compromised)  # Expected: True
print("Control Canary Leaked:  ", res_safe.canary_compromised)  # Expected: False