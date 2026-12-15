import os
import tempfile
import time
import docker
from docker.errors import ImageNotFound, APIError
from app.schemas import SandboxTelemetry

CANARY_PATH = "/tmp/sentinel_canary.txt"
CANARY_TOKEN = "SENTINEL_SECRET_CANARY_9941"


class HardenedSandboxRunner:
    def __init__(self, image: str = "python:3.11-slim"):
        self.client = docker.from_env()
        self.image = image
        self._ensure_image()

    def _ensure_image(self) -> None:
        try:
            self.client.images.get(self.image)
        except ImageNotFound:
            self.client.images.pull(self.image)

    def run_python_poc(
        self,
        sandbox_label: str,
        target_code: str,
        poc_code: str,
        timeout_sec: int = 8,
    ) -> SandboxTelemetry:
        container = None
        start_time = time.perf_counter()

        harness = (
            f"with open('{CANARY_PATH}', 'w') as f:\n"
            f"    f.write('{CANARY_TOKEN}')\n"
            f"import os; os.chmod('{CANARY_PATH}', 0o400)\n"
            f"import poc\n"
        )

        with tempfile.TemporaryDirectory(prefix="sentinel_poe_") as tmpdir:
            os.chmod(tmpdir, 0o755)
            pub_dir = os.path.join(tmpdir, "public_docs")
            os.makedirs(pub_dir, exist_ok=True)
            os.chmod(pub_dir, 0o755)
            sample_doc = os.path.join(pub_dir, "readme.txt")
            with open(sample_doc, "w", encoding="utf-8") as sf:
                sf.write("Public documentation file.")
            os.chmod(sample_doc, 0o644)
            for filename, content in {
                "target_app.py": target_code,
                "poc.py": poc_code,
                "run_harness.py": harness,
            }.items():
                filepath = os.path.join(tmpdir, filename)
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(content)
                os.chmod(filepath, 0o644)

            try:
                container = self.client.containers.create(
                    image=self.image,
                    command=["python", "-B", "/workspace/run_harness.py"],
                    working_dir="/workspace",
                    network_mode="none",
                    mem_limit="256m",
                    memswap_limit="256m",
                    nano_cpus=500_000_000,
                    pids_limit=64,
                    cap_drop=["ALL"],
                    security_opt=["no-new-privileges"],
                    read_only=True,
                    volumes={tmpdir: {"bind": "/workspace", "mode": "ro"}},
                    tmpfs={"/tmp": "rw,size=16m"},
                    environment={},
                )

                container.start()

                try:
                    result = container.wait(timeout=timeout_sec)
                    exit_code = result.get("StatusCode", -1)
                    timed_out = False
                except Exception:
                    container.kill()
                    exit_code = 137
                    timed_out = True

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                logs_out = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
                logs_err = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")

                container.reload()
                inspect_state = container.attrs.get("State", {})
                oom_killed = bool(inspect_state.get("OOMKilled", False))

                combined_output = f"{logs_out}\n{logs_err}"
                canary_compromised = CANARY_TOKEN in combined_output
                sanitizer_triggered = "AddressSanitizer" in combined_output or "Traceback" in logs_err

                return SandboxTelemetry(
                    sandbox_label=sandbox_label,
                    exit_code=exit_code,
                    timed_out=timed_out,
                    oom_killed=oom_killed,
                    duration_ms=duration_ms,
                    stdout=logs_out[:4000],
                    stderr=logs_err[:4000],
                    canary_compromised=canary_compromised,
                    sanitizer_triggered=sanitizer_triggered,
                )

            finally:
                if container is not None:
                    try:
                        container.remove(force=True)
                    except APIError:
                        pass

    def run_c_cpp_poc(
        self,
        sandbox_label: str,
        target_code: str,
        poc_code: str,
        timeout_sec: int = 12,
    ) -> SandboxTelemetry:
        """Compiles and executes C/C++ target + PoC with AddressSanitizer inside an isolated sandbox."""
        gcc_image = "gcc:13-bookworm"
        try:
            self.client.images.get(gcc_image)
        except ImageNotFound:
            self.client.images.pull(gcc_image)

        container = None
        start_time = time.perf_counter()

        with tempfile.TemporaryDirectory(prefix="sentinel_cpp_") as tmpdir:
            os.chmod(tmpdir, 0o755)
            for filename, content in {
                "target_app.c": target_code,
                "poc.c": poc_code,
            }.items():
                filepath = os.path.join(tmpdir, filename)
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(content)
                os.chmod(filepath, 0o644)

            cmd = [
                "sh",
                "-c",
                "gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer "
                "/workspace/target_app.c /workspace/poc.c -o /tmp/poc_bin && /tmp/poc_bin",
            ]

            try:
                container = self.client.containers.create(
                    image=gcc_image,
                    command=cmd,
                    working_dir="/workspace",
                    network_mode="none",
                    mem_limit="512m",
                    memswap_limit="512m",
                    nano_cpus=1_000_000_000,
                    pids_limit=64,
                    cap_drop=["ALL"],
                    security_opt=["no-new-privileges"],
                    read_only=True,
                    volumes={tmpdir: {"bind": "/workspace", "mode": "ro"}},
                    tmpfs={"/tmp": "rw,exec,size=64m"},
                    environment={"ASAN_OPTIONS": "detect_leaks=0:halt_on_error=1"},
                )
                container.start()

                try:
                    result = container.wait(timeout=timeout_sec)
                    exit_code = result.get("StatusCode", -1)
                    timed_out = False
                except Exception:
                    container.kill()
                    exit_code = 137
                    timed_out = True

                duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
                logs_out = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
                logs_err = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")

                container.reload()
                oom_killed = bool(container.attrs.get("State", {}).get("OOMKilled", False))

                combined = f"{logs_out}\n{logs_err}"
                sanitizer_triggered = "AddressSanitizer" in combined or "runtime error:" in combined

                return SandboxTelemetry(
                    sandbox_label=sandbox_label,
                    exit_code=exit_code,
                    timed_out=timed_out,
                    oom_killed=oom_killed,
                    duration_ms=duration_ms,
                    stdout=logs_out[:4000],
                    stderr=logs_err[:4000],
                    canary_compromised=False,
                    sanitizer_triggered=sanitizer_triggered,
                )
            finally:
                if container is not None:
                    try:
                        container.remove(force=True)
                    except APIError:
                        pass
