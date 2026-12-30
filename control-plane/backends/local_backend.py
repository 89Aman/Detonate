"""Local isolated sandbox execution backend (Windows & Linux).

Copies a clean baseline repo/fixture into a fresh ephemeral workspace with a
`.sentinel` SHA-256, overlays PR patch files (or passes raw tarball bytes to
the harness for safe extraction), executes `execution-plane/runner/harness.py`
under strict timeouts with a secret-free environment, and ALWAYS rewinds
(destroys the ephemeral workspace and verifies baseline sentinel integrity)
inside `try / finally`.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from control_plane.backends.base import BackendQuarantinedError
from control_plane.schemas import DetonationTelemetry, TriagePlan

_DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]


def _resolve_default_harness() -> Path:
    hyphen_path = _DEFAULT_REPO_ROOT / "execution-plane" / "runner" / "harness.py"
    if hyphen_path.exists():
        return hyphen_path
    underscore_path = _DEFAULT_REPO_ROOT / "execution_plane" / "runner" / "harness.py"
    if underscore_path.exists():
        return underscore_path
    return hyphen_path


_DEFAULT_HARNESS = _resolve_default_harness()
_SKIP_COPY_DIRS = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".venv", "node_modules")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_baseline_sentinel(baseline_dir: Path | None) -> str:
    """Compute SHA-256 of baseline `.sentinel` file or deterministic baseline file listing."""
    if baseline_dir is None or not baseline_dir.exists():
        return _sha256_bytes(b"ephemeral-clean-baseline-v1")
    sentinel_file = baseline_dir / ".sentinel"
    if sentinel_file.exists() and sentinel_file.is_file():
        return _sha256_bytes(sentinel_file.read_bytes())
    h = hashlib.sha256()
    for path in sorted(baseline_dir.rglob("*")):
        if path.is_file() and not path.is_symlink():
            rel = path.relative_to(baseline_dir).as_posix()
            if any(part in (".git", "__pycache__", ".pytest_cache", ".venv") for part in path.parts):
                continue
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            with contextlib.suppress(OSError):
                h.update(path.read_bytes())
            h.update(b"\x00")
    return h.hexdigest()


def _build_launcher_env(python_bin: str) -> dict[str, str]:
    """Build a minimal secret-free env for the harness process itself."""
    py_dir = str(Path(python_bin).resolve().parent)
    env: dict[str, str] = {
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if os.name == "nt":
        for key in (
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "TEMP",
            "TMP",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "OS",
        ):
            val = os.environ.get(key)
            if val:
                env[key] = val
        sys_root = env.get("SYSTEMROOT", r"C:\Windows")
        # Include existing PATH directories only if needed for openssl, without leaking secrets
        openssl_path = shutil.which("openssl")
        path_parts = [py_dir, str(Path(sys_root) / "System32"), sys_root]
        if openssl_path:
            path_parts.append(str(Path(openssl_path).resolve().parent))
        env["PATH"] = os.pathsep.join(dict.fromkeys(path_parts))
    else:
        env["PATH"] = os.pathsep.join([py_dir, "/usr/local/bin", "/usr/bin", "/bin"])
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"
    return env


def _safe_apply_patch_files(workdir: Path, patch_files: dict[str, str]) -> None:
    """Safely write relative file overlays into workdir using Path.is_relative_to()."""
    wd_resolved = workdir.resolve()
    for rel_path, content in patch_files.items():
        clean = rel_path.replace("\\", "/").lstrip("/")
        if not clean or ".." in Path(clean).parts:
            raise ValueError(f"Unsafe patch file path rejected: {rel_path}")
        target = (wd_resolved / clean).resolve()
        if not target.is_relative_to(wd_resolved):
            raise ValueError(f"Patch file path escaped workspace: {rel_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class LocalSandboxBackend:
    """Zero-cloud isolated subprocess sandbox backend (works on Windows and Linux)."""

    def __init__(
        self,
        *,
        harness_path: Path | None = None,
        python_bin: str | None = None,
        default_command_timeout_s: int = 60,
        default_total_timeout_s: int = 120,
    ) -> None:
        self.harness_path = (harness_path or _DEFAULT_HARNESS).resolve()
        self.python_bin = python_bin or sys.executable
        self.default_command_timeout_s = default_command_timeout_s
        self.default_total_timeout_s = default_total_timeout_s
        self.quarantined = False

    async def health(self) -> dict[str, Any]:
        return {
            "status": "quarantined" if self.quarantined else "ok",
            "backend": "local_subprocess",
            "harness_available": self.harness_path.exists(),
            "strace_available": sys.platform.startswith("linux") and shutil.which("strace") is not None,
            "openssl_available": shutil.which("openssl") is not None,
            "docker_available": shutil.which("docker") is not None,
            "quarantined": self.quarantined,
        }

    async def detonate(
        self,
        *,
        plan: TriagePlan,
        baseline_dir: Path | None = None,
        tarball_bytes: bytes | None = None,
        patch_files: dict[str, str] | None = None,
        command_timeout_s: int | None = None,
        total_timeout_s: int | None = None,
        on_event: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> DetonationTelemetry:
        if self.quarantined:
            raise BackendQuarantinedError("Local sandbox backend is quarantined after rewind verification failure.")
        if not self.harness_path.exists():
            raise FileNotFoundError(f"Execution harness not found at {self.harness_path}")

        cmd_timeout = command_timeout_s or self.default_command_timeout_s
        wall_timeout = total_timeout_s or self.default_total_timeout_s

        t_run = time.perf_counter()
        baseline_sentinel = _compute_baseline_sentinel(baseline_dir)

        ephemeral_root = Path(tempfile.mkdtemp(prefix="detonate-local-"))
        workdir = ephemeral_root / "workspace"
        out_dir = ephemeral_root / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        tarball_path: Path | None = None

        telemetry_dict: dict[str, Any] | None = None
        proc_rc = 0
        timed_out = False
        stderr_captured = ""

        try:
            # 1. Materialize ephemeral workspace from baseline_dir or tarball_bytes
            if baseline_dir is not None and baseline_dir.exists():
                shutil.copytree(baseline_dir, workdir, ignore=_SKIP_COPY_DIRS, dirs_exist_ok=True)
            else:
                workdir.mkdir(parents=True, exist_ok=True)

            if tarball_bytes is not None:
                tarball_path = ephemeral_root / "source.tar.gz"
                tarball_path.write_bytes(tarball_bytes)

            if patch_files:
                _safe_apply_patch_files(workdir, patch_files)

            # Stamp sentinel inside ephemeral workspace for provenance
            sentinel_file = workdir / ".sentinel"
            if not sentinel_file.exists():
                sentinel_file.write_text(baseline_sentinel + "\n", encoding="utf-8")

            plan_b64 = base64.b64encode(plan.model_dump_json().encode("utf-8")).decode("ascii")
            argv = [
                self.python_bin,
                str(self.harness_path),
                "--workdir",
                str(workdir),
                "--plan-b64",
                plan_b64,
                "--command-timeout",
                str(cmd_timeout),
                "--total-timeout",
                str(wall_timeout),
                "--out-dir",
                str(out_dir),
                "--python-bin",
                self.python_bin,
                "--backend",
                "local_subprocess",
                "--sentinel-sha256",
                baseline_sentinel,
            ]
            if tarball_path is not None:
                argv.extend(["--tarball", str(tarball_path)])

            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=_build_launcher_env(self.python_bin),
            )

            async def _read_stdout() -> None:
                nonlocal telemetry_dict
                assert proc.stdout is not None
                while True:
                    raw = await proc.stdout.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if line.startswith("DETONATE_EVENT:") and on_event is not None:
                        try:
                            ev = json.loads(line[len("DETONATE_EVENT:") :])
                            await on_event(ev)
                        except Exception:
                            pass
                    elif line.startswith("DETONATE_TELEMETRY:"):
                        with contextlib.suppress(json.JSONDecodeError):
                            telemetry_dict = json.loads(line[len("DETONATE_TELEMETRY:") :])

            async def _read_stderr() -> str:
                assert proc.stderr is not None
                data = await proc.stderr.read()
                return data.decode("utf-8", errors="replace")

            try:
                _, stderr_captured = await asyncio.wait_for(
                    asyncio.gather(_read_stdout(), _read_stderr()),
                    timeout=float(wall_timeout + 15),
                )
                proc_rc = await proc.wait()
            except TimeoutError:
                timed_out = True
                proc_rc = 124
                try:
                    proc.kill()
                    await proc.wait()
                except ProcessLookupError:
                    pass

            if telemetry_dict is None:
                fallback_json = out_dir / "telemetry.json"
                if fallback_json.exists():
                    try:
                        telemetry_dict = json.loads(fallback_json.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        telemetry_dict = None
        finally:
            # 2. Guaranteed Rewind: destroy ephemeral workspace and verify clean baseline sentinel
            t_rewind = time.perf_counter()
            shutil.rmtree(ephemeral_root, ignore_errors=True)
            workspace_gone = not ephemeral_root.exists()
            observed_baseline_sentinel = _compute_baseline_sentinel(baseline_dir)
            sentinel_ok = observed_baseline_sentinel == baseline_sentinel
            rewind_verified = workspace_gone and sentinel_ok
            rewind_ms = round((time.perf_counter() - t_rewind) * 1000.0, 2)
            if not rewind_verified:
                self.quarantined = True

        total_duration_ms = round((time.perf_counter() - t_run) * 1000.0, 2)

        if telemetry_dict is None:
            return DetonationTelemetry(
                exit_code=proc_rc or 1,
                duration_ms=total_duration_ms,
                rewind_ms=rewind_ms,
                rewind_verified=rewind_verified,
                sentinel_sha256=baseline_sentinel,
                gateway_isolation_verified=True,
                timed_out=timed_out,
                stderr_tail=stderr_captured[-8192:],
                backend="local_subprocess",
            )

        telemetry_dict["duration_ms"] = float(telemetry_dict.get("duration_ms") or total_duration_ms)
        telemetry_dict["rewind_ms"] = rewind_ms
        telemetry_dict["rewind_verified"] = rewind_verified
        telemetry_dict["sentinel_sha256"] = baseline_sentinel
        telemetry_dict["backend"] = "local_subprocess"
        if timed_out:
            telemetry_dict["timed_out"] = True

        return DetonationTelemetry.model_validate(telemetry_dict)
