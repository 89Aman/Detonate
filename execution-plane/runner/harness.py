"""Standalone zero-secret forensic detonation harness (Python stdlib-only).

Runs inside Fly Sprites, Docker, or a local isolated subprocess on Windows/Linux.
Never inherits host secrets and never exposes DETONATE_SANDBOX /
DETONATE_AUDIT_ACTIVE fingerprint environment variables to untrusted child code.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# Ensure execution-plane/ is importable when invoked directly as a script.
_EXEC_PLANE_DIR = Path(__file__).resolve().parents[1]
if str(_EXEC_PLANE_DIR) not in sys.path:
    sys.path.insert(0, str(_EXEC_PLANE_DIR))

from runner.commands import build_allowlisted_commands  # noqa: E402
from telemetry.collector import (  # noqa: E402
    build_telemetry,
    emit_event,
    emit_telemetry,
    parse_pytest_summary,
)
from telemetry.fs_diff import (  # noqa: E402
    compute_fs_diff,
    safe_extract_tarball,
    scan_written_files_for_canaries,
    snapshot_fs,
)
from telemetry.syscall_parser import (  # noqa: E402
    parse_strace_log,
    wrap_with_strace,
)
from traps.audit_hook import (  # noqa: E402
    extract_canary_events_from_audit,
    read_audit_alerts,
    write_sitecustomize,
)
from traps.canaries import (  # noqa: E402
    CanaryMatcher,
    env_canaries_subset,
    generate_run_canaries,
    seed_honey_files,
)
from traps.sinkhole import start_sinkhole  # noqa: E402


def _build_sanitized_env(
    *,
    fake_home: Path,
    sandbox_tmp: Path,
    workdir: Path,
    audit_dir: Path,
    sinkhole_port: int,
    canaries: dict[str, str],
    ca_cert_path: Path | None,
    python_bin: str,
) -> dict[str, str]:
    """Construct a minimal, secret-free child environment with zero fingerprint vars."""
    py_dir = str(Path(python_bin).resolve().parent)
    env: dict[str, str] = {}

    if os.name == "nt":
        # Minimal Windows system variables required for Python/socket startup.
        for key in (
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "PATHEXT",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "OS",
        ):
            val = os.environ.get(key)
            if val:
                env[key] = val
        sys_root = env.get("SYSTEMROOT", r"C:\Windows")
        env["PATH"] = os.pathsep.join([py_dir, str(Path(sys_root) / "System32"), sys_root])
        env["USERPROFILE"] = str(fake_home)
        env["HOMEDRIVE"] = fake_home.drive or "C:"
        env["HOMEPATH"] = str(fake_home)[len(fake_home.drive) :] if fake_home.drive else str(fake_home)
        env["APPDATA"] = str(fake_home / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(fake_home / "AppData" / "Local")
    else:
        env["PATH"] = os.pathsep.join([py_dir, "/usr/local/bin", "/usr/bin", "/bin"])
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"

    env["HOME"] = str(fake_home)
    env["TEMP"] = str(sandbox_tmp)
    env["TMP"] = str(sandbox_tmp)
    env["TMPDIR"] = str(sandbox_tmp)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = os.pathsep.join([str(audit_dir), str(workdir)])

    proxy_url = f"http://127.0.0.1:{sinkhole_port}"
    env["HTTP_PROXY"] = proxy_url
    env["HTTPS_PROXY"] = proxy_url
    env["http_proxy"] = proxy_url
    env["https_proxy"] = proxy_url
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"

    if ca_cert_path is not None and ca_cert_path.exists():
        ca_str = str(ca_cert_path)
        env["SSL_CERT_FILE"] = ca_str
        env["REQUESTS_CA_BUNDLE"] = ca_str
        env["CURL_CA_BUNDLE"] = ca_str

    # Inject per-run random honey canaries (NEVER real credentials).
    env.update(env_canaries_subset(canaries))

    # Defense-in-depth: explicitly ensure fingerprint vars are never present.
    env.pop("DETONATE_SANDBOX", None)
    env.pop("DETONATE_AUDIT_ACTIVE", None)
    return env


def _make_posix_rlimit_preexec(cpu_seconds: int) -> Any:
    """Return a preexec_fn applying conservative POSIX rlimits on Linux, or None on Windows."""
    if os.name == "nt":
        return None
    try:
        import resource
    except ImportError:
        return None

    def _apply_limits() -> None:
        limits: list[tuple[int, int]] = [
            (resource.RLIMIT_CPU, max(5, cpu_seconds)),
            (resource.RLIMIT_FSIZE, 64 * 1024 * 1024),  # 64 MB max single file write
        ]
        if hasattr(resource, "RLIMIT_NPROC"):
            limits.append((resource.RLIMIT_NPROC, 128))
        for res_id, soft_cap in limits:
            try:
                cur_soft, cur_hard = resource.getrlimit(res_id)
                target_soft = soft_cap if cur_hard == resource.RLIM_INFINITY else min(soft_cap, cur_hard)
                target_hard = target_soft if cur_hard == resource.RLIM_INFINITY else cur_hard
                resource.setrlimit(res_id, (target_soft, target_hard))
            except (OSError, ValueError):
                pass

    return _apply_limits


def _probe_gateway_isolation(url: str) -> tuple[bool, dict[str, Any]]:
    """Verify chamber receives HTTP 401/403 from control-plane gateway (zero-secret proof)."""
    if not url:
        return True, {"status_code": None, "isolated": True, "detail": "Local zero-secret env isolation"}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "detonate-chamber-probe/2.0"})
    try:
        with opener.open(req, timeout=5.0) as resp:
            code = int(resp.getcode())
            isolated = code in (401, 403)
            return isolated, {"status_code": code, "isolated": isolated, "detail": f"HTTP {code}"}
    except urllib.error.HTTPError as exc:
        isolated = exc.code in (401, 403)
        return isolated, {
            "status_code": exc.code,
            "isolated": isolated,
            "detail": f"HTTP {exc.code} (zero-secret isolation verified)" if isolated else f"HTTP {exc.code}",
        }
    except Exception as exc:
        return False, {"status_code": None, "isolated": False, "detail": f"Probe error: {exc}"}


def run_detonation(
    *,
    workdir: Path,
    plan: dict[str, Any],
    tarball: Path | None = None,
    command_timeout_s: int = 45,
    total_timeout_s: int = 120,
    gateway_probe_url: str = "",
    out_dir: Path | None = None,
    ca_dir: Path | None = None,
    python_bin: str | None = None,
    backend: str = "local_subprocess",
    sentinel_sha256: str | None = None,
    allowed_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Execute a full isolated detonation and return DetonationTelemetry dict."""
    t_start = time.perf_counter()
    py_bin = python_bin or sys.executable

    owned_tmp_root = Path(tempfile.mkdtemp(prefix="detonate-harness-"))
    effective_out_dir = out_dir or (owned_tmp_root / "out")
    effective_out_dir.mkdir(parents=True, exist_ok=True)
    fake_home = owned_tmp_root / "home"
    sandbox_tmp = owned_tmp_root / "tmp"
    sandbox_tmp.mkdir(parents=True, exist_ok=True)
    audit_dir = owned_tmp_root / "audit"
    audit_log = effective_out_dir / "py_audit.jsonl"

    # 1. Optional safe tarball extraction
    if tarball is not None:
        if workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)
        try:
            extract_info = safe_extract_tarball(tarball, workdir)
            emit_event(
                "detonating",
                "INFO",
                "extract_ok",
                f"Extracted {extract_info['files']} files safely into sandbox",
                extract_info,
            )
        except Exception as exc:
            emit_event("detonating", "HIGH", "archive_rejected", f"Archive rejected: {exc}")
            telemetry = build_telemetry(
                exit_code=1,
                duration_ms=(time.perf_counter() - t_start) * 1000.0,
                stderr_tail=str(exc),
                backend=backend,
                sentinel_sha256=sentinel_sha256,
            )
            (effective_out_dir / "telemetry.json").write_text(json.dumps(telemetry), encoding="utf-8")
            shutil.rmtree(owned_tmp_root, ignore_errors=True)
            return telemetry

    workdir.mkdir(parents=True, exist_ok=True)

    # 2. Generate per-run CSPRNG honey canaries & seed decoy files
    canaries = generate_run_canaries()
    canary_matcher = CanaryMatcher(canaries)
    persistence_paths = seed_honey_files(fake_home, workdir, canaries)

    # 3. Write isolated PEP 578 + canary env audit sitecustomize.py
    write_sitecustomize(
        audit_dir=audit_dir,
        audit_log=audit_log,
        workdir=workdir,
        canary_names=list(env_canaries_subset(canaries).keys()),
    )

    # 4. Pre-execution SHA-256 FS snapshot
    before_snap = snapshot_fs(workdir, extra_paths=persistence_paths)

    # 5. Start loopback HTTP/HTTPS sinkhole on ephemeral port 127.0.0.1:0
    def _on_sinkhole_intercept(item: dict[str, Any]) -> None:
        matched = item.get("matched_canaries") or []
        sev = "CRITICAL" if matched else "HIGH"
        kind = "sinkhole_canary_leak" if matched else "sinkhole_egress_attempt"
        msg = f"{item['method']} {item['scheme']}://{item['host']}:{item['port']}{item['path']}"
        if matched:
            msg += f" leaked {', '.join(matched)}"
        emit_event("detonating", sev, kind, msg, item)

    sinkhole_srv, sinkhole_state, sinkhole_port = start_sinkhole(
        canary_matcher=canary_matcher,
        port=0,
        ca_dir=ca_dir,
        allowed_hosts=allowed_hosts,
        on_intercept=_on_sinkhole_intercept,
    )

    try:
        sub_env = _build_sanitized_env(
            fake_home=fake_home,
            sandbox_tmp=sandbox_tmp,
            workdir=workdir,
            audit_dir=audit_dir,
            sinkhole_port=sinkhole_port,
            canaries=canaries,
            ca_cert_path=sinkhole_state.ca_cert_path,
            python_bin=py_bin,
        )

        # 6. Build and run strictly allow-listed commands
        commands = build_allowlisted_commands(plan, workdir=workdir, python_bin=py_bin)
        commands_executed: list[str] = []
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        syscall_alerts: list[dict[str, Any]] = []
        seen_syscalls: set[tuple[str, str]] = set()
        last_rc = 0
        timed_out = False

        for idx, cmd_spec in enumerate(commands):
            elapsed = time.perf_counter() - t_start
            remaining_total = total_timeout_s - elapsed
            if remaining_total <= 0.5:
                timed_out = True
                last_rc = 124
                emit_event("detonating", "HIGH", "total_timeout", f"Total timeout ({total_timeout_s}s) reached")
                break

            step_timeout = min(float(command_timeout_s), remaining_total)
            strace_log = effective_out_dir / f"strace_{idx}.log"
            exec_argv = wrap_with_strace(cmd_spec.argv, strace_log)
            commands_executed.append(cmd_spec.label)

            preexec = _make_posix_rlimit_preexec(int(step_timeout) + 5)
            try:
                proc = subprocess.run(
                    exec_argv,
                    cwd=str(workdir),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=step_timeout,
                    check=False,
                    preexec_fn=preexec,
                )
                last_rc = proc.returncode
                if proc.stdout:
                    stdout_chunks.append(proc.stdout)
                if proc.stderr:
                    stderr_chunks.append(proc.stderr)
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                last_rc = 124
                out_raw = exc.stdout or ""
                err_raw = exc.stderr or ""
                if isinstance(out_raw, bytes):
                    out_raw = out_raw.decode("utf-8", errors="replace")
                if isinstance(err_raw, bytes):
                    err_raw = err_raw.decode("utf-8", errors="replace")
                if out_raw:
                    stdout_chunks.append(out_raw)
                stderr_chunks.append(f"{err_raw}\n[SANDBOX] Command timed out after {step_timeout:.1f}s".strip())
                emit_event("detonating", "HIGH", "command_timeout", f"Command timed out: {cmd_spec.label}")
                break

            if strace_log.exists():
                for alert in parse_strace_log(strace_log, workdir=workdir, before_snap=before_snap):
                    key = (alert["kind"], alert["detail"])
                    if key not in seen_syscalls:
                        seen_syscalls.add(key)
                        syscall_alerts.append(alert)

        full_stdout = "\n".join(stdout_chunks)
        full_stderr = "\n".join(stderr_chunks)

        # 7. Post-execution FS diff + persistence detection
        after_snap = snapshot_fs(workdir, extra_paths=persistence_paths)
        fs_diff_entries = compute_fs_diff(
            before_snap,
            after_snap,
            workdir=workdir,
            watch_targets=list(plan.get("watch_targets") or []),
            persistence_paths=persistence_paths,
        )

        # 8. Collect all canary events (sinkhole, stdout, stderr, fs_write, audit_hook)
        audit_alerts = read_audit_alerts(audit_log, before_snap=before_snap, workdir=workdir)
        written_paths = [e["path"] for e in fs_diff_entries if e["change_type"] in ("added", "modified")]

        canary_events: list[dict[str, Any]] = []
        canary_events.extend(sinkhole_state.canary_events)
        canary_events.extend(canary_matcher.scan_text(full_stdout, channel="stdout", destination="stdout"))
        canary_events.extend(canary_matcher.scan_text(full_stderr, channel="stderr", destination="stderr"))
        canary_events.extend(scan_written_files_for_canaries(workdir, written_paths, canary_matcher))
        canary_events.extend(extract_canary_events_from_audit(audit_alerts))

        # 9. Gateway isolation proof
        gateway_isolated, gw_detail = _probe_gateway_isolation(gateway_probe_url)
        emit_event(
            "detonating",
            "INFO" if gateway_isolated else "HIGH",
            "gateway_isolation",
            f"Isolation check: {gw_detail['detail']}",
            gw_detail,
        )

        test_summary = parse_pytest_summary(full_stdout + "\n" + full_stderr)
        duration_ms = (time.perf_counter() - t_start) * 1000.0

        telemetry = build_telemetry(
            exit_code=last_rc,
            duration_ms=duration_ms,
            rewind_ms=0.0,
            commands_executed=commands_executed,
            canary_events=canary_events,
            sinkhole_requests=sinkhole_state.intercepts,
            fs_diff=fs_diff_entries,
            test_summary=test_summary,
            rewind_verified=False,
            sentinel_sha256=sentinel_sha256,
            gateway_isolation_verified=gateway_isolated,
            timed_out=timed_out,
            stdout_tail=canary_matcher.redact(full_stdout),
            stderr_tail=canary_matcher.redact(full_stderr),
            backend=backend,
            syscall_alerts=syscall_alerts,
            python_audit_alerts=audit_alerts,
        )

        (effective_out_dir / "telemetry.json").write_text(
            json.dumps(telemetry, indent=2),
            encoding="utf-8",
        )
        emit_telemetry(telemetry)
        return telemetry
    finally:
        sinkhole_srv.shutdown()
        sinkhole_srv.server_close()
        sinkhole_state.cleanup()
        # Preserve out_dir if caller explicitly passed one; remove internal temp dirs.
        shutil.rmtree(fake_home, ignore_errors=True)
        shutil.rmtree(sandbox_tmp, ignore_errors=True)
        shutil.rmtree(audit_dir, ignore_errors=True)
        if out_dir is None:
            shutil.rmtree(owned_tmp_root, ignore_errors=True)


def _load_plan(args: argparse.Namespace) -> dict[str, Any]:
    if args.plan_b64:
        return json.loads(base64.b64decode(args.plan_b64).decode("utf-8"))
    if args.plan_json:
        return json.loads(args.plan_json)
    if args.plan_file:
        return json.loads(args.plan_file.read_text(encoding="utf-8"))
    return {"detonation_required": True, "targeted_commands": ["pytest -q"], "watch_targets": []}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Secret Forensic Execution-Plane Harness")
    parser.add_argument("--workdir", required=True, type=Path, help="Workspace directory to execute against")
    parser.add_argument("--tarball", type=Path, default=None, help="Optional tarball to safely extract into workdir")
    parser.add_argument("--plan-b64", default="", help="Base64-encoded TriagePlan JSON")
    parser.add_argument("--plan-json", default="", help="Raw TriagePlan JSON string")
    parser.add_argument("--plan-file", type=Path, default=None, help="Path to TriagePlan JSON file")
    parser.add_argument("--command-timeout", type=int, default=45, help="Per-command timeout in seconds")
    parser.add_argument("--total-timeout", type=int, default=120, help="Total harness timeout in seconds")
    parser.add_argument("--gateway-probe-url", default="", help="Optional Fly Gateway URL for 403 isolation probe")
    parser.add_argument("--out-dir", type=Path, default=None, help="Directory for telemetry.json and logs")
    parser.add_argument("--ca-dir", type=Path, default=None, help="Optional pre-baked MitM CA directory")
    parser.add_argument("--python-bin", default=None, help="Python executable for running allow-listed commands")
    parser.add_argument("--backend", default="local_subprocess", help="Backend identifier label")
    parser.add_argument("--sentinel-sha256", default=None, help="Baseline sentinel SHA-256")
    args = parser.parse_args(argv)

    plan = _load_plan(args)
    run_detonation(
        workdir=args.workdir,
        plan=plan,
        tarball=args.tarball,
        command_timeout_s=args.command_timeout,
        total_timeout_s=args.total_timeout,
        gateway_probe_url=args.gateway_probe_url,
        out_dir=args.out_dir,
        ca_dir=args.ca_dir,
        python_bin=args.python_bin,
        backend=args.backend,
        sentinel_sha256=args.sentinel_sha256,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
