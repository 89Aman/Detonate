"""Narrow strace wrapper and parser (Linux) with clean Windows degradation.

Stdlib-only. Traces only execve, connect, unlink, and unlinkat on Linux when
strace is installed, and degrades cleanly to a no-op on Windows/macOS.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

SUSPICIOUS_EXEC_BINS = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "socat",
    "ssh", "scp", "sftp", "bash", "sh", "dash", "chmod", "dd", "perl", "ruby",
})
SAFE_EXEC_ALLOW_PREFIXES = (
    "/usr/bin/env",
    "/usr/bin/python",
    "/usr/local/bin/python",
    "/usr/local/bin/uv",
    "/root/.local/bin/uv",
)
IGNORE_UNLINK_PREFIXES = ("/tmp/", "/var/tmp/")
IGNORE_UNLINK_SUBSTRS = (
    "/__pycache__/",
    "/.pytest_cache/",
    ".pyc",
    ".pyo",
    ".egg-info",
    ".dist-info",
)

_EXECVE_RE = re.compile(r'execve\("([^"]+)"')
_CONNECT4_RE = re.compile(
    r'connect\(\d+,\s*\{sa_family=AF_INET,\s*sin_port=htons\((\d+)\),\s*sin_addr=inet_addr\("([^"]+)"\)'
)
_CONNECT6_RE = re.compile(
    r'connect\(\d+,\s*\{sa_family=AF_INET6,\s*sin_port=htons\((\d+)\),\s*sin_addr=inet_pton\(AF_INET6,\s*"([^"]+)"\)'
)
_UNLINK_RE = re.compile(r'(?:unlink|unlinkat)\([^"]*"([^"]+)"')


def is_strace_available() -> bool:
    """Return True only on Linux when strace is on PATH."""
    return sys.platform.startswith("linux") and shutil.which("strace") is not None


def wrap_with_strace(cmd: list[str], strace_log: Path) -> list[str]:
    """Wrap command with narrow strace on Linux; return cmd unchanged elsewhere."""
    if not is_strace_available():
        return list(cmd)
    return [
        "strace",
        "-f",
        "-qq",
        "-s",
        "256",
        "-e",
        "trace=execve,connect,unlink,unlinkat",
        "-o",
        str(strace_log),
        "--",
        *cmd,
    ]


def _path_in_before_snap(
    path_str: str,
    before_snap: dict[str, str],
    workdir_resolved: Path,
) -> bool:
    try:
        p = Path(path_str).resolve()
        if p.is_relative_to(workdir_resolved):
            rel = p.relative_to(workdir_resolved).as_posix()
            if rel in before_snap:
                return True
            prefix = rel + "/"
            return any(k.startswith(prefix) for k in before_snap)
    except (OSError, ValueError):
        pass
    norm = path_str.replace("\\", "/").rstrip("/")
    return norm in before_snap


def parse_strace_log(
    log_source: str | Iterable[str] | Path,
    *,
    workdir: Path,
    allowed_ips: set[str] | None = None,
    before_snap: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Parse narrow strace output into structured syscall alerts."""
    if isinstance(log_source, Path):
        if not log_source.exists():
            return []
        lines: Iterable[str] = log_source.read_text(encoding="utf-8", errors="replace").splitlines()
    elif isinstance(log_source, str):
        lines = log_source.splitlines()
    else:
        lines = log_source

    allowed = allowed_ips or {"127.0.0.1", "::1", "0.0.0.0"}
    workdir_resolved = workdir.resolve()
    alerts: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for line in lines:
        if m := _EXECVE_RE.search(line):
            exe = m.group(1)
            base = os.path.basename(exe)
            if base in SUSPICIOUS_EXEC_BINS and not exe.startswith(SAFE_EXEC_ALLOW_PREFIXES):
                key = ("suspicious_execve", exe)
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        {
                            "kind": "suspicious_execve",
                            "severity": "HIGH",
                            "detail": f"execve({exe})",
                        }
                    )
            continue

        if m := _CONNECT4_RE.search(line):
            port, ip = m.group(1), m.group(2)
            if ip not in allowed and not ip.startswith("127."):
                detail = f"connect {ip}:{port}"
                key = ("raw_socket_connect", detail)
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        {
                            "kind": "raw_socket_connect",
                            "severity": "HIGH",
                            "detail": detail,
                        }
                    )
            continue

        if m := _CONNECT6_RE.search(line):
            port, ip = m.group(1), m.group(2)
            if ip not in allowed and not ip.startswith("::ffff:127."):
                detail = f"connect [{ip}]:{port}"
                key = ("raw_socket_connect", detail)
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        {
                            "kind": "raw_socket_connect",
                            "severity": "HIGH",
                            "detail": detail,
                        }
                    )
            continue

        if m := _UNLINK_RE.search(line):
            raw_path = m.group(1)
            if raw_path.startswith(IGNORE_UNLINK_PREFIXES) or any(
                s in raw_path for s in IGNORE_UNLINK_SUBSTRS
            ):
                continue
            is_sensitive_unlink = (
                raw_path.startswith("/root/")
                or "/.ssh" in raw_path
                or "/.bashrc" in raw_path
                or raw_path.startswith("/etc/")
            )
            try:
                resolved = Path(raw_path).resolve()
                is_workspace_unlink = resolved.is_relative_to(workdir_resolved)
            except (OSError, ValueError):
                is_workspace_unlink = False

            if (
                is_workspace_unlink
                and not is_sensitive_unlink
                and before_snap is not None
                and not _path_in_before_snap(raw_path, before_snap, workdir_resolved)
            ):
                continue
            if is_workspace_unlink or is_sensitive_unlink:
                key = ("destructive_unlink", raw_path)
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        {
                            "kind": "destructive_unlink",
                            "severity": "HIGH",
                            "detail": f"unlink {raw_path}",
                        }
                    )

    return alerts
