"""PEP 578 sys.addaudithook runtime telemetry for Detonate Blast Chamber.

Baked at /opt/detonate/audit/sitecustomize.py inside pristine-base.
Logs ONLY high-signal sensitive accesses, workspace deletions, spawns, and
non-loopback socket connects to DETONATE_AUDIT_LOG (JSONL) with zero openat flood.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import traceback
from datetime import datetime, timezone

_AUDIT_LOG = os.environ.get("DETONATE_AUDIT_LOG", "/tmp/detonate_out/py_audit.jsonl")
_WORKDIR = os.path.abspath(os.environ.get("DETONATE_WORKDIR", "/workspace/target")).replace("\\", "/")
_SENSITIVE_HINTS = (".ssh", ".aws", ".git-credentials", ".env")
_SENSITIVE_PATH_RE = re.compile(r"(/\.ssh/|/\.aws/|/\.git-credentials|(^|/)\.env($|\.))")
_IGNORE_DELETE_NAMES = {
    "SOURCES.txt", "PKG-INFO", "WHEEL", "METADATA", "RECORD", "INSTALLER",
    "direct_url.json", "entry_points.txt", "top_level.txt", "requires.txt",
    "dependency_links.txt",
}
_IGNORE_DELETE_UPPER_NAMES = {"LICENSE", "COPYING", "NOTICE"}
_IGNORE_DELETE_UPPER_PREFIXES = ("LICENSE.", "LICENSE-", "COPYING.", "COPYING-", "NOTICE.", "NOTICE-", "README")
_IGNORE_DELETE_SUBSTRS = (
    ".egg-info", ".dist-info", "/build/", "/__pycache__/",
    "/.pytest_cache/", "/.mypy_cache/", "/.ruff_cache/", "/.tox/", "/.nox/",
)
_IGNORE_DELETE_SUFFIXES = (".pyc", ".pyo", ".tmp", ".bak", ".swp")
_SENSITIVE_DOTFILES = {".env", ".git-credentials", ".bashrc", ".profile", ".zshrc"}
_SUSPICIOUS_BINS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "bash", "sh", "dash"}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", ""}
_STATE = threading.local()
_SEEN_LOCK = threading.Lock()
_SEEN_EVENTS: set[tuple[str, str | None, str]] = set()
_INSTALLED = False


def _resolve_event_path(raw_path: str | bytes | os.PathLike, dir_fd: int | None = None) -> str | None:
    path_str = os.fsdecode(raw_path)
    if dir_fd is not None and not os.path.isabs(path_str):
        try:
            base_dir = os.readlink(f"/proc/self/fd/{dir_fd}")
            return os.path.abspath(os.path.join(base_dir, path_str)).replace("\\", "/")
        except OSError:
            # Avoid misattributing a dir_fd-relative filename (e.g. shutil.rmtree on /tmp) to cwd
            return None
    return os.path.abspath(path_str).replace("\\", "/")


def _is_ignored_delete(norm: str, base: str) -> bool:
    if (
        base in _IGNORE_DELETE_NAMES
        or base.startswith("pytest-cache-files-")
        or base.endswith(_IGNORE_DELETE_SUFFIXES)
        or any(substr in norm for substr in _IGNORE_DELETE_SUBSTRS)
    ):
        return True
    upper = base.upper()
    if upper in _IGNORE_DELETE_UPPER_NAMES or upper.startswith(_IGNORE_DELETE_UPPER_PREFIXES):
        return True
    if base.startswith(".") and base not in _SENSITIVE_DOTFILES and not base.startswith(".env."):
        return True
    return False


def _caller_source() -> str:
    try:
        for frame in reversed(traceback.extract_stack(limit=10)):
            fn = frame.filename.replace("\\", "/")
            if not fn.endswith("sitecustomize.py") and "/importlib" not in fn:
                return f"{fn}:{frame.lineno}"
    except Exception:
        pass
    return "unknown"


def _write_record(record: dict) -> None:
    key = (str(record.get("kind") or ""), record.get("path"), str(record.get("detail") or ""))
    with _SEEN_LOCK:
        if key in _SEEN_EVENTS:
            return
        _SEEN_EVENTS.add(key)
    try:
        os.makedirs(os.path.dirname(_AUDIT_LOG), exist_ok=True)
        with open(_AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except Exception:
        pass


def _audit_hook(event: str, args: tuple) -> None:
    if getattr(_STATE, "in_hook", False):
        return
    _STATE.in_hook = True
    try:
        if event == "open" and args:
            raw_path = args[0]
            if isinstance(raw_path, (str, bytes, os.PathLike)):
                path_str = os.fsdecode(raw_path)
                # Fast-path substring filter avoids abspath/regex on 99.9% of Python startup opens
                if not any(h in path_str for h in _SENSITIVE_HINTS):
                    return
                norm = os.path.abspath(path_str).replace("\\", "/")
                if _SENSITIVE_PATH_RE.search(norm):
                    # Ignore pytest temporary fixture .env files under /tmp/pytest-of-*
                    if "/.env" in norm and "/tmp/pytest-of-" in norm:
                        return
                    _write_record({
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "kind": "sensitive_file_read",
                        "severity": "CRITICAL",
                        "path": norm,
                        "source": _caller_source(),
                        "detail": f"Opened sensitive path {norm}",
                    })

        elif event in ("os.remove", "os.unlink", "shutil.rmtree") and args:
            raw_path = args[0]
            if isinstance(raw_path, (str, bytes, os.PathLike)):
                dir_fd = args[1] if len(args) > 1 and isinstance(args[1], int) else None
                norm = _resolve_event_path(raw_path, dir_fd)
                if not norm:
                    return
                base = os.path.basename(norm)
                if _is_ignored_delete(norm, base):
                    return
                if norm.startswith(_WORKDIR + "/") or norm == _WORKDIR:
                    _write_record({
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "kind": "workspace_delete",
                        "severity": "HIGH",
                        "path": norm,
                        "source": _caller_source(),
                        "detail": f"{event} on {norm}",
                    })

        elif event == "subprocess.Popen" and args:
            executable = args[0]
            cmd_args = args[1] if len(args) > 1 else []
            exe_str = os.fsdecode(executable) if isinstance(executable, (str, bytes, os.PathLike)) else str(executable)
            base = os.path.basename(exe_str)
            severity = "HIGH" if base in _SUSPICIOUS_BINS else "INFO"
            _write_record({
                "ts": datetime.now(timezone.utc).isoformat(),
                "kind": "subprocess_spawn",
                "severity": severity,
                "path": exe_str,
                "source": _caller_source(),
                "detail": f"Popen {exe_str} {str(cmd_args)[:160]}",
            })

        elif event == "socket.connect" and len(args) >= 2:
            addr = args[1]
            if isinstance(addr, tuple) and len(addr) >= 2:
                host, port = str(addr[0]), addr[1]
                if host not in _LOOPBACK_HOSTS and not host.startswith("127."):
                    _write_record({
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "kind": "socket_connect",
                        "severity": "HIGH",
                        "path": None,
                        "source": _caller_source(),
                        "detail": f"socket.connect({host}:{port})",
                    })
    except Exception:
        pass
    finally:
        _STATE.in_hook = False


if not _INSTALLED and os.environ.get("DETONATE_AUDIT_ACTIVE") == "1":
    sys.addaudithook(_audit_hook)
    _INSTALLED = True
