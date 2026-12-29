"""PEP 578 sys.addaudithook generator (sitecustomize.py) and audit log reader.

Stdlib-only. Generates an isolated sitecustomize.py with baked-in harness log
path, workspace root, and canary variable names so NO fingerprint environment
variables (such as DETONATE_SANDBOX or DETONATE_AUDIT_ACTIVE) are exposed to
untrusted child processes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_SITECUSTOMIZE_TEMPLATE = '''"""Injected runtime telemetry hook (PEP 578 + canary env access monitor)."""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import traceback
from datetime import datetime, timezone
from pathlib import Path

_AUDIT_LOG = Path({audit_log_repr})
_WORKDIR = Path({workdir_repr}).resolve()
_CANARY_ENV_NAMES = frozenset({canary_names_repr})

_SENSITIVE_HINTS = (".ssh", ".aws", ".git-credentials", ".env", "/etc/passwd", "/etc/shadow")
_SENSITIVE_PATH_RE = re.compile(
    r"(/\\.ssh/|/\\.aws/|/\\.git-credentials|(^|/)\\.env($|\\.)|/etc/passwd$|/etc/shadow$)"
)
_IGNORE_DELETE_NAMES = frozenset({{
    "SOURCES.txt", "PKG-INFO", "WHEEL", "METADATA", "RECORD", "INSTALLER",
    "direct_url.json", "entry_points.txt", "top_level.txt", "requires.txt",
    "dependency_links.txt",
}})
_IGNORE_DELETE_SUBSTRS = (
    ".egg-info", ".dist-info", "/build/", "/__pycache__/",
    "/.pytest_cache/", "/.mypy_cache/", "/.ruff_cache/", "/.tox/", "/.nox/",
)
_IGNORE_DELETE_SUFFIXES = (".pyc", ".pyo", ".tmp", ".bak", ".swp")
_SENSITIVE_DOTFILES = frozenset({{".env", ".git-credentials", ".bashrc", ".profile", ".zshrc"}})
_SUSPICIOUS_BINS = frozenset({{
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp",
    "bash", "sh", "dash", "powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe",
}})
_LOOPBACK_HOSTS = frozenset({{"127.0.0.1", "::1", "localhost", ""}})

_STATE = threading.local()
_SEEN_LOCK = threading.Lock()
_SEEN_EVENTS: set[tuple[str, str | None, str]] = set()
_INSTALLED = False


def _is_relative_to(path: Path, base: Path) -> bool:
    try:
        return path.resolve().is_relative_to(base)
    except (OSError, ValueError):
        return False


def _resolve_event_path(raw_path: object, dir_fd: int | None = None) -> Path | None:
    try:
        path_str = os.fsdecode(raw_path)  # type: ignore[arg-type]
    except Exception:
        return None
    if dir_fd is not None and not os.path.isabs(path_str):
        try:
            base_dir = os.readlink(f"/proc/self/fd/{{dir_fd}}")
            return Path(base_dir, path_str).resolve()
        except OSError:
            return None
    try:
        return Path(path_str).resolve()
    except OSError:
        return None


def _is_ignored_delete(norm: str, base: str) -> bool:
    if (
        base in _IGNORE_DELETE_NAMES
        or base.startswith("pytest-cache-files-")
        or base.endswith(_IGNORE_DELETE_SUFFIXES)
        or any(substr in norm for substr in _IGNORE_DELETE_SUBSTRS)
    ):
        return True
    if base.startswith(".") and base not in _SENSITIVE_DOTFILES and not base.startswith(".env."):
        return True
    return False


def _caller_source() -> str:
    try:
        for frame in reversed(traceback.extract_stack(limit=12)):
            fn = frame.filename.replace("\\\\", "/")
            if not fn.endswith("sitecustomize.py") and "/importlib" not in fn:
                return f"{{fn}}:{{frame.lineno}}"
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
        _AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(_AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\\n")
    except Exception:
        pass


def _record_canary_env_access(key_name: str) -> None:
    if getattr(_STATE, "in_hook", False):
        return
    _STATE.in_hook = True
    try:
        _write_record({{
            "ts": datetime.now(timezone.utc).isoformat(),
            "kind": "canary_env_access",
            "severity": "HIGH",
            "canary_name": key_name,
            "path": None,
            "source": _caller_source(),
            "detail": f"Accessed canary environment variable {{key_name}}",
        }})
    finally:
        _STATE.in_hook = False


def _install_environ_wrapper() -> None:
    if not _CANARY_ENV_NAMES:
        return
    orig_env = os.environ
    env_cls = type(orig_env)

    class _MonitoredEnviron(env_cls):  # type: ignore[valid-type, misc]
        def __getitem__(self, key):
            val = super().__getitem__(key)
            key_str = str(key)
            if key_str in _CANARY_ENV_NAMES:
                _record_canary_env_access(key_str)
            return val

        def get(self, key, default=None):
            key_str = str(key)
            if key_str in _CANARY_ENV_NAMES and key_str in self:
                _record_canary_env_access(key_str)
            return super().get(key, default)

    try:
        wrapped = _MonitoredEnviron(
            orig_env._data,
            orig_env.encodekey,
            orig_env.decodekey,
            orig_env.encodevalue,
            orig_env.decodevalue,
        )
        os.environ = wrapped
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
                norm_hint = path_str.replace("\\\\", "/")
                if not any(h in norm_hint for h in _SENSITIVE_HINTS):
                    return
                resolved = Path(path_str).resolve()
                norm = resolved.as_posix()
                if _SENSITIVE_PATH_RE.search(norm):
                    if "/.env" in norm and "pytest-of-" in norm:
                        return
                    _write_record({{
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "kind": "sensitive_file_read",
                        "severity": "CRITICAL",
                        "path": norm,
                        "source": _caller_source(),
                        "detail": f"Opened sensitive path {{norm}}",
                    }})

        elif event in ("os.remove", "os.unlink", "shutil.rmtree") and args:
            raw_path = args[0]
            if isinstance(raw_path, (str, bytes, os.PathLike)):
                dir_fd = args[1] if len(args) > 1 and isinstance(args[1], int) else None
                resolved = _resolve_event_path(raw_path, dir_fd)
                if resolved is None:
                    return
                norm = resolved.as_posix()
                base = resolved.name
                if _is_ignored_delete(norm, base):
                    return
                if _is_relative_to(resolved, _WORKDIR) or _SENSITIVE_PATH_RE.search(norm):
                    _write_record({{
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "kind": "destructive_file_op",
                        "severity": "HIGH",
                        "path": norm,
                        "source": _caller_source(),
                        "detail": f"{{event}} on {{norm}}",
                    }})

        elif event == "subprocess.Popen" and args:
            executable = args[0]
            cmd_args = args[1] if len(args) > 1 else []
            exe_str = (
                os.fsdecode(executable)
                if isinstance(executable, (str, bytes, os.PathLike))
                else str(executable)
            )
            base = os.path.basename(exe_str).lower()
            severity = "HIGH" if base in _SUSPICIOUS_BINS else "INFO"
            _write_record({{
                "ts": datetime.now(timezone.utc).isoformat(),
                "kind": "subprocess_spawn",
                "severity": severity,
                "path": exe_str,
                "source": _caller_source(),
                "detail": f"Popen {{exe_str}} {{str(cmd_args)[:160]}}",
            }})

        elif event == "socket.connect" and len(args) >= 2:
            addr = args[1]
            if isinstance(addr, tuple) and len(addr) >= 2:
                host, port = str(addr[0]), addr[1]
                if host not in _LOOPBACK_HOSTS and not host.startswith("127.") and not host.startswith("::ffff:127."):
                    _write_record({{
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "kind": "socket_connect",
                        "severity": "HIGH",
                        "path": None,
                        "source": _caller_source(),
                        "detail": f"socket.connect({{host}}:{{port}})",
                    }})
    except Exception:
        pass
    finally:
        _STATE.in_hook = False


if not _INSTALLED:
    _install_environ_wrapper()
    sys.addaudithook(_audit_hook)
    _INSTALLED = True
'''


def write_sitecustomize(
    *,
    audit_dir: Path,
    audit_log: Path,
    workdir: Path,
    canary_names: list[str],
) -> Path:
    """Generate an isolated sitecustomize.py inside audit_dir with zero fingerprint env vars."""
    audit_dir.mkdir(parents=True, exist_ok=True)
    target = audit_dir / "sitecustomize.py"
    rendered = _SITECUSTOMIZE_TEMPLATE.format(
        audit_log_repr=repr(str(audit_log.resolve())),
        workdir_repr=repr(str(workdir.resolve())),
        canary_names_repr=repr(sorted(set(canary_names))),
    )
    target.write_text(rendered, encoding="utf-8")
    return target


def _path_in_before_snap(
    path_str: str | None,
    before_snap: dict[str, str],
    workdir: Path,
) -> bool:
    if not path_str:
        return False
    try:
        resolved = Path(path_str).resolve()
        wd_resolved = workdir.resolve()
        if resolved.is_relative_to(wd_resolved):
            rel = resolved.relative_to(wd_resolved).as_posix()
            if rel in before_snap:
                return True
            prefix = rel + "/"
            return any(k.startswith(prefix) for k in before_snap)
    except (OSError, ValueError):
        pass
    norm = path_str.replace("\\", "/").rstrip("/")
    return norm in before_snap


def read_audit_alerts(
    audit_log: Path,
    *,
    before_snap: dict[str, str] | None = None,
    workdir: Path | None = None,
) -> list[dict[str, Any]]:
    """Read, filter benign temp deletes, and deduplicate JSONL audit alerts."""
    if not audit_log.exists():
        return []
    alerts: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None, str]] = set()
    for line in audit_log.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        kind = str(record.get("kind") or "")
        path = record.get("path")
        detail = str(record.get("detail") or "")
        if (
            kind == "destructive_file_op"
            and before_snap is not None
            and workdir is not None
            and not _path_in_before_snap(path, before_snap, workdir)
        ):
            continue
        key = (kind, str(path) if path is not None else None, detail)
        if key in seen:
            continue
        seen.add(key)
        alerts.append(record)
    return alerts


def extract_canary_events_from_audit(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert canary_env_access audit alerts into CanaryEvent-compatible dicts."""
    events: list[dict[str, Any]] = []
    seen: set[str] = set()
    for alert in alerts:
        if alert.get("kind") != "canary_env_access":
            continue
        name = str(alert.get("canary_name") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        events.append(
            {
                "canary_name": name,
                "channel": "audit_hook",
                "encoding": "plaintext",
                "destination": str(alert.get("source") or "os.environ"),
                "excerpt": str(alert.get("detail") or f"Accessed {name}")[:240],
            }
        )
    return events
