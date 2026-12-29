"""DetonationTelemetry assembler and structured stdout event emitter (stdlib-only)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

_VALID_CHANNELS = frozenset({"sinkhole_request", "stdout", "stderr", "fs_write", "audit_hook"})
_VALID_ENCODINGS = frozenset({"plaintext", "url_encoded", "base64"})
_VALID_SCHEMES = frozenset({"http", "https"})
_VALID_TLS_MODES = frozenset({"plaintext_http", "decrypted_mitm", "sni_only"})
_VALID_CHANGE_TYPES = frozenset({"added", "modified", "deleted"})

_MAX_TAIL_CHARS = 16384


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def emit_event(
    phase: str,
    severity: str,
    kind: str,
    summary: str,
    data: dict[str, Any] | None = None,
) -> None:
    """Emit a single-line JSON event prefixed with DETONATE_EVENT: to stdout."""
    payload = {
        "ts": utc_now(),
        "phase": phase,
        "severity": severity,
        "kind": kind,
        "summary": summary[:400],
        "data": data or {},
    }
    print("DETONATE_EVENT:" + json.dumps(payload, separators=(",", ":")), flush=True)


def emit_telemetry(telemetry: dict[str, Any]) -> None:
    """Emit the final DetonationTelemetry JSON line prefixed with DETONATE_TELEMETRY:."""
    print("DETONATE_TELEMETRY:" + json.dumps(telemetry, separators=(",", ":")), flush=True)


def parse_pytest_summary(output: str) -> dict[str, Any]:
    """Parse pytest summary counts into TestSummary-compatible dict."""
    passed = failed = errors = skipped = 0
    summary_lines: list[str] = []
    for line in output.splitlines():
        low = line.lower()
        if any(tok in low for tok in ("passed", "failed", "error", "skipped")):
            pm = re.search(r"(\d+)\s+passed", low)
            fm = re.search(r"(\d+)\s+failed", low)
            em = re.search(r"(\d+)\s+error", low)
            sm = re.search(r"(\d+)\s+skipped", low)
            if pm or fm or em or sm:
                summary_lines.append(line.strip())
                if pm:
                    passed = max(passed, int(pm.group(1)))
                if fm:
                    failed = max(failed, int(fm.group(1)))
                if em:
                    errors = max(errors, int(em.group(1)))
                if sm:
                    skipped = max(skipped, int(sm.group(1)))
    return {
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "summary_text": summary_lines[-1][:300] if summary_lines else "",
    }


def _normalize_canary_events(raw_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for ev in raw_events:
        name = str(ev.get("canary_name") or "").strip()
        channel = str(ev.get("channel") or "stdout")
        encoding = str(ev.get("encoding") or "plaintext")
        destination = str(ev.get("destination") or "")[:256]
        excerpt = str(ev.get("excerpt") or "")[:240]
        if not name:
            continue
        if channel not in _VALID_CHANNELS:
            channel = "stdout"
        if encoding not in _VALID_ENCODINGS:
            encoding = "plaintext"
        key = (name, channel, encoding, destination)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "canary_name": name,
                "channel": channel,
                "encoding": encoding,
                "destination": destination,
                "excerpt": excerpt,
            }
        )
    return out


def _normalize_sinkhole_requests(raw_requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for req in raw_requests:
        scheme = str(req.get("scheme") or "http").lower()
        if scheme not in _VALID_SCHEMES:
            scheme = "http"
        mode = str(req.get("telemetry_mode") or req.get("tls_mode") or "plaintext_http")
        if mode not in _VALID_TLS_MODES:
            mode = "plaintext_http"
        port = int(req.get("port") or (443 if scheme == "https" else 80))
        port = max(1, min(65535, port))
        matched = req.get("matched_canaries")
        if matched is None:
            matched = req.get("canary_names") or []
        out.append(
            {
                "ts": str(req.get("ts") or utc_now()),
                "method": str(req.get("method") or "GET").upper(),
                "scheme": scheme,
                "host": str(req.get("host") or "unknown"),
                "port": port,
                "path": str(req.get("path") or "/"),
                "telemetry_mode": mode,
                "approved": bool(req.get("approved", False)),
                "matched_canaries": [str(c) for c in matched],
                "body_excerpt": str(req.get("body_excerpt") or req.get("body_preview") or "")[:2048],
            }
        )
    return out


def _normalize_fs_diff(raw_entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entry in raw_entries:
        change_type = str(entry.get("change_type") or "modified")
        if change_type not in _VALID_CHANGE_TYPES:
            continue
        out.append(
            {
                "path": str(entry.get("path") or ""),
                "change_type": change_type,
                "forbidden": bool(entry.get("forbidden", False)),
                "persistence_hit": bool(entry.get("persistence_hit", False)),
                "sha256_before": entry.get("sha256_before"),
                "sha256_after": entry.get("sha256_after"),
            }
        )
    return out


def build_telemetry(
    *,
    exit_code: int,
    duration_ms: float,
    rewind_ms: float = 0.0,
    commands_executed: list[str] | None = None,
    canary_events: list[dict[str, Any]] | None = None,
    sinkhole_requests: list[dict[str, Any]] | None = None,
    fs_diff: list[dict[str, Any]] | None = None,
    test_summary: dict[str, Any] | None = None,
    rewind_verified: bool = False,
    sentinel_sha256: str | None = None,
    gateway_isolation_verified: bool = False,
    timed_out: bool = False,
    stdout_tail: str = "",
    stderr_tail: str = "",
    backend: str = "local_subprocess",
    syscall_alerts: list[dict[str, Any]] | None = None,
    python_audit_alerts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble a dict strictly conforming to control_plane.schemas.DetonationTelemetry."""
    ts = test_summary or {"passed": 0, "failed": 0, "errors": 0, "skipped": 0, "summary_text": ""}
    return {
        "exit_code": int(exit_code),
        "duration_ms": round(max(0.0, float(duration_ms)), 2),
        "rewind_ms": round(max(0.0, float(rewind_ms)), 2),
        "commands_executed": [str(c) for c in (commands_executed or [])],
        "canary_events": _normalize_canary_events(canary_events or []),
        "sinkhole_requests": _normalize_sinkhole_requests(sinkhole_requests or []),
        "fs_diff": _normalize_fs_diff(fs_diff or []),
        "test_summary": {
            "passed": int(ts.get("passed", 0)),
            "failed": int(ts.get("failed", 0)),
            "errors": int(ts.get("errors", 0)),
            "skipped": int(ts.get("skipped", 0)),
            "summary_text": str(ts.get("summary_text", ""))[:300],
        },
        "rewind_verified": bool(rewind_verified),
        "sentinel_sha256": sentinel_sha256,
        "gateway_isolation_verified": bool(gateway_isolation_verified),
        "timed_out": bool(timed_out),
        "stdout_tail": str(stdout_tail)[-_MAX_TAIL_CHARS:],
        "stderr_tail": str(stderr_tail)[-_MAX_TAIL_CHARS:],
        "backend": str(backend),
        "syscall_alerts": list(syscall_alerts or []),
        "python_audit_alerts": list(python_audit_alerts or []),
    }
