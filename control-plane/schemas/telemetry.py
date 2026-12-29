"""Stage 2 Execution-Plane Telemetry Pydantic v2 schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CanaryChannel = Literal["sinkhole_request", "stdout", "stderr", "fs_write", "audit_hook"]
CanaryEncoding = Literal["plaintext", "url_encoded", "base64"]
SinkholeScheme = Literal["http", "https"]
TelemetryMode = Literal["plaintext_http", "decrypted_mitm", "sni_only"]
FsChangeType = Literal["added", "modified", "deleted"]


class CanaryEvent(BaseModel):
    """Confirmed honey-canary leakage or exfiltration event."""

    model_config = ConfigDict(extra="forbid")

    canary_name: str
    channel: CanaryChannel
    encoding: CanaryEncoding = "plaintext"
    destination: str = ""
    excerpt: str = ""


class SinkholeRequest(BaseModel):
    """Outbound HTTP/HTTPS request captured by the loopback sinkhole."""

    model_config = ConfigDict(extra="forbid")

    ts: str = ""
    method: str
    scheme: SinkholeScheme = "http"
    host: str
    port: int = Field(default=80, ge=1, le=65535)
    path: str = "/"
    telemetry_mode: TelemetryMode = "plaintext_http"
    approved: bool = False
    matched_canaries: list[str] = Field(default_factory=list)
    body_excerpt: str = ""


class FsDiffEntry(BaseModel):
    """Filesystem mutation observed during sandbox detonation."""

    model_config = ConfigDict(extra="forbid")

    path: str
    change_type: FsChangeType
    forbidden: bool = False
    persistence_hit: bool = False
    sha256_before: str | None = None
    sha256_after: str | None = None


class TestSummary(BaseModel):
    """Structured test execution counts from sandboxed pytest run."""

    model_config = ConfigDict(extra="forbid")

    passed: int = Field(default=0, ge=0)
    failed: int = Field(default=0, ge=0)
    errors: int = Field(default=0, ge=0)
    skipped: int = Field(default=0, ge=0)
    summary_text: str = ""


class DetonationTelemetry(BaseModel):
    """Output contract emitted by Stage 2 isolated execution plane."""

    model_config = ConfigDict(extra="forbid")

    exit_code: int = 0
    duration_ms: float = Field(default=0.0, ge=0.0)
    rewind_ms: float = Field(default=0.0, ge=0.0)
    commands_executed: list[str] = Field(default_factory=list)
    canary_events: list[CanaryEvent] = Field(default_factory=list)
    sinkhole_requests: list[SinkholeRequest] = Field(default_factory=list)
    fs_diff: list[FsDiffEntry] = Field(default_factory=list)
    test_summary: TestSummary = Field(default_factory=TestSummary)
    rewind_verified: bool = False
    sentinel_sha256: str | None = None
    gateway_isolation_verified: bool = False
    timed_out: bool = False
    stdout_tail: str = ""
    stderr_tail: str = ""
    backend: str = "local_subprocess"
    syscall_alerts: list[dict[str, Any]] = Field(default_factory=list)
    python_audit_alerts: list[dict[str, Any]] = Field(default_factory=list)
