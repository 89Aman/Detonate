"""External REST & Webhook API Pydantic v2 schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from control_plane.schemas.telemetry import DetonationTelemetry
from control_plane.schemas.triage import PrFilePatch, TriagePlan
from control_plane.schemas.verdict import ForensicVerdict, PolicyDecision, VerdictStatus

RunState = Literal["queued", "triaging", "detonating", "analyzing", "completed", "failed", "timed_out"]


class WebhookAck(BaseModel):
    """Response returned by POST /webhooks/github."""

    model_config = ConfigDict(extra="forbid")

    accepted: bool
    deduplicated: bool = False
    run_id: str | None = None
    message: str = ""


class RunCreateRequest(BaseModel):
    """Manual/API run trigger payload."""

    model_config = ConfigDict(extra="forbid")

    repo: str
    pr_number: int = Field(ge=1)
    head_sha: str
    base_sha: str = ""
    title: str = ""
    body: str = ""
    author: str = ""
    author_association: str = "NONE"
    is_fork: bool = False
    is_private: bool = False
    files: list[PrFilePatch] = Field(default_factory=list)
    raw_diff: str = ""
    force_rerun: bool = False


class RunEventRecord(BaseModel):
    """Single SSE/timeline event attached to a forensic run."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=1)
    ts: str
    stage: str
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "INFO"
    event_type: str
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)


class RunSummary(BaseModel):
    """Compact run summary for Inspector UI run list."""

    model_config = ConfigDict(extra="forbid")

    id: str
    repo: str
    pr_number: int
    head_sha: str
    pr_title: str = ""
    pr_author: str = ""
    state: RunState
    verdict: VerdictStatus | None = None
    policy_locked: bool = False
    risk_score: int | None = None
    timings_ms: dict[str, float] | None = None
    created_at: str
    completed_at: str | None = None


class RunDetail(RunSummary):
    """Full forensic run detail for Inspector UI."""

    base_sha: str = ""
    author_association: str = "NONE"
    is_fork: bool = False
    correlation_id: str = ""
    triage: TriagePlan | None = None
    telemetry: DetonationTelemetry | None = None
    policy: PolicyDecision | None = None
    verdict_detail: ForensicVerdict | None = None
    error_code: str | None = None
    error_detail: str | None = None
    github_check_run_id: int | None = None
    github_comment_id: int | None = None
    events: list[RunEventRecord] = Field(default_factory=list)


class HealthStatus(BaseModel):
    """Control-plane healthcheck response."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded", "quarantined"]
    backend: str
    chamber_quarantined: bool = False
    version: str = "0.1.0"


class ErrorEnvelope(BaseModel):
    """Standardized API error response."""

    model_config = ConfigDict(extra="forbid")

    error_code: str
    message: str
    correlation_id: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
