"""Pydantic v2 domain, API, and forensic telemetry schemas."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field

Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RunState = Literal[
    "queued",
    "intaking",
    "triaging",
    "detonating",
    "rewinding_and_analyzing",
    "awaiting_decision",
    "published",
    "discarded",
    "failed",
    "timed_out",
]
VerdictKind = Literal[
    "NO_MALICIOUS_BEHAVIOR_OBSERVED",
    "SUSPICIOUS_BEHAVIOR_DETECTED",
    "MALICIOUS_BEHAVIOR_CONFIRMED",
    "INCONCLUSIVE",
]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]
RecommendedAction = Literal[
    "PROCEED_TO_CODE_REVIEW",
    "INSPECT_FINDINGS_CAREFULLY",
    "DO_NOT_RUN_LOCALLY_BLOCK_PR",
]


class StaticFlag(BaseModel):
    severity: Severity
    kind: str
    file: str
    detail: str


class DetonationPlan(BaseModel):
    steps: list[Literal["pytest_targeted", "pytest_full", "import_changed_modules"]]
    targeted_test_files: list[str] = Field(default_factory=list)
    import_modules: list[str] = Field(default_factory=list)
    watch_files: list[str] = Field(default_factory=list)


class TriageResult(BaseModel):
    plan: DetonationPlan
    static_flags: list[StaticFlag]
    prompt_injection_patterns: list[str]
    compact_diff_excerpt: str
    diff_truncated: bool
    triage_ms: int


class SinkholeIntercept(BaseModel):
    ts: str
    method: str
    scheme: Literal["http", "https"]
    host: str
    port: int
    path: str
    telemetry_mode: Literal["plaintext_http", "decrypted_mitm", "sni_only"]
    headers_redacted: dict[str, str] = Field(default_factory=dict)
    body_excerpt: str = ""
    matched_canaries: list[str] = Field(default_factory=list)
    note: str | None = None


class SyscallAlert(BaseModel):
    kind: Literal["suspicious_execve", "raw_socket_connect", "destructive_unlink"]
    severity: Severity
    detail: str


class PythonAuditAlert(BaseModel):
    ts: str | None = None
    kind: Literal["sensitive_file_read", "subprocess_spawn", "workspace_delete", "socket_connect"]
    severity: Severity
    path: str | None = None
    source: str | None = None
    detail: str = ""


class FsBlastDiff(BaseModel):
    added: list[str] = Field(default_factory=list)
    modified: list[dict[str, str]] = Field(default_factory=list)
    deleted: list[str] = Field(default_factory=list)
    persistence_hits: list[str] = Field(default_factory=list)


class GatewayIsolationProof(BaseModel):
    provider: Literal["github"] = "github"
    status_code: int | None
    isolated: bool
    detail: str = ""


class ForensicReport(BaseModel):
    schema_version: str = "1.0"
    mode: Literal["offline_locked", "pypi_fallback_then_locked"]
    timings_ms: dict[str, int] = Field(default_factory=dict)
    install: dict[str, Any] = Field(default_factory=dict)
    tests: dict[str, Any] = Field(default_factory=dict)
    gateway_isolation_proof: GatewayIsolationProof
    sinkhole_intercepts: list[SinkholeIntercept] = Field(default_factory=list)
    syscall_alerts: list[SyscallAlert] = Field(default_factory=list)
    python_audit_alerts: list[PythonAuditAlert] = Field(default_factory=list)
    fs_blast_diff: FsBlastDiff = Field(default_factory=FsBlastDiff)
    canary_leaked_in_stdout: bool = False
    logs: dict[str, Any] = Field(default_factory=dict)


class RewindProof(BaseModel):
    checkpoint_id: str
    restore_ms: int
    sentinel_verified: bool
    expected_sentinel_sha256: str
    observed_sentinel_sha256: str | None = None
    deleted_files_restored: bool
    persistence_removed: bool


class ForensicVerdict(BaseModel):
    verdict: VerdictKind
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    scope_disclaimer: str
    executive_summary: str
    attack_chain: list[str]
    prompt_injection_detected: bool
    prompt_injection_evidence: list[str]
    recommended_action: RecommendedAction
    draft_github_comment_md: str
    floor_override_applied: bool = False
    llm_model: str
    llm_ms: int


class PrFilePatch(BaseModel):
    filename: str
    status: str = "modified"
    additions: int = 0
    deletions: int = 0
    patch: str = ""


class PrBundle(BaseModel):
    repo_owner: str
    repo_name: str
    pr_number: int
    pr_title: str
    pr_author: str
    head_sha: str
    base_sha: str
    html_url: str
    files: list[PrFilePatch] = Field(default_factory=list)


class InboxItem(BaseModel):
    repo_owner: str
    repo_name: str
    pr_number: int
    title: str
    author: str
    html_url: str
    updated_at: str
    source: Literal["review_requested", "owned_repo"]
    last_detonation_id: str | None = None
    last_verdict: VerdictKind | None = None
    last_risk_level: RiskLevel | None = None


class CreateDetonationRequest(BaseModel):
    target_url: str
    allow_pypi_fallback: bool = False


class ApproveRequest(BaseModel):
    action: Literal["post_comment", "discard"]
    expected_head_sha: str
    comment_markdown: str | None = None


class LoginRequest(BaseModel):
    token: str


class ErrorEnvelope(BaseModel):
    code: str
    detail: str
    retryable: bool
    request_id: str


class DetonationEventRecord(BaseModel):
    seq: int
    ts: str
    phase: str
    severity: Severity
    kind: str
    summary: str
    payload: dict[str, Any] = Field(default_factory=dict)


class ApprovalRecord(BaseModel):
    idempotency_key: str
    action: Literal["post_comment", "discard"]
    expected_head_sha: str
    github_comment_id: int | None = None
    github_comment_url: str | None = None
    created_at: str


class DetonationSummary(BaseModel):
    id: str
    target_url: str
    repo_owner: str
    repo_name: str
    pr_number: int
    pr_title: str | None = None
    pr_author: str | None = None
    head_sha: str | None = None
    state: RunState
    verdict: VerdictKind | None = None
    risk_level: RiskLevel | None = None
    risk_score: int | None = None
    timings_ms: dict[str, int] | None = None
    created_at: str
    completed_at: str | None = None


class DetonationDetail(DetonationSummary):
    owner: str
    base_sha: str | None = None
    allow_pypi_fallback: bool = False
    triage: TriageResult | None = None
    report: ForensicReport | None = None
    rewind: RewindProof | None = None
    verdict_detail: ForensicVerdict | None = None
    approval: ApprovalRecord | None = None
    error_code: str | None = None
    error_detail: str | None = None
    events: list[DetonationEventRecord] = Field(default_factory=list)


class HealthStatus(BaseModel):
    ok: bool
    ctrl_sprite: str
    chamber_sprite: str
    pristine_base_checkpoint_id: str
    chamber_quarantined: bool
    github_connector_ok: bool
    openrouter_connector_ok: bool
    github_user: str | None = None
    detail: str = ""
