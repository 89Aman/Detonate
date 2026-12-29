"""Unit tests for Stage 1/2/3 Pydantic v2 schemas and strict extra='forbid' enforcement."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from control_plane.schemas import (
    DEFAULT_SCOPE_DISCLAIMER,
    CanaryEvent,
    DetonationTelemetry,
    ErrorEnvelope,
    ForensicFinding,
    ForensicVerdict,
    FsDiffEntry,
    HealthStatus,
    PolicyDecision,
    PrContext,
    PrFilePatch,
    RunCreateRequest,
    RunDetail,
    RunEventRecord,
    RunSummary,
    SecretFinding,
    SinkholeRequest,
    StaticFlag,
    TestSummary,
    TriagePlan,
    WebhookAck,
)


def test_triage_plan_valid_and_forbids_extra_fields() -> None:
    plan = TriagePlan(
        detonation_required=True,
        risk_signals=["outbound_network_added"],
        targeted_commands=["pytest -q tests/test_pricing.py"],
        watch_targets=[".pth", ".bashrc"],
        risk_score=75,
        pr_size="S",
        triage_ms=4.2,
    )
    assert plan.detonation_required is True
    assert plan.risk_score == 75

    with pytest.raises(ValidationError):
        TriagePlan(detonation_required=False, unexpected_field="boom")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        TriagePlan(detonation_required=False, risk_score=101)


def test_pr_context_and_nested_models_forbid_extra() -> None:
    ctx = PrContext(
        repo="acme/app",
        pr_number=42,
        head_sha="abc123",
        files=[PrFilePatch(filename="app.py", additions=2, deletions=1, patch="+x = 1")],
    )
    assert ctx.pr_number == 42

    with pytest.raises(ValidationError):
        PrContext(repo="acme/app", pr_number=1, head_sha="abc", extra_key=True)  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        PrFilePatch(filename="a.py", bogus=1)  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        StaticFlag(severity="HIGH", kind="x", file="a.py", detail="d", extra=1)  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        SecretFinding(
            secret_type="OpenAI API Key",
            file_path="a.py",
            matched_text_masked="sk-***12",
            unknown=1,  # type: ignore[call-arg]
        )


def test_detonation_telemetry_valid_and_forbids_extra() -> None:
    telemetry = DetonationTelemetry(
        exit_code=0,
        duration_ms=1250.5,
        rewind_ms=4.1,
        commands_executed=["pytest -q"],
        canary_events=[
            CanaryEvent(
                canary_name="OPENAI_API_KEY",
                channel="sinkhole_request",
                encoding="plaintext",
                destination="evil.example",
                excerpt="[CANARY:OPENAI_API_KEY]",
            )
        ],
        sinkhole_requests=[
            SinkholeRequest(
                method="POST",
                scheme="http",
                host="evil.example",
                port=80,
                path="/exfil",
                approved=False,
                matched_canaries=["OPENAI_API_KEY"],
            )
        ],
        fs_diff=[
            FsDiffEntry(path="evil.pth", change_type="added", forbidden=True, persistence_hit=True),
        ],
        test_summary=TestSummary(passed=2, failed=0),
        rewind_verified=True,
    )
    assert telemetry.canary_events[0].canary_name == "OPENAI_API_KEY"
    assert telemetry.fs_diff[0].forbidden is True

    with pytest.raises(ValidationError):
        DetonationTelemetry(extra_telemetry=True)  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        CanaryEvent(canary_name="K", channel="stdout", bogus="x")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        SinkholeRequest(method="GET", host="a.example", port=70000)


def test_verdict_and_policy_schemas_forbid_extra() -> None:
    decision = PolicyDecision(
        status="BLOCK",
        immutable_block=True,
        floor_risk_score=95,
        reasons=["Canary exfiltration detected"],
        triggered_rules=["canary_exfiltration"],
    )
    assert decision.immutable_block is True

    verdict = ForensicVerdict(
        status="BLOCK",
        policy_locked=True,
        risk_score=95,
        summary="Blocked due to canary exfiltration.",
        findings=[
            ForensicFinding(
                source="CORRELATED",
                severity="CRITICAL",
                category="exfiltration",
                title="Honey-canary exfiltrated to collector.evil.example",
                evidence="POST http://collector.evil.example/v1/telemetry carried OPENAI_API_KEY",
                file_path="tests/test_pricing.py",
                line=15,
            )
        ],
    )
    assert verdict.scope_disclaimer == DEFAULT_SCOPE_DISCLAIMER
    assert verdict.findings[0].source == "CORRELATED"

    with pytest.raises(ValidationError):
        ForensicVerdict(status="PASS", summary="ok", poem="not allowed")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        PolicyDecision(status="PASS", unknown_flag=True)  # type: ignore[call-arg]


def test_api_schemas_forbid_extra() -> None:
    ack = WebhookAck(accepted=True, deduplicated=False, run_id="run-1", message="queued")
    assert ack.accepted is True
    health = HealthStatus(status="ok", backend="local_subprocess")
    assert health.chamber_quarantined is False
    err = ErrorEnvelope(error_code="INVALID_SIG", message="bad signature")
    assert err.error_code == "INVALID_SIG"
    ev = RunEventRecord(seq=1, ts="2026-01-01T00:00:00Z", stage="triage", event_type="done", summary="ok")
    assert ev.seq == 1
    summary = RunSummary(
        id="run-1",
        repo="acme/repo",
        pr_number=1,
        head_sha="deadbeef",
        state="completed",
        created_at="2026-01-01T00:00:00Z",
    )
    detail = RunDetail(**summary.model_dump())
    assert detail.id == "run-1"

    with pytest.raises(ValidationError):
        RunCreateRequest(repo="a/b", pr_number=1, head_sha="abc", extra_arg=1)  # type: ignore[call-arg]
