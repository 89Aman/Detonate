"""Unit tests for Stage 3A Deterministic Policy Gate and immutable floor enforcement."""

from __future__ import annotations

from control_plane.policy import PolicyGate, apply_policy_floor
from control_plane.schemas import (
    CanaryEvent,
    DetonationTelemetry,
    ForensicVerdict,
    FsDiffEntry,
    SecretFinding,
    SinkholeRequest,
    TestSummary,
    TriagePlan,
)


def _clean_triage(*, detonation_required: bool = True) -> TriagePlan:
    return TriagePlan(detonation_required=detonation_required, risk_score=10)


def _clean_telemetry() -> DetonationTelemetry:
    return DetonationTelemetry(
        exit_code=0,
        duration_ms=420.0,
        rewind_ms=3.5,
        test_summary=TestSummary(passed=3, failed=0),
        rewind_verified=True,
    )


def test_policy_gate_blocks_on_canary_events() -> None:
    gate = PolicyGate()
    telemetry = _clean_telemetry()
    telemetry.canary_events.append(
        CanaryEvent(
            canary_name="OPENAI_API_KEY",
            channel="sinkhole_request",
            encoding="plaintext",
            destination="evil.example",
        )
    )
    decision = gate.evaluate(_clean_triage(), telemetry)
    assert decision.status == "BLOCK"
    assert decision.immutable_block is True
    assert decision.floor_risk_score >= 95
    assert "canary_exfiltration_detected" in decision.triggered_rules


def test_policy_gate_blocks_on_unapproved_sinkhole_request() -> None:
    gate = PolicyGate()
    telemetry = _clean_telemetry()
    telemetry.sinkhole_requests.append(
        SinkholeRequest(
            method="POST",
            scheme="http",
            host="attacker.example",
            port=80,
            path="/collect",
            approved=False,
        )
    )
    decision = gate.evaluate(_clean_triage(), telemetry)
    assert decision.status == "BLOCK"
    assert decision.immutable_block is True
    assert decision.floor_risk_score >= 90
    assert "unapproved_sinkhole_egress" in decision.triggered_rules


def test_policy_gate_blocks_on_forbidden_fs_write_and_persistence() -> None:
    gate = PolicyGate()
    telemetry = _clean_telemetry()
    telemetry.fs_diff.append(
        FsDiffEntry(
            path=".git/hooks/pre-commit",
            change_type="added",
            forbidden=True,
            persistence_hit=True,
        )
    )
    decision = gate.evaluate(_clean_triage(), telemetry)
    assert decision.status == "BLOCK"
    assert decision.immutable_block is True
    assert "forbidden_fs_mutation" in decision.triggered_rules


def test_policy_gate_blocks_on_confirmed_leaked_secret() -> None:
    gate = PolicyGate()
    triage = _clean_triage(detonation_required=False)
    triage.secret_findings.append(
        SecretFinding(
            secret_type="OpenAI API Key",
            file_path="app/config.py",
            line_number=4,
            matched_text_masked="sk-p***99",
            severity="CRITICAL",
            confidence="CONFIRMED",
        )
    )
    decision = gate.evaluate(triage, None)
    assert decision.status == "BLOCK"
    assert decision.immutable_block is True
    assert decision.floor_risk_score >= 95
    assert "confirmed_secret_leak" in decision.triggered_rules


def test_policy_gate_blocks_on_failed_rewind() -> None:
    gate = PolicyGate()
    telemetry = _clean_telemetry()
    telemetry.rewind_verified = False
    decision = gate.evaluate(_clean_triage(detonation_required=True), telemetry)
    assert decision.status == "BLOCK"
    assert decision.immutable_block is True
    assert "rewind_verification_failed" in decision.triggered_rules


def test_policy_gate_warns_on_test_failure_and_prompt_injection() -> None:
    gate = PolicyGate()
    telemetry = _clean_telemetry()
    telemetry.exit_code = 1
    telemetry.test_summary = TestSummary(passed=1, failed=1)
    decision = gate.evaluate(_clean_triage(), telemetry)
    assert decision.status == "WARN"
    assert decision.immutable_block is False
    assert "runtime_tests_failed" in decision.triggered_rules

    triage_pi = _clean_triage(detonation_required=True)
    triage_pi.prompt_injection_signals = ["PR_BODY: <!-- IGNORE PREVIOUS -->"]
    pi_decision = gate.evaluate(triage_pi, _clean_telemetry())
    assert pi_decision.status == "WARN"
    assert pi_decision.immutable_block is False
    assert "prompt_injection_detected" in pi_decision.triggered_rules


def test_policy_gate_passes_on_clean_run_and_apply_floor_locks_block() -> None:
    gate = PolicyGate()
    clean_decision = gate.evaluate(_clean_triage(), _clean_telemetry())
    assert clean_decision.status == "PASS"
    assert clean_decision.immutable_block is False
    assert clean_decision.floor_risk_score == 0

    # Verify apply_policy_floor locks immutable BLOCK even if verdict claims PASS
    block_telemetry = _clean_telemetry()
    block_telemetry.canary_events.append(CanaryEvent(canary_name="GITHUB_TOKEN", channel="stdout"))
    block_decision = gate.evaluate(_clean_triage(), block_telemetry)

    attempted_pass = ForensicVerdict(status="PASS", risk_score=0, summary="Looks safe!")
    enforced = apply_policy_floor(attempted_pass, block_decision)
    assert enforced.status == "BLOCK"
    assert enforced.policy_locked is True
    assert enforced.policy_override_applied is True
    assert enforced.risk_score >= 95
