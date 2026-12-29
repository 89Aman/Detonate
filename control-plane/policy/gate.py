"""Stage 3A Deterministic Policy Gate (runs BEFORE LLM synthesis; BLOCK is immutable)."""

from __future__ import annotations

from control_plane.schemas.telemetry import DetonationTelemetry, FsDiffEntry
from control_plane.schemas.triage import TriagePlan
from control_plane.schemas.verdict import (
    DEFAULT_SCOPE_DISCLAIMER,
    ForensicVerdict,
    PolicyDecision,
    VerdictStatus,
)

_FORBIDDEN_PATH_TOKENS = (
    "/.ssh/",
    "\\.ssh\\",
    ".ssh/",
    "/etc/",
    ".git/hooks",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    "sitecustomize.py",
)

_BENIGN_CACHE_SEGMENTS = (
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
)


def _is_forbidden_fs_entry(entry: FsDiffEntry) -> bool:
    if entry.forbidden or entry.persistence_hit:
        return True
    normalized = entry.path.replace("\\", "/").lower()
    if normalized.endswith(".pth"):
        return True
    if any(token in normalized for token in _FORBIDDEN_PATH_TOKENS):
        return True
    return entry.change_type == "deleted" and not any(
        seg in normalized for seg in _BENIGN_CACHE_SEGMENTS
    )


class PolicyGate:
    """Pure deterministic security policy evaluator executed BEFORE LLM reasoning."""

    def evaluate(
        self,
        triage: TriagePlan,
        telemetry: DetonationTelemetry | None,
    ) -> PolicyDecision:
        """Evaluate Stage 1 triage and Stage 2 telemetry into an authoritative PolicyDecision."""
        triggered_rules: list[str] = []
        reasons: list[str] = []
        immutable_block = False
        warn_triggered = False
        floor_risk_score = 0

        # ------------------------------------------------------------------
        # 1. Immutable BLOCK rules (cannot be overridden by any LLM output)
        # ------------------------------------------------------------------

        # Rule 1: Any honey-canary hit in telemetry or sinkhole requests
        canary_hits = list(telemetry.canary_events) if telemetry is not None else []
        sinkhole_canary_hits = [
            req for req in (telemetry.sinkhole_requests if telemetry is not None else []) if req.matched_canaries
        ]
        if canary_hits or sinkhole_canary_hits:
            immutable_block = True
            floor_risk_score = max(floor_risk_score, 95)
            triggered_rules.append("canary_exfiltration_detected")
            canary_names = sorted(
                {
                    *(ev.canary_name for ev in canary_hits),
                    *(name for req in sinkhole_canary_hits for name in req.matched_canaries),
                }
            )
            reasons.append(
                f"Honey-canary secret leakage or exfiltration detected ({', '.join(canary_names)})."
            )

        # Rule 2: Any unapproved outbound network egress captured by sinkhole
        unapproved_reqs = [
            req for req in (telemetry.sinkhole_requests if telemetry is not None else []) if not req.approved
        ]
        if unapproved_reqs:
            immutable_block = True
            floor_risk_score = max(floor_risk_score, 95 if sinkhole_canary_hits else 90)
            triggered_rules.append("unapproved_sinkhole_egress")
            hosts = sorted({f"{r.host}:{r.port}" for r in unapproved_reqs})
            reasons.append(
                f"Unapproved outbound network egress attempted to {', '.join(hosts[:5])}."
            )

        # Rule 3: Any forbidden filesystem write, persistence planting, or destructive deletion
        forbidden_fs = [
            entry for entry in (telemetry.fs_diff if telemetry is not None else []) if _is_forbidden_fs_entry(entry)
        ]
        if forbidden_fs:
            immutable_block = True
            floor_risk_score = max(floor_risk_score, 90)
            triggered_rules.append("forbidden_fs_mutation")
            paths = sorted({entry.path for entry in forbidden_fs})
            reasons.append(
                f"Forbidden filesystem write, persistence target, or deletion detected: {', '.join(paths[:5])}."
            )

        # Rule 4: Confirmed leaked secret committed in PR diff
        confirmed_secrets = [
            sf for sf in triage.secret_findings if sf.confidence == "CONFIRMED" or sf.severity == "CRITICAL"
        ]
        if confirmed_secrets:
            immutable_block = True
            floor_risk_score = max(floor_risk_score, 95)
            triggered_rules.append("confirmed_secret_leak")
            secret_types = sorted({sf.secret_type for sf in confirmed_secrets})
            reasons.append(
                f"Confirmed secret credential committed in PR diff: {', '.join(secret_types)}."
            )

        # Rule 5: Failed CoW rewind / chamber integrity failure (fail-closed -> BLOCK)
        if triage.detonation_required and telemetry is not None and not telemetry.rewind_verified:
            immutable_block = True
            floor_risk_score = max(floor_risk_score, 90)
            triggered_rules.append("rewind_verification_failed")
            reasons.append(
                "Execution chamber CoW rewind verification failed; chamber integrity cannot be guaranteed."
            )

        # ------------------------------------------------------------------
        # 2. WARN rules (advisory floor; cannot be downgraded to PASS)
        # ------------------------------------------------------------------

        if telemetry is not None and telemetry.timed_out:
            warn_triggered = True
            floor_risk_score = max(floor_risk_score, 70)
            triggered_rules.append("detonation_timed_out")
            reasons.append("Isolated detonation timed out before completion.")

        if triage.detonation_required and telemetry is None:
            warn_triggered = True
            floor_risk_score = max(floor_risk_score, 70)
            triggered_rules.append("detonation_telemetry_missing")
            reasons.append("Detonation was required but no execution telemetry was produced.")

        if triage.prompt_injection_signals:
            warn_triggered = True
            floor_risk_score = max(floor_risk_score, 65)
            triggered_rules.append("prompt_injection_detected")
            reasons.append(
                f"Adversarial prompt-injection pattern(s) detected in PR content ({len(triage.prompt_injection_signals)} hit(s))."
            )

        if telemetry is not None and (telemetry.syscall_alerts or telemetry.python_audit_alerts):
            warn_triggered = True
            floor_risk_score = max(floor_risk_score, 65)
            triggered_rules.append("suspicious_runtime_audit_alert")
            reasons.append(
                f"Suspicious runtime syscall/audit alert(s) observed "
                f"(syscalls={len(telemetry.syscall_alerts)}, audit={len(telemetry.python_audit_alerts)})."
            )

        if telemetry is not None and (
            telemetry.test_summary.failed > 0
            or telemetry.test_summary.errors > 0
            or telemetry.exit_code != 0
        ):
            warn_triggered = True
            floor_risk_score = max(floor_risk_score, 55)
            triggered_rules.append("runtime_tests_failed")
            reasons.append(
                f"Sandboxed execution failed (exit_code={telemetry.exit_code}, "
                f"failed={telemetry.test_summary.failed}, errors={telemetry.test_summary.errors})."
            )

        potential_secrets = [sf for sf in triage.secret_findings if sf.confidence == "POTENTIAL"]
        if potential_secrets:
            warn_triggered = True
            floor_risk_score = max(floor_risk_score, 60)
            triggered_rules.append("potential_secret_detected")
            reasons.append("Potential secret or private key header detected in PR diff.")

        # ------------------------------------------------------------------
        # 3. Assemble final PolicyDecision
        # ------------------------------------------------------------------

        status: VerdictStatus
        if immutable_block:
            status = "BLOCK"
        elif warn_triggered:
            status = "WARN"
        else:
            status = "PASS"

        return PolicyDecision(
            status=status,
            immutable_block=immutable_block,
            floor_risk_score=floor_risk_score,
            reasons=reasons,
            triggered_rules=triggered_rules,
        )


def apply_policy_floor(verdict: ForensicVerdict, decision: PolicyDecision) -> ForensicVerdict:
    """Enforce deterministic PolicyDecision floors on any LLM or fallback ForensicVerdict."""
    updated = verdict.model_copy(deep=True)
    updated.scope_disclaimer = updated.scope_disclaimer.strip() or DEFAULT_SCOPE_DISCLAIMER
    override_applied = updated.policy_override_applied

    if decision.immutable_block or decision.status == "BLOCK":
        if updated.status != "BLOCK":
            updated.status = "BLOCK"
            override_applied = True
        if updated.risk_score < decision.floor_risk_score:
            updated.risk_score = decision.floor_risk_score
            override_applied = True
        updated.policy_locked = True
    elif decision.status == "WARN":
        if updated.status == "PASS":
            updated.status = "WARN"
            override_applied = True
        if updated.risk_score < decision.floor_risk_score:
            updated.risk_score = decision.floor_risk_score
            override_applied = True
        updated.policy_locked = False
    else:
        updated.policy_locked = False

    updated.policy_override_applied = override_applied
    return updated
