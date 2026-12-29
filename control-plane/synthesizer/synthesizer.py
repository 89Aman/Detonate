"""Stage 3B Forensic Synthesizer with immutable Policy Gate floor enforcement."""

from __future__ import annotations

from typing import Any

from control_plane.config import Settings
from control_plane.policy.gate import apply_policy_floor
from control_plane.schemas.telemetry import DetonationTelemetry
from control_plane.schemas.triage import PrContext, TriagePlan
from control_plane.schemas.verdict import (
    DEFAULT_SCOPE_DISCLAIMER,
    FindingSeverity,
    FindingSource,
    ForensicFinding,
    ForensicVerdict,
    PolicyDecision,
    VerdictStatus,
)
from control_plane.synthesizer.llm_client import MultiProviderLlmClient
from control_plane.synthesizer.prompts import (
    SYNTHESIZER_SYSTEM_PROMPT,
    build_synthesizer_user_prompt,
)

_NITPICK_CATEGORIES = frozenset({"style", "formatting", "nit", "nitpick", "naming", "docstring"})
_VALID_SOURCES: set[str] = {"STATIC", "RUNTIME", "CORRELATED"}
_VALID_SEVERITIES: set[str] = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
_VALID_STATUSES: set[str] = {"PASS", "WARN", "BLOCK"}


def _build_deterministic_findings(
    triage: TriagePlan,
    telemetry: DetonationTelemetry | None,
) -> list[ForensicFinding]:
    """Synthesize evidence-grounded [STATIC], [RUNTIME], and [CORRELATED] findings deterministically."""
    findings: list[ForensicFinding] = []

    network_flag = next(
        (f for f in triage.static_flags if f.kind in {"outbound_network_added", "env_or_credential_access"}),
        None,
    )
    exec_flag = next(
        (f for f in triage.static_flags if f.kind in {"subprocess_or_eval_added", "obfuscated_payload_added"}),
        None,
    )

    # 1. Pre-LLM secret findings ([STATIC])
    for sf in triage.secret_findings:
        findings.append(
            ForensicFinding(
                source="STATIC",
                severity="CRITICAL" if sf.confidence == "CONFIRMED" else "HIGH",
                category="security",
                title=f"Exposed {sf.secret_type} in PR diff",
                evidence=f"Detected {sf.secret_type} ({sf.matched_text_masked}) in {sf.file_path}:{sf.line_number or 1}.",
                file_path=sf.file_path,
                line=sf.line_number,
                remediation="Remove the credential from git history, rotate the key immediately, and load via secret manager.",
            )
        )

    # 2. Prompt injection signals ([STATIC])
    for signal in triage.prompt_injection_signals:
        findings.append(
            ForensicFinding(
                source="STATIC",
                severity="HIGH",
                category="security",
                title="Prompt-injection / adversarial instruction override detected",
                evidence=signal,
                file_path=signal.split(":", 1)[0] if ":" in signal else None,
                line=None,
                remediation="Remove hidden instructions or Unicode bidi/zero-width control characters from PR metadata and diff.",
            )
        )

    if telemetry is not None:
        # 3. Honey-canary events ([CORRELATED] if linked to static flag, else [RUNTIME])
        for ev in telemetry.canary_events:
            correlated_file = network_flag.file if network_flag else (exec_flag.file if exec_flag else None)
            source: FindingSource = "CORRELATED" if correlated_file else "RUNTIME"
            findings.append(
                ForensicFinding(
                    source=source,
                    severity="CRITICAL",
                    category="supply_chain",
                    title=f"Honey-canary secret '{ev.canary_name}' exfiltrated via {ev.channel}",
                    evidence=(
                        f"Canary {ev.canary_name} ({ev.encoding}) observed on {ev.channel}"
                        + (f" -> {ev.destination}" if ev.destination else "")
                        + (f" (correlated with static flag in {correlated_file})" if correlated_file else "")
                    ),
                    file_path=correlated_file,
                    line=None,
                    remediation="Block and reject this PR. Audit all dependency hooks, test fixtures, and module imports.",
                )
            )

        # 4. Unapproved sinkhole requests ([CORRELATED] or [RUNTIME])
        for req in telemetry.sinkhole_requests:
            if req.approved:
                continue
            correlated_file = network_flag.file if network_flag else None
            source = "CORRELATED" if correlated_file else "RUNTIME"
            canary_note = f"; matched canaries: {', '.join(req.matched_canaries)}" if req.matched_canaries else ""
            findings.append(
                ForensicFinding(
                    source=source,
                    severity="CRITICAL" if req.matched_canaries else "HIGH",
                    category="supply_chain",
                    title=f"Unapproved outbound {req.scheme.upper()} request to {req.host}:{req.port}",
                    evidence=(
                        f"{req.method} {req.scheme}://{req.host}:{req.port}{req.path} "
                        f"({req.telemetry_mode}){canary_note}"
                    ),
                    file_path=correlated_file,
                    line=None,
                    remediation="Remove unauthorized outbound network calls from tests, build hooks, and module imports.",
                )
            )

        # 5. Forbidden FS mutations ([RUNTIME])
        for entry in telemetry.fs_diff:
            if entry.forbidden or entry.persistence_hit or entry.change_type == "deleted":
                if entry.change_type == "deleted" and any(
                    seg in entry.path for seg in ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache")
                ):
                    continue
                findings.append(
                    ForensicFinding(
                        source="RUNTIME",
                        severity="CRITICAL" if entry.persistence_hit or entry.forbidden else "HIGH",
                        category="supply_chain",
                        title=f"Forbidden filesystem {entry.change_type}: {entry.path}",
                        evidence=(
                            f"Path '{entry.path}' was {entry.change_type} during detonation "
                            f"(forbidden={entry.forbidden}, persistence_hit={entry.persistence_hit})."
                        ),
                        file_path=entry.path,
                        line=None,
                        remediation="Block PR and remove unauthorized filesystem writes or persistence mechanisms.",
                    )
                )

        # 6. Failed CoW rewind ([RUNTIME])
        if triage.detonation_required and not telemetry.rewind_verified:
            findings.append(
                ForensicFinding(
                    source="RUNTIME",
                    severity="CRITICAL",
                    category="runtime",
                    title="Execution chamber CoW rewind verification failed",
                    evidence="Post-execution workspace rewind or sentinel verification did not pass.",
                    file_path=None,
                    line=None,
                    remediation="Quarantine execution chamber and inspect host sandbox integrity before re-enabling.",
                )
            )

        # 7. Runtime test failures ([CORRELATED] if linked to modified Python file, else [RUNTIME])
        if (
            telemetry.test_summary.failed > 0
            or telemetry.test_summary.errors > 0
            or telemetry.exit_code != 0
        ):
            changed_py_files = [p for p in triage.valid_diff_lines if p.endswith(".py")]
            corr_file = changed_py_files[0] if changed_py_files else None
            corr_line = (
                triage.valid_diff_lines[corr_file][0]
                if corr_file and triage.valid_diff_lines.get(corr_file)
                else None
            )
            failure_source: FindingSource = "CORRELATED" if corr_file else "RUNTIME"
            corr_note = f" Correlated with modified file {corr_file}:{corr_line}." if corr_file else ""
            findings.append(
                ForensicFinding(
                    source=failure_source,
                    severity="HIGH",
                    category="bug",
                    title="Sandboxed test execution failed",
                    evidence=(
                        f"Exit code {telemetry.exit_code}: {telemetry.test_summary.passed} passed, "
                        f"{telemetry.test_summary.failed} failed, {telemetry.test_summary.errors} errors. "
                        f"{telemetry.test_summary.summary_text}{corr_note}"
                    ).strip(),
                    file_path=corr_file,
                    line=corr_line,
                    remediation="Fix the failing code paths and verify all tests pass locally before merging.",
                )
            )

        # 8. Timeout ([RUNTIME])
        if telemetry.timed_out:
            findings.append(
                ForensicFinding(
                    source="RUNTIME",
                    severity="HIGH",
                    category="runtime",
                    title="Isolated detonation timed out",
                    evidence=f"Sandbox execution exceeded timeout ({telemetry.duration_ms:.0f} ms).",
                    file_path=None,
                    line=None,
                    remediation="Investigate infinite loops, deadlocks, or stalling network calls in PR code.",
                )
            )

    # 9. High-severity static flags not already covered ([STATIC])
    for flag in triage.static_flags:
        if flag.kind in {"prompt_injection_comment", "prompt_injection_phrase", "unicode_obfuscation"}:
            continue
        if flag.severity in {"HIGH", "CRITICAL"}:
            findings.append(
                ForensicFinding(
                    source="STATIC",
                    severity=flag.severity,
                    category="security",
                    title=f"Static risk flag ({flag.kind}) in {flag.file}",
                    evidence=flag.detail,
                    file_path=flag.file,
                    line=flag.line,
                    remediation="Review this high-risk primitive carefully to ensure it is strictly necessary and safely bounded.",
                )
            )

    return findings


def _validate_and_filter_llm_findings(
    raw_findings: Any,
    valid_diff_lines: dict[str, list[int]],
) -> list[ForensicFinding]:
    """Pass-2 deterministic verifier: validate schema, drop nitpicks, and clamp/check citations."""
    if not isinstance(raw_findings, list):
        return []

    verified: list[ForensicFinding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        category = str(item.get("category", "security")).strip().lower()
        if category in _NITPICK_CATEGORIES:
            continue

        source_raw = str(item.get("source", "STATIC")).strip().upper()
        source: FindingSource = source_raw if source_raw in _VALID_SOURCES else "STATIC"  # type: ignore[assignment]

        sev_raw = str(item.get("severity", "MEDIUM")).strip().upper()
        severity: FindingSeverity = sev_raw if sev_raw in _VALID_SEVERITIES else "MEDIUM"  # type: ignore[assignment]

        title = str(item.get("title", "")).strip()
        evidence = str(item.get("evidence", "")).strip()
        if not title or not evidence:
            continue

        file_path = item.get("file_path")
        file_path_str = str(file_path).strip() if isinstance(file_path, str) and file_path.strip() else None
        line_val = item.get("line")
        line_num = int(line_val) if isinstance(line_val, int) and line_val > 0 else None

        # Pass-2 fact-check: discard hallucinated STATIC file/line citations when diff lines exist
        if source == "STATIC" and file_path_str and valid_diff_lines:
            allowed_lines = valid_diff_lines.get(file_path_str)
            if allowed_lines is None:
                continue
            if line_num is not None and allowed_lines and line_num not in allowed_lines:
                # Clamp to nearest valid line if within 3 lines, else drop line number
                nearest = min(allowed_lines, key=lambda ln: abs(ln - line_num))
                line_num = nearest if abs(nearest - line_num) <= 3 else None

        verified.append(
            ForensicFinding(
                source=source,
                severity=severity,
                category=category or "security",
                title=title[:200],
                evidence=evidence[:1000],
                file_path=file_path_str,
                line=line_num,
                remediation=str(item.get("remediation", "")).strip()[:500],
            )
        )
    return verified


def _build_deterministic_summary(
    policy: PolicyDecision,
    triage: TriagePlan,
    telemetry: DetonationTelemetry | None,
) -> str:
    if policy.status == "BLOCK":
        reasons = "; ".join(policy.reasons) if policy.reasons else "Deterministic security policy triggered."
        return f"BLOCKED by Deterministic Policy Gate (immutable): {reasons}"
    if policy.status == "WARN":
        reasons = "; ".join(policy.reasons) if policy.reasons else "Suspicious or failing behavior observed."
        return f"WARNING raised during forensic verification: {reasons}"
    if not triage.detonation_required:
        return f"PASS: {triage.skip_reason or 'Provably benign documentation or comment-only diff.'}"
    if telemetry is not None:
        return (
            f"PASS: Isolated detonation completed in {telemetry.duration_ms:.0f} ms "
            f"(rewind {telemetry.rewind_ms:.0f} ms, {telemetry.test_summary.passed} tests passed) "
            "with zero canary hits, zero unapproved egress, and clean filesystem diff."
        )
    return "PASS: No security or runtime anomalies detected."


class ForensicSynthesizer:
    """Stage 3B Forensic Synthesizer producing policy-floor-enforced ForensicVerdict."""

    def __init__(
        self,
        settings: Settings,
        llm_client: MultiProviderLlmClient | None = None,
    ) -> None:
        self.settings = settings
        self.llm_client = llm_client or MultiProviderLlmClient(settings)

    async def synthesize(
        self,
        *,
        pr: PrContext,
        triage: TriagePlan,
        telemetry: DetonationTelemetry | None,
        policy: PolicyDecision,
    ) -> ForensicVerdict:
        """Synthesize final ForensicVerdict and enforce immutable Policy Gate floors."""
        det_findings = _build_deterministic_findings(triage, telemetry)

        llm_payload: dict[str, Any] | None = None
        if self.llm_client.is_configured:
            user_prompt = build_synthesizer_user_prompt(
                pr=pr,
                triage=triage,
                telemetry=telemetry,
                policy=policy,
            )
            llm_payload = await self.llm_client.complete_json(
                system_prompt=SYNTHESIZER_SYSTEM_PROMPT,
                user_prompt=user_prompt,
            )

        if llm_payload is not None:
            raw_status = str(llm_payload.get("status", policy.status)).strip().upper()
            llm_status: VerdictStatus = raw_status if raw_status in _VALID_STATUSES else policy.status  # type: ignore[assignment]
            raw_score = llm_payload.get("risk_score", policy.floor_risk_score)
            try:
                llm_score = max(0, min(100, int(raw_score)))
            except (TypeError, ValueError):
                llm_score = policy.floor_risk_score

            llm_summary = str(llm_payload.get("summary", "")).strip() or _build_deterministic_summary(
                policy, triage, telemetry
            )
            llm_findings = _validate_and_filter_llm_findings(
                llm_payload.get("findings", []), triage.valid_diff_lines
            )

            # Merge deterministic findings first, then unique LLM findings
            seen_titles = {f.title.lower() for f in det_findings}
            merged_findings = list(det_findings)
            for finding in llm_findings:
                if finding.title.lower() not in seen_titles:
                    seen_titles.add(finding.title.lower())
                    merged_findings.append(finding)

            candidate = ForensicVerdict(
                status=llm_status,
                policy_locked=policy.immutable_block,
                risk_score=llm_score,
                summary=llm_summary,
                findings=merged_findings,
                scope_disclaimer=DEFAULT_SCOPE_DISCLAIMER,
                synthesizer_mode="llm",
                policy_override_applied=False,
            )
        else:
            candidate = ForensicVerdict(
                status=policy.status,
                policy_locked=policy.immutable_block,
                risk_score=max(policy.floor_risk_score, triage.risk_score if policy.status != "PASS" else 0),
                summary=_build_deterministic_summary(policy, triage, telemetry),
                findings=det_findings,
                scope_disclaimer=DEFAULT_SCOPE_DISCLAIMER,
                synthesizer_mode="deterministic_fallback",
                policy_override_applied=False,
            )

        # CRITICAL INVARIANT: Always enforce immutable Policy Gate floor post-synthesis
        return apply_policy_floor(candidate, policy)
