"""3-Stage Forensic Pipeline Orchestrator (Stage 1 -> Stage 2 -> Stage 3A -> Stage 3B)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import json
import time
import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from control_plane.backends.base import BackendQuarantinedError, ExecutionBackend
from control_plane.config import Settings
from control_plane.db import Database, utc_now
from control_plane.logging import bind_log_context, get_correlation_id, get_logger
from control_plane.policy.gate import PolicyGate
from control_plane.schemas.api import RunDetail, RunEventRecord
from control_plane.schemas.telemetry import DetonationTelemetry
from control_plane.schemas.triage import PrContext, TriagePlan
from control_plane.schemas.verdict import ForensicFinding, ForensicVerdict, PolicyDecision
from control_plane.specialists.agents import SpecialistPanel, SpecialistReviewResult
from control_plane.synthesizer.synthesizer import ForensicSynthesizer
from control_plane.triage.planner import TriageEngine

logger = get_logger(__name__)

GitHubPublisher = Callable[
    [PrContext, TriagePlan, DetonationTelemetry | None, PolicyDecision, ForensicVerdict],
    Awaitable[dict[str, Any] | None],
]


class ForensicOrchestrator:
    """Coordinates Stage 1 Triage, Stage 2 Isolated Detonation, Stage 3A Policy Gate, and Stage 3B Synthesizer."""

    def __init__(
        self,
        *,
        db: Database,
        settings: Settings,
        backend: ExecutionBackend,
        triage_engine: TriageEngine | None = None,
        policy_gate: PolicyGate | None = None,
        synthesizer: ForensicSynthesizer | None = None,
        specialist_panel: SpecialistPanel | None = None,
        github_publisher: GitHubPublisher | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self.backend = backend
        self.triage_engine = triage_engine or TriageEngine()
        self.policy_gate = policy_gate or PolicyGate()
        self.synthesizer = synthesizer or ForensicSynthesizer(settings)
        self.specialist_panel = specialist_panel or SpecialistPanel(settings)
        self.github_publisher = github_publisher
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any] | None]]] = defaultdict(list)

    def subscribe(self, run_id: str) -> asyncio.Queue[dict[str, Any] | None]:
        """Register an SSE subscriber queue for a run."""
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=256)
        self._subscribers[run_id].append(queue)
        return queue

    def unsubscribe(self, run_id: str, queue: asyncio.Queue[dict[str, Any] | None]) -> None:
        """Remove an SSE subscriber queue."""
        queues = self._subscribers.get(run_id)
        if not queues:
            return
        if queue in queues:
            queues.remove(queue)
        if not queues:
            self._subscribers.pop(run_id, None)

    async def _publish_sse(self, run_id: str, event: dict[str, Any] | None) -> None:
        for queue in list(self._subscribers.get(run_id, [])):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                continue

    async def emit_event(
        self,
        run_id: str,
        *,
        stage: str,
        severity: str,
        event_type: str,
        summary: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Persist a pipeline event to SQLite and broadcast to SSE listeners."""
        event = await self.db.append_event(
            run_id,
            stage=stage,
            severity=severity,
            event_type=event_type,
            summary=summary,
            payload=payload,
        )
        await self._publish_sse(run_id, event)
        return event

    async def _build_run_detail(self, run_id: str) -> RunDetail:
        row = await self.db.get_run(run_id)
        if not row:
            raise KeyError(f"Run not found: {run_id}")
        return RunDetail(
            id=row["id"],
            repo=row["repo"],
            pr_number=int(row["pr_number"]),
            head_sha=row["head_sha"],
            base_sha=row.get("base_sha", ""),
            pr_title=row.get("pr_title", ""),
            pr_author=row.get("pr_author", ""),
            author_association=row.get("author_association", "NONE"),
            is_fork=bool(row.get("is_fork", False)),
            state=row["state"],
            verdict=row.get("verdict"),
            policy_locked=bool(row.get("policy_locked", False)),
            risk_score=row.get("risk_score"),
            timings_ms=row.get("timings_ms"),
            correlation_id=row.get("correlation_id", ""),
            created_at=row["created_at"],
            completed_at=row.get("completed_at"),
            triage=TriagePlan.model_validate(row["triage"]) if row.get("triage") else None,
            telemetry=(
                DetonationTelemetry.model_validate(row["telemetry"])
                if row.get("telemetry")
                else None
            ),
            policy=PolicyDecision.model_validate(row["policy"]) if row.get("policy") else None,
            verdict_detail=(
                ForensicVerdict.model_validate(row["verdict_detail"])
                if row.get("verdict_detail")
                else None
            ),
            error_code=row.get("error_code"),
            error_detail=row.get("error_detail"),
            github_check_run_id=row.get("github_check_run_id"),
            github_comment_id=row.get("github_comment_id"),
            events=[RunEventRecord.model_validate(ev) for ev in row.get("events", [])],
        )

    async def execute_run(
        self,
        *,
        pr: PrContext,
        run_id: str | None = None,
        baseline_dir: Path | None = None,
        tarball_bytes: bytes | None = None,
        patch_files: dict[str, str] | None = None,
        correlation_id: str = "",
        publish_to_github: bool = False,
        delivery_id: str | None = None,
        installation_id: int | None = None,
    ) -> RunDetail:
        """Execute the full 3-stage forensic pipeline and persist all artifacts."""
        rid = run_id or f"run-{uuid.uuid4().hex[:12]}"
        cid = correlation_id or get_correlation_id() or uuid.uuid4().hex
        bind_log_context(
            run_id=rid,
            repo=pr.repo,
            pr_number=pr.pr_number,
            head_sha=pr.head_sha,
            stage="init",
        )
        t_start = time.perf_counter()

        existing = await self.db.get_run(rid)
        if existing is None:
            await self.db.create_run(
                run_id=rid,
                repo=pr.repo,
                pr_number=pr.pr_number,
                head_sha=pr.head_sha,
                base_sha=pr.base_sha,
                pr_title=pr.title,
                pr_author=pr.author,
                author_association=pr.author_association,
                is_fork=pr.is_fork,
                correlation_id=cid,
            )

        if delivery_id is not None:
            await self.db.record_idempotency_key(
                repo=pr.repo,
                pr_number=pr.pr_number,
                head_sha=pr.head_sha,
                run_id=rid,
                delivery_id=delivery_id,
                status="active",
            )

        triage: TriagePlan | None = None
        telemetry: DetonationTelemetry | None = None
        specialist_review: SpecialistReviewResult | None = None
        policy: PolicyDecision | None = None
        verdict: ForensicVerdict | None = None

        try:
            # ------------------------------------------------------------------
            # Stage 1: Deterministic Triage
            # ------------------------------------------------------------------
            bind_log_context(stage="triage")
            await self.db.update_run(rid, state="triaging")
            await self.emit_event(
                rid,
                stage="triage",
                severity="INFO",
                event_type="triage_started",
                summary=f"Starting Stage 1 deterministic triage for {pr.repo}#{pr.pr_number}.",
            )

            triage = self.triage_engine.plan(pr)
            await self.db.update_run(rid, triage_json=triage.model_dump())
            await self.emit_event(
                rid,
                stage="triage",
                severity="HIGH" if triage.secret_findings or triage.prompt_injection_signals else "INFO",
                event_type="triage_completed",
                summary=(
                    f"Triage finished in {triage.triage_ms:.1f} ms "
                    f"(detonation_required={triage.detonation_required}, risk_score={triage.risk_score})."
                ),
                payload={
                    "detonation_required": triage.detonation_required,
                    "risk_signals": triage.risk_signals,
                    "triage_ms": triage.triage_ms,
                },
            )

            # ------------------------------------------------------------------
            # Stage 2: Isolated Execution-Plane Detonation & Parallel Specialists
            # ------------------------------------------------------------------
            if triage.detonation_required:
                bind_log_context(stage="detonate")
                if await self.db.is_chamber_quarantined():
                    raise BackendQuarantinedError(
                        "Execution chamber is currently quarantined after a prior rewind/sentinel failure."
                    )

                await self.db.update_run(rid, state="detonating")
                await self.emit_event(
                    rid,
                    stage="detonate",
                    severity="INFO",
                    event_type="detonation_started",
                    summary=f"Launching isolated detonation ({len(triage.targeted_commands)} command(s)).",
                    payload={"commands": triage.targeted_commands, "triage_tier": triage.triage_tier},
                )

                async def _on_backend_event(ev: dict[str, Any]) -> None:
                    sev = str(ev.get("severity", "INFO")).upper()
                    if sev not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                        sev = "INFO"
                    await self.emit_event(
                        rid,
                        stage=str(ev.get("stage", "detonate")),
                        severity=sev,
                        event_type=str(ev.get("kind") or ev.get("event_type") or "sandbox_event"),
                        summary=str(ev.get("summary") or ev.get("message") or "Sandbox event"),
                        payload=ev,
                    )

                async def _run_detonation() -> DetonationTelemetry:
                    try:
                        return await self.backend.detonate(
                            plan=triage,
                            baseline_dir=baseline_dir,
                            tarball_bytes=tarball_bytes,
                            patch_files=patch_files,
                            command_timeout_s=self.settings.command_timeout_seconds,
                            total_timeout_s=self.settings.detonation_timeout_seconds,
                            on_event=_on_backend_event,
                        )
                    except BackendQuarantinedError as exc:
                        await self.db.set_chamber_quarantined(True, str(exc))
                        await self.emit_event(
                            rid,
                            stage="rewind",
                            severity="CRITICAL",
                            event_type="chamber_quarantined",
                            summary=f"Chamber quarantined: {exc}",
                        )
                        raise

                if triage.triage_tier == 2:
                    telemetry, specialist_review = await asyncio.gather(
                        _run_detonation(),
                        self.specialist_panel.review(pr, triage),
                    )
                else:
                    telemetry = await _run_detonation()
                    specialist_review = await self.specialist_panel.review(pr, triage)

                if not telemetry.rewind_verified:
                    await self.db.set_chamber_quarantined(
                        True, f"Rewind verification failed during run {rid}."
                    )
                    await self.emit_event(
                        rid,
                        stage="rewind",
                        severity="CRITICAL",
                        event_type="chamber_quarantined",
                        summary="CoW rewind verification failed; chamber has been quarantined.",
                    )

                await self.db.update_run(rid, telemetry_json=telemetry.model_dump())
                await self.emit_event(
                    rid,
                    stage="detonate",
                    severity="CRITICAL" if telemetry.canary_events or telemetry.sinkhole_requests else "INFO",
                    event_type="detonation_completed",
                    summary=(
                        f"Detonation finished in {telemetry.duration_ms:.0f} ms "
                        f"(rewind={telemetry.rewind_ms:.0f} ms, verified={telemetry.rewind_verified}, "
                        f"canaries={len(telemetry.canary_events)}, sinkhole={len(telemetry.sinkhole_requests)})."
                    ),
                    payload={
                        "duration_ms": telemetry.duration_ms,
                        "rewind_ms": telemetry.rewind_ms,
                        "rewind_verified": telemetry.rewind_verified,
                        "exit_code": telemetry.exit_code,
                    },
                )
            else:
                await self.emit_event(
                    rid,
                    stage="detonate",
                    severity="INFO",
                    event_type="detonation_skipped",
                    summary=triage.skip_reason or "Detonation skipped for provably benign diff.",
                )
                specialist_review = await self.specialist_panel.review(pr, triage)

            # ------------------------------------------------------------------
            # Stage 3A: Deterministic Policy Gate (BEFORE LLM)
            # ------------------------------------------------------------------
            bind_log_context(stage="policy")
            await self.db.update_run(rid, state="analyzing")
            policy = self.policy_gate.evaluate(triage, telemetry)
            await self.db.update_run(rid, policy_json=policy.model_dump())
            await self.emit_event(
                rid,
                stage="policy",
                severity="CRITICAL" if policy.immutable_block else ("HIGH" if policy.status == "WARN" else "INFO"),
                event_type="policy_evaluated",
                summary=(
                    f"Policy Gate verdict: {policy.status} "
                    f"(immutable_block={policy.immutable_block}, rules={policy.triggered_rules})."
                ),
                payload=policy.model_dump(),
            )

            # ------------------------------------------------------------------
            # Stage 3B: Forensic Synthesizer (Immutable Floor Enforced)
            # ------------------------------------------------------------------
            bind_log_context(stage="synthesize")
            verdict = await self.synthesizer.synthesize(
                pr=pr,
                triage=triage,
                telemetry=telemetry,
                policy=policy,
            )

            # Correlate specialist findings with runtime telemetry & generate plain-English headline
            if specialist_review and specialist_review.findings:
                existing_titles = {f.title.lower() for f in verdict.findings}
                has_runtime_alert = bool(
                    telemetry and (telemetry.canary_events or telemetry.sinkhole_requests)
                )
                for sf in specialist_review.findings:
                    if sf.title.lower() in existing_titles:
                        continue
                    source = "CORRELATED" if (has_runtime_alert and sf.agent == "security") else "STATIC"
                    verdict.findings.append(
                        ForensicFinding(
                            source=source,
                            severity=sf.severity,
                            category=sf.category,
                            title=sf.title,
                            evidence=sf.explanation,
                            file_path=sf.file_path or None,
                            line=sf.line_start,
                            remediation=sf.suggested_patch,
                        )
                    )

            if not verdict.summary_headline:
                if verdict.status == "BLOCK":
                    verdict.summary_headline = (
                        "Blocked: This pull request triggered critical security or safety checks."
                    )
                elif verdict.status == "WARN":
                    verdict.summary_headline = (
                        "Needs a look: Potential issues were found that should be reviewed before merging."
                    )
                else:
                    verdict.summary_headline = "Safe to merge: No security or logic issues were found."

            # Persist structured pr_findings and sandbox_logs
            if hasattr(self.db, "save_pr_findings"):
                finding_rows: list[dict[str, Any]] = []
                if specialist_review:
                    for idx, sf in enumerate(specialist_review.findings):
                        finding_rows.append(
                            {
                                "id": f"{rid}_spec_{idx}",
                                "agent": sf.agent,
                                "file_path": sf.file_path,
                                "line_start": sf.line_start,
                                "line_end": sf.line_end,
                                "severity": sf.severity,
                                "confidence": sf.confidence,
                                "category": sf.category,
                                "title": sf.title,
                                "explanation": sf.explanation,
                                "suggested_patch": sf.suggested_patch,
                                "source": "STATIC",
                            }
                        )
                for idx, vf in enumerate(verdict.findings):
                    finding_rows.append(
                        {
                            "id": f"{rid}_verdict_{idx}",
                            "agent": "synthesizer",
                            "file_path": vf.file_path or "",
                            "line_start": vf.line,
                            "line_end": vf.line,
                            "severity": vf.severity,
                            "confidence": 0.95 if vf.source in {"RUNTIME", "CORRELATED"} else 0.85,
                            "category": vf.category,
                            "title": vf.title,
                            "explanation": vf.evidence,
                            "suggested_patch": vf.remediation,
                            "source": vf.source,
                        }
                    )
                if finding_rows:
                    await self.db.save_pr_findings(rid, finding_rows)

            if telemetry is not None and hasattr(self.db, "save_sandbox_logs"):
                await self.db.save_sandbox_logs(
                    rid,
                    [
                        {
                            "id": f"{rid}_telemetry",
                            "log_type": "telemetry_summary",
                            "exit_code": telemetry.exit_code,
                            "duration_ms": telemetry.duration_ms,
                            "rewind_ms": telemetry.rewind_ms,
                            "rewind_verified": telemetry.rewind_verified,
                            "canary_count": len(telemetry.canary_events),
                            "sinkhole_count": len(telemetry.sinkhole_requests),
                            "stdout": telemetry.stdout_tail[:4000],
                            "stderr": telemetry.stderr_tail[:4000],
                        }
                    ],
                )

            if hasattr(self.db, "upload_forensic_bundle"):
                try:
                    bundle_payload = {
                        "run_id": rid,
                        "repo": pr.repo,
                        "pr_number": pr.pr_number,
                        "head_sha": pr.head_sha,
                        "triage": triage.model_dump(),
                        "policy": policy.model_dump(),
                        "verdict": verdict.model_dump(),
                        "telemetry": telemetry.model_dump() if telemetry else None,
                    }
                    raw_bundle = json.dumps(bundle_payload, sort_keys=True).encode("utf-8")
                    signing_key = (self.settings.session_signing_key or "dev-ephemeral-signing-key").encode("utf-8")
                    sig = hmac.new(signing_key, raw_bundle, hashlib.sha256).hexdigest()
                    signed_bundle = json.dumps({"payload": bundle_payload, "signature_hmac_sha256": sig}).encode("utf-8")
                    inst_id = pr.repo.split("/")[0] if "/" in pr.repo else "default"
                    await self.db.upload_forensic_bundle(inst_id, rid, signed_bundle)
                except Exception as exc:
                    logger.warning("Forensic bundle upload skipped/failed for %s: %s", rid, exc)

            total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            timings = {
                "triage_ms": triage.triage_ms,
                "duration_ms": telemetry.duration_ms if telemetry else 0.0,
                "rewind_ms": telemetry.rewind_ms if telemetry else 0.0,
                "total_ms": total_ms,
            }
            final_state = "timed_out" if (telemetry is not None and telemetry.timed_out) else "completed"

            await self.db.update_run(
                rid,
                state=final_state,
                verdict=verdict.status,
                policy_locked=verdict.policy_locked,
                risk_score=verdict.risk_score,
                verdict_json=verdict.model_dump(),
                timings_json=timings,
                completed_at=utc_now(),
            )
            if delivery_id is not None:
                await self.db.update_idempotency_status(pr.repo, pr.pr_number, pr.head_sha, "completed")

            await self.emit_event(
                rid,
                stage="synthesize",
                severity="CRITICAL" if verdict.status == "BLOCK" else ("HIGH" if verdict.status == "WARN" else "INFO"),
                event_type="run_completed",
                summary=f"Final verdict: {verdict.status} (risk_score={verdict.risk_score}, mode={verdict.synthesizer_mode}).",
                payload={"verdict": verdict.status, "risk_score": verdict.risk_score, "timings_ms": timings},
            )

            # ------------------------------------------------------------------
            # Optional GitHub Check Run & Idempotent PR Comment Publication
            # ------------------------------------------------------------------
            if publish_to_github and self.github_publisher is not None:
                try:
                    sig = inspect.signature(self.github_publisher)
                    params = sig.parameters
                    accepts_install = "installation_id" in params or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
                    )
                    if accepts_install:
                        pub_result = await self.github_publisher(
                            pr,
                            triage,
                            telemetry,
                            policy,
                            verdict,
                            installation_id=installation_id,
                        )
                    else:
                        pub_result = await self.github_publisher(pr, triage, telemetry, policy, verdict)
                    if isinstance(pub_result, dict):
                        updates: dict[str, Any] = {}
                        if pub_result.get("check_run_id"):
                            updates["github_check_run_id"] = int(pub_result["check_run_id"])
                        if pub_result.get("comment_id"):
                            updates["github_comment_id"] = int(pub_result["comment_id"])
                        if updates:
                            await self.db.update_run(rid, **updates)
                except Exception as exc:
                    logger.warning(
                        "GitHub publication failed; run verdict preserved",
                        extra={"run_id": rid, "error": str(exc)},
                    )

            return await self._build_run_detail(rid)

        except Exception as exc:
            logger.exception("Forensic run failed", extra={"run_id": rid, "error": str(exc)})
            await self.db.update_run(
                rid,
                state="failed",
                error_code=type(exc).__name__,
                error_detail=str(exc)[:1000],
                completed_at=utc_now(),
            )
            await self.emit_event(
                rid,
                stage="error",
                severity="CRITICAL",
                event_type="run_failed",
                summary=f"Run failed: {exc}",
            )
            return await self._build_run_detail(rid)
        finally:
            await self._publish_sse(rid, None)


# Convenient alias for callers expecting `Orchestrator`
Orchestrator = ForensicOrchestrator
