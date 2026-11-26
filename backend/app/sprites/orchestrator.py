"""Dual-parallel Detonate orchestrator with guaranteed try/finally CoW checkpoint rewind."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from app.config import Settings
from app.connectors.github import GitHubConnector
from app.connectors.llm import OpenRouterConnector
from app.db import Database, utc_now
from app.models import ForensicReport, RewindProof
from app.security.sanitizer import strip_ansi_and_controls
from app.security.triage import triage_pr
from app.sprites.client import SpritesClientAdapter


class ChamberBusyError(RuntimeError):
    pass


class ChamberQuarantinedError(RuntimeError):
    pass


class DetonationOrchestrator:
    def __init__(
        self,
        *,
        settings: Settings,
        db: Database,
        github: GitHubConnector,
        llm: OpenRouterConnector,
        sprites: SpritesClientAdapter,
    ) -> None:
        self.settings = settings
        self.db = db
        self.github = github
        self.llm = llm
        self.sprites = sprites
        self.lock = asyncio.Lock()
        self.active_detonation_id: str | None = None
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any] | None]]] = {}

    def subscribe(self, detonation_id: str) -> asyncio.Queue[dict[str, Any] | None]:
        q: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self._subscribers.setdefault(detonation_id, []).append(q)
        return q

    def unsubscribe(self, detonation_id: str, q: asyncio.Queue[dict[str, Any] | None]) -> None:
        subs = self._subscribers.get(detonation_id, [])
        if q in subs:
            subs.remove(q)

    async def _emit(
        self,
        detonation_id: str,
        *,
        phase: str,
        severity: str,
        kind: str,
        summary: str,
        payload: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> None:
        record = await self.db.append_event(
            detonation_id,
            phase=phase,
            severity=severity,
            kind=kind,
            summary=summary,
            payload=payload,
            ts=ts,
        )
        for q in list(self._subscribers.get(detonation_id, [])):
            await q.put(record)

    async def _close_subscribers(self, detonation_id: str) -> None:
        for q in list(self._subscribers.get(detonation_id, [])):
            await q.put(None)

    async def is_quarantined(self) -> bool:
        val = await self.db.get_system_flag("chamber_quarantined", "false")
        return val.lower() == "true"

    async def launch_detonation(
        self,
        *,
        detonation_id: str,
        owner: str,
        target_url: str,
        repo_owner: str,
        repo_name: str,
        pr_number: int,
        allow_pypi_fallback: bool,
    ) -> None:
        if await self.is_quarantined():
            raise ChamberQuarantinedError("chamber-detonate is quarantined pending restore verification")
        if self.lock.locked():
            raise ChamberBusyError(f"Another detonation ({self.active_detonation_id}) is already active")

        await self.lock.acquire()
        self.active_detonation_id = detonation_id
        await self.db.create_detonation(
            detonation_id=detonation_id,
            owner=owner,
            target_url=target_url,
            repo_owner=repo_owner,
            repo_name=repo_name,
            pr_number=pr_number,
            allow_pypi_fallback=allow_pypi_fallback,
        )
        asyncio.create_task(
            self._run_guarded(
                detonation_id=detonation_id,
                repo_owner=repo_owner,
                repo_name=repo_name,
                pr_number=pr_number,
                allow_pypi_fallback=allow_pypi_fallback,
            )
        )

    async def _run_guarded(
        self,
        *,
        detonation_id: str,
        repo_owner: str,
        repo_name: str,
        pr_number: int,
        allow_pypi_fallback: bool,
    ) -> None:
        try:
            await asyncio.wait_for(
                self._execute_pipeline(
                    detonation_id=detonation_id,
                    repo_owner=repo_owner,
                    repo_name=repo_name,
                    pr_number=pr_number,
                    allow_pypi_fallback=allow_pypi_fallback,
                ),
                timeout=float(self.settings.detonation_wall_timeout_s),
            )
        except asyncio.TimeoutError:
            await self.db.update_detonation(
                detonation_id,
                state="timed_out",
                error_code="WALL_TIMEOUT",
                error_detail=f"Detonation exceeded {self.settings.detonation_wall_timeout_s}s wall-clock cap.",
                completed_at=utc_now(),
            )
            await self._emit(
                detonation_id,
                phase="timed_out",
                severity="HIGH",
                kind="wall_timeout",
                summary=f"Run exceeded {self.settings.detonation_wall_timeout_s}s wall cap; rewinding chamber",
            )
            await self._force_safe_rewind(detonation_id)
        except Exception as exc:
            await self.db.update_detonation(
                detonation_id,
                state="failed",
                error_code="PIPELINE_ERROR",
                error_detail=str(exc)[:500],
                completed_at=utc_now(),
            )
            await self._emit(
                detonation_id,
                phase="failed",
                severity="HIGH",
                kind="pipeline_error",
                summary=f"Detonation error: {str(exc)[:240]}",
            )
            await self._force_safe_rewind(detonation_id)
        finally:
            await self._close_subscribers(detonation_id)
            self.active_detonation_id = None
            if self.lock.locked():
                self.lock.release()

    async def _force_safe_rewind(self, detonation_id: str) -> None:
        """Always relock network policy and rewind chamber on any error/timeout path."""
        try:
            await self.sprites.set_network_policy(self.settings.chamber_sprite_name, "locked")
        except Exception:
            pass
        try:
            proof = await self.sprites.restore_checkpoint_and_verify(
                sprite_name=self.settings.chamber_sprite_name,
                checkpoint_id=self.settings.pristine_base_checkpoint_id,
                expected_sentinel_sha256=self.settings.pristine_sentinel_sha256,
            )
            if not proof.sentinel_verified:
                await self.db.set_system_flag("chamber_quarantined", "true")
                await self._emit(
                    detonation_id,
                    phase="rewind",
                    severity="CRITICAL",
                    kind="chamber_quarantined",
                    summary="Sentinel verification failed after rewind; chamber quarantined",
                )
            else:
                await self._emit(
                    detonation_id,
                    phase="rewind",
                    severity="INFO",
                    kind="rewind_verified",
                    summary=f"Forced rewind restored pristine-base in {proof.restore_ms}ms",
                    payload=proof.model_dump(),
                )
        except Exception as exc:
            await self.db.set_system_flag("chamber_quarantined", "true")
            await self._emit(
                detonation_id,
                phase="rewind",
                severity="CRITICAL",
                kind="chamber_quarantined",
                summary=f"Restore failed ({exc}); chamber quarantined",
            )

    async def _execute_pipeline(
        self,
        *,
        detonation_id: str,
        repo_owner: str,
        repo_name: str,
        pr_number: int,
        allow_pypi_fallback: bool,
    ) -> None:
        t_wall = time.perf_counter()

        # 1. Fan-Out #1: Parallel PR metadata, raw tarball stream, and chamber wake
        await self.db.update_detonation(detonation_id, state="intaking")
        t_intake = time.perf_counter()
        pr_bundle = await self.github.get_pr_bundle(repo_owner, repo_name, pr_number)
        tarball_bytes, _ = await asyncio.gather(
            self.github.download_tarball_bytes(
                repo_owner, repo_name, pr_bundle.head_sha, self.settings.max_tarball_bytes
            ),
            self.sprites.wake_and_verify_sentinel(
                self.settings.chamber_sprite_name, self.settings.pristine_sentinel_sha256
            ),
        )
        intake_ms = int((time.perf_counter() - t_intake) * 1000)
        await self.db.update_detonation(
            detonation_id,
            pr_title=pr_bundle.pr_title,
            pr_author=pr_bundle.pr_author,
            head_sha=pr_bundle.head_sha,
            base_sha=pr_bundle.base_sha,
        )
        await self._emit(
            detonation_id,
            phase="intaking",
            severity="INFO",
            kind="intake_complete",
            summary=f"Fetched {len(pr_bundle.files)} files and {len(tarball_bytes) / 1024:.1f} KB raw tarball ({intake_ms}ms)",
            payload={"intake_ms": intake_ms, "tarball_bytes": len(tarball_bytes), "head_sha": pr_bundle.head_sha},
        )

        # 2. Deterministic Diff Triage (~15ms, 0 LLM calls)
        await self.db.update_detonation(detonation_id, state="triaging")
        triage = triage_pr(pr_bundle)
        await self.db.update_detonation(detonation_id, triage_json=triage.model_dump())
        await self._emit(
            detonation_id,
            phase="triaging",
            severity="HIGH" if triage.prompt_injection_patterns else "INFO",
            kind="triage_complete",
            summary=f"Deterministic triage: {len(triage.static_flags)} static flags ({triage.triage_ms}ms)",
            payload={"triage_ms": triage.triage_ms, "flags": len(triage.static_flags), "prompt_injections": triage.prompt_injection_patterns},
        )

        # 3. Single-Exec Detonation inside chamber-detonate (try/finally guarantees rewind)
        await self.db.update_detonation(detonation_id, state="detonating")
        await self.sprites.set_network_policy(self.settings.chamber_sprite_name, "locked")
        await self.sprites.upload_raw_tarball(self.settings.chamber_sprite_name, tarball_bytes)

        async def forward_harness_event(ev: dict) -> None:
            await self._emit(
                detonation_id,
                phase=str(ev.get("phase", "detonating")),
                severity=str(ev.get("severity", "INFO")),
                kind=str(ev.get("kind", "harness_event")),
                summary=strip_ansi_and_controls(str(ev.get("summary", "")), 400),
                payload=ev.get("data") or {},
                ts=ev.get("ts"),
            )

        chamber_started = True
        try:
            t_det = time.perf_counter()
            rc, report = await self.sprites.run_single_exec_streaming(
                sprite_name=self.settings.chamber_sprite_name,
                plan=triage.plan,
                mode="offline_locked",
                timeout_s=self.settings.detonation_stage_timeout_s,
                on_event=forward_harness_event,
            )

            # Bounded PyPI fallback ONLY if offline cache missed AND owner enabled fallback
            if rc == 42 and allow_pypi_fallback:
                await self._emit(
                    detonation_id,
                    phase="detonating",
                    severity="INFO",
                    kind="pypi_fallback_start",
                    summary="Switching temporarily to PyPI-only Network Policy (max 30s) for missing wheels",
                )
                await self.sprites.set_network_policy(self.settings.chamber_sprite_name, "pypi_fallback")
                try:
                    inst_rc, _ = await self.sprites.run_single_exec_streaming(
                        sprite_name=self.settings.chamber_sprite_name,
                        plan=triage.plan,
                        mode="pypi_fallback_install_only",
                        timeout_s=min(30, self.settings.detonation_stage_timeout_s),
                        on_event=forward_harness_event,
                    )
                finally:
                    await self.sprites.set_network_policy(self.settings.chamber_sprite_name, "locked")

                if inst_rc == 0:
                    rc, report = await self.sprites.run_single_exec_streaming(
                        sprite_name=self.settings.chamber_sprite_name,
                        plan=triage.plan,
                        mode="locked_exec_only",
                        timeout_s=self.settings.detonation_stage_timeout_s,
                        on_event=forward_harness_event,
                    )

            detonate_ms = int((time.perf_counter() - t_det) * 1000)
            if report is None:
                raise RuntimeError(f"Chamber harness exited rc={rc} without producing a ForensicReport")

            # Clean ANSI/control sequences in report logs before saving
            report.logs["install_tail"] = strip_ansi_and_controls(str(report.logs.get("install_tail", "")), 16384)
            report.logs["exec_tail"] = strip_ansi_and_controls(str(report.logs.get("exec_tail", "")), 32768)
            await self.db.update_detonation(detonation_id, report_json=report.model_dump())

            # 4. Fan-Out #2: Parallel CoW Checkpoint Rewind (~0.7s) + Single OpenRouter Call (~2.0s)
            await self.db.update_detonation(detonation_id, state="rewinding_and_analyzing")
            rewind_proof, verdict = await asyncio.gather(
                self.sprites.restore_checkpoint_and_verify(
                    sprite_name=self.settings.chamber_sprite_name,
                    checkpoint_id=self.settings.pristine_base_checkpoint_id,
                    expected_sentinel_sha256=self.settings.pristine_sentinel_sha256,
                    deleted_files=report.fs_blast_diff.deleted,
                    persistence_hits=report.fs_blast_diff.persistence_hits,
                ),
                self.llm.synthesize_verdict(pr_bundle, triage, report),
            )
            chamber_started = False  # Rewind already completed cleanly in parallel

            if not rewind_proof.sentinel_verified or not rewind_proof.persistence_removed:
                await self.db.set_system_flag("chamber_quarantined", "true")
                raise RuntimeError("Post-detonation rewind verification failed; chamber quarantined.")

            total_ms = int((time.perf_counter() - t_wall) * 1000)
            timings = {
                "intake_ms": intake_ms,
                "triage_ms": triage.triage_ms,
                "detonate_ms": detonate_ms,
                "rewind_ms": rewind_proof.restore_ms,
                "llm_ms": verdict.llm_ms,
                "total_ms": total_ms,
            }

            await self.db.update_detonation(
                detonation_id,
                state="awaiting_decision",
                verdict=verdict.verdict,
                risk_level=verdict.risk_level,
                risk_score=verdict.risk_score,
                timings_json=timings,
                rewind_json=rewind_proof.model_dump(),
                verdict_json=verdict.model_dump(),
                completed_at=utc_now(),
            )
            await self._emit(
                detonation_id,
                phase="rewinding_and_analyzing",
                severity="INFO",
                kind="rewind_verified",
                summary=f"Rewound chamber-detonate to pristine-base in {rewind_proof.restore_ms}ms (sentinel verified)",
                payload=rewind_proof.model_dump(),
            )
            await self._emit(
                detonation_id,
                phase="awaiting_decision",
                severity="CRITICAL" if verdict.risk_level == "CRITICAL" else ("HIGH" if verdict.risk_level in ("MEDIUM", "HIGH") else "INFO"),
                kind="verdict_ready",
                summary=f"{verdict.verdict} (risk {verdict.risk_score}/100, total {total_ms}ms)",
                payload={"verdict": verdict.verdict, "risk_level": verdict.risk_level, "risk_score": verdict.risk_score, "timings_ms": timings},
            )
        except Exception:
            if chamber_started:
                await self._force_safe_rewind(detonation_id)
            raise
