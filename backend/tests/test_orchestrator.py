"""Contract tests for DetonationOrchestrator (zero-unpack, PyPI fallback, forced timeout rewind, quarantine)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from app.config import Settings
from app.db import Database
from app.models import (
    ForensicReport,
    ForensicVerdict,
    FsBlastDiff,
    GatewayIsolationProof,
    PrBundle,
    PrFilePatch,
    RewindProof,
)
from app.sprites.orchestrator import ChamberQuarantinedError, DetonationOrchestrator


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        sprites_token="tok_test",
        pristine_base_checkpoint_id="ckpt_base_1",
        pristine_sentinel_sha256="abc123",
        github_connection_id="gh_conn",
        openrouter_connection_id="or_conn",
        detonate_owner_secret="owner-secret-value-at-least-24-chars",
        session_signing_key="session-signing-key-at-least-32-chars",
        sqlite_path=str(tmp_path / "test.db"),
        detonation_stage_timeout_s=5,
        detonation_wall_timeout_s=10,
    )


def _pr_bundle() -> PrBundle:
    return PrBundle(
        repo_owner="octo",
        repo_name="demo",
        pr_number=1,
        pr_title="feat: clean",
        pr_author="dev",
        head_sha="headsha123",
        base_sha="basesha456",
        html_url="https://github.com/octo/demo/pull/1",
        files=[PrFilePatch(filename="tests/test_exporter.py", patch="+def test_a(): assert True\n")],
    )


def _clean_report(mode: str = "offline_locked") -> ForensicReport:
    return ForensicReport(
        mode=mode,  # type: ignore[arg-type]
        gateway_isolation_proof=GatewayIsolationProof(status_code=403, isolated=True),
        fs_blast_diff=FsBlastDiff(),
        tests={"passed": 4, "failed": 0, "errors": 0, "exit_code": 0},
    )


def _clean_verdict() -> ForensicVerdict:
    return ForensicVerdict(
        verdict="NO_MALICIOUS_BEHAVIOR_OBSERVED",
        risk_level="LOW",
        risk_score=4,
        scope_disclaimer="Observed scope only.",
        executive_summary="Clean run.",
        attack_chain=[],
        prompt_injection_detected=False,
        prompt_injection_evidence=[],
        recommended_action="PROCEED_TO_CODE_REVIEW",
        draft_github_comment_md="Clean",
        llm_model="google/gemini-2.5-flash",
        llm_ms=500,
    )


async def test_orchestrator_happy_path_and_pypi_fallback(tmp_path: Path):
    settings = _settings(tmp_path)
    db = Database(settings.sqlite_path)
    await db.connect()
    try:
        github = AsyncMock()
        github.get_pr_bundle.return_value = _pr_bundle()
        github.download_tarball_bytes.return_value = b"raw-tarball-bytes"

        llm = AsyncMock()
        llm.synthesize_verdict.return_value = _clean_verdict()

        sprites = AsyncMock()
        sprites.wake_and_verify_sentinel.return_value = "abc123"
        # Simulate rc=42 cache miss on offline_locked -> fallback install -> locked_exec_only
        sprites.run_single_exec_streaming.side_effect = [
            (42, _clean_report()),
            (0, None),
            (0, _clean_report("pypi_fallback_then_locked")),
        ]
        sprites.restore_checkpoint_and_verify.return_value = RewindProof(
            checkpoint_id="ckpt_base_1",
            restore_ms=650,
            sentinel_verified=True,
            expected_sentinel_sha256="abc123",
            observed_sentinel_sha256="abc123",
            deleted_files_restored=True,
            persistence_removed=True,
        )

        orch = DetonationOrchestrator(settings=settings, db=db, github=github, llm=llm, sprites=sprites)
        await orch.launch_detonation(
            detonation_id="det_fallback_1",
            owner="owner",
            target_url="https://github.com/octo/demo/pull/1",
            repo_owner="octo",
            repo_name="demo",
            pr_number=1,
            allow_pypi_fallback=True,
        )
        # Wait for background task to complete
        for _ in range(40):
            row = await db.get_detonation("det_fallback_1")
            if row and row["state"] == "awaiting_decision":
                break
            await asyncio.sleep(0.02)

        row = await db.get_detonation("det_fallback_1")
        assert row is not None
        assert row["state"] == "awaiting_decision"
        assert row["verdict"] == "NO_MALICIOUS_BEHAVIOR_OBSERVED"
        assert row["rewind"]["restore_ms"] == 650

        # Fast path skips redundant initial "locked" POST; only pypi_fallback -> locked runs
        policy_calls = [call.args[1] for call in sprites.set_network_policy.call_args_list]
        assert policy_calls == ["pypi_fallback", "locked"]
        # Zero GitHub write calls during detonation
        github.post_pr_comment.assert_not_called()
    finally:
        await db.close()


async def test_concurrent_append_event_burst_is_strictly_monotonic(tmp_path: Path):
    settings = _settings(tmp_path)
    db = Database(settings.sqlite_path)
    await db.connect()
    try:
        await db.create_detonation(
            detonation_id="det_burst",
            owner="owner",
            target_url="https://github.com/octo/demo/pull/1",
            repo_owner="octo",
            repo_name="demo",
            pr_number=1,
            allow_pypi_fallback=False,
        )
        results = await asyncio.gather(
            *(
                db.append_event(
                    "det_burst",
                    phase="detonating",
                    severity="HIGH",
                    kind="sinkhole_egress_attempt",
                    summary=f"event-{i}",
                )
                for i in range(10)
            )
        )
        seqs = sorted(r["seq"] for r in results)
        assert seqs == list(range(1, 11))
        stored = await db.list_events("det_burst")
        assert [e["seq"] for e in stored] == list(range(1, 11))
    finally:
        await db.close()


async def test_sprites_client_adapter_calls_aclose(tmp_path: Path):
    from app.sprites.client import SpritesClientAdapter

    adapter = SpritesClientAdapter(_settings(tmp_path))
    mock_sdk = AsyncMock()
    adapter._client = mock_sdk
    await adapter.close()
    mock_sdk.aclose.assert_awaited_once()
    assert adapter._client is None


async def test_orchestrator_forces_rewind_on_timeout_and_quarantines_if_restore_fails(tmp_path: Path):
    settings = _settings(tmp_path)
    settings.detonation_wall_timeout_s = 1
    db = Database(settings.sqlite_path)
    await db.connect()
    try:
        github = AsyncMock()
        github.get_pr_bundle.return_value = _pr_bundle()
        github.download_tarball_bytes.return_value = b"raw-tarball"

        llm = AsyncMock()
        sprites = AsyncMock()
        sprites.wake_and_verify_sentinel.return_value = "abc123"

        async def slow_exec(**_kwargs):
            await asyncio.sleep(3.0)
            return 0, _clean_report()

        sprites.run_single_exec_streaming.side_effect = slow_exec
        # Simulate failed sentinel verification on forced rewind -> quarantine!
        sprites.restore_checkpoint_and_verify.return_value = RewindProof(
            checkpoint_id="ckpt_base_1",
            restore_ms=800,
            sentinel_verified=False,
            expected_sentinel_sha256="abc123",
            observed_sentinel_sha256="corrupted",
            deleted_files_restored=False,
            persistence_removed=False,
        )

        orch = DetonationOrchestrator(settings=settings, db=db, github=github, llm=llm, sprites=sprites)
        await orch.launch_detonation(
            detonation_id="det_timeout_1",
            owner="owner",
            target_url="https://github.com/octo/demo/pull/1",
            repo_owner="octo",
            repo_name="demo",
            pr_number=1,
            allow_pypi_fallback=False,
        )

        for _ in range(80):
            row = await db.get_detonation("det_timeout_1")
            if row and row["state"] == "timed_out" and not orch.lock.locked():
                break
            await asyncio.sleep(0.05)

        row = await db.get_detonation("det_timeout_1")
        assert row is not None
        assert row["state"] == "timed_out"
        sprites.restore_checkpoint_and_verify.assert_called()
        assert await orch.is_quarantined() is True

        with pytest.raises(ChamberQuarantinedError):
            await orch.launch_detonation(
                detonation_id="det_blocked",
                owner="owner",
                target_url="https://github.com/octo/demo/pull/1",
                repo_owner="octo",
                repo_name="demo",
                pr_number=1,
                allow_pypi_fallback=False,
            )
    finally:
        await db.close()
