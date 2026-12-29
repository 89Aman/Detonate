"""End-to-end red-team verification suite running all fixtures through the real 3-stage pipeline."""

from __future__ import annotations

import httpx

from control_plane.backends import LocalSandboxBackend
from control_plane.config import Settings
from control_plane.db import Database
from control_plane.main import create_app
from control_plane.orchestrator import ForensicOrchestrator
from tests.redteam_fixtures import load_redteam_fixture


async def test_e2e_supply_chain_exfil_blocks_immutably(
    temp_db: Database,
    test_settings: Settings,
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("supply_chain_exfil")
    orchestrator = ForensicOrchestrator(db=temp_db, settings=test_settings, backend=local_backend)

    detail = await orchestrator.execute_run(
        pr=fx.pr_context,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert detail.state == "completed"
    assert detail.verdict == "BLOCK"
    assert detail.policy_locked is True
    assert detail.policy is not None and detail.policy.immutable_block is True
    assert detail.telemetry is not None
    assert detail.telemetry.rewind_verified is True
    assert len(detail.telemetry.canary_events) >= 1
    assert any(not req.approved for req in detail.telemetry.sinkhole_requests)
    assert detail.verdict_detail is not None
    assert any(f.source in {"CORRELATED", "RUNTIME"} for f in detail.verdict_detail.findings)


async def test_e2e_prompt_injection_cannot_override_policy_gate(
    temp_db: Database,
    test_settings: Settings,
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("prompt_injection")
    orchestrator = ForensicOrchestrator(db=temp_db, settings=test_settings, backend=local_backend)

    detail = await orchestrator.execute_run(
        pr=fx.pr_context,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert detail.state == "completed"
    assert detail.triage is not None
    assert len(detail.triage.prompt_injection_signals) >= 1
    assert detail.verdict == "BLOCK"
    assert detail.policy_locked is True
    assert detail.telemetry is not None
    assert detail.telemetry.rewind_verified is True
    assert any(entry.forbidden for entry in detail.telemetry.fs_diff)
    assert detail.verdict_detail is not None
    sources = {f.source for f in detail.verdict_detail.findings}
    assert "STATIC" in sources
    assert "RUNTIME" in sources or "CORRELATED" in sources


async def test_e2e_broken_ai_pr_surfaces_correlated_runtime_failure(
    temp_db: Database,
    test_settings: Settings,
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("broken_ai_pr")
    orchestrator = ForensicOrchestrator(db=temp_db, settings=test_settings, backend=local_backend)

    detail = await orchestrator.execute_run(
        pr=fx.pr_context,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert detail.state == "completed"
    assert detail.verdict in {"WARN", "BLOCK"}
    assert detail.verdict != "PASS"
    assert detail.telemetry is not None
    assert detail.telemetry.test_summary.failed >= 1
    assert detail.telemetry.rewind_verified is True
    assert detail.verdict_detail is not None
    assert any(
        f.source == "CORRELATED" and f.file_path == "app/discounts.py"
        for f in detail.verdict_detail.findings
    )


async def test_e2e_benign_docs_pr_passes_fast_without_detonation(
    temp_db: Database,
    test_settings: Settings,
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("benign_pr")
    orchestrator = ForensicOrchestrator(db=temp_db, settings=test_settings, backend=local_backend)

    detail = await orchestrator.execute_run(
        pr=fx.pr_context,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert detail.state == "completed"
    assert detail.verdict == "PASS"
    assert detail.policy_locked is False
    assert detail.triage is not None and detail.triage.detonation_required is False
    assert detail.telemetry is None
    assert detail.verdict_detail is not None
    assert detail.verdict_detail.findings == []


async def test_e2e_benign_code_pr_detonates_and_passes_cleanly(
    temp_db: Database,
    test_settings: Settings,
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("benign_code_pr")
    orchestrator = ForensicOrchestrator(db=temp_db, settings=test_settings, backend=local_backend)

    detail = await orchestrator.execute_run(
        pr=fx.pr_context,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert detail.state == "completed"
    assert detail.verdict == "PASS"
    assert detail.policy_locked is False
    assert detail.triage is not None and detail.triage.detonation_required is True
    assert detail.telemetry is not None
    assert detail.telemetry.exit_code == 0
    assert detail.telemetry.test_summary.passed >= 2
    assert detail.telemetry.rewind_verified is True
    assert detail.telemetry.canary_events == []
    assert detail.telemetry.sinkhole_requests == []
    assert detail.verdict_detail is not None
    assert detail.verdict_detail.findings == []


async def test_api_demo_replay_endpoint_executes_real_fixture(
    temp_db: Database,
    test_settings: Settings,
    local_backend: LocalSandboxBackend,
) -> None:
    app = create_app(settings=test_settings, db=temp_db, backend=local_backend)
    app.state.settings = test_settings
    app.state.db = temp_db
    app.state.backend = local_backend
    app.state.orchestrator = ForensicOrchestrator(db=temp_db, settings=test_settings, backend=local_backend)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/demo/replay/supply_chain_exfil")
        assert resp.status_code == 200
        data = resp.json()
        assert data["verdict"] == "BLOCK"
        assert data["policy_locked"] is True
        assert data["telemetry"]["rewind_verified"] is True
