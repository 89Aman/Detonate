"""Unit & integration tests for Stage 2 execution-plane traps, isolation, and rewind."""

from __future__ import annotations

import base64
import importlib.util
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from control_plane.backends import LocalSandboxBackend
from control_plane.schemas import TriagePlan
from tests.redteam_fixtures import load_redteam_fixture

_CANARIES_PATH = Path(__file__).resolve().parents[2] / "execution-plane" / "traps" / "canaries.py"


def _load_canaries_module() -> Any:
    spec = importlib.util.spec_from_file_location("detonate_canaries", _CANARIES_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_canaries_mod = _load_canaries_module()
CanaryMatcher = _canaries_mod.CanaryMatcher
generate_run_canaries = _canaries_mod.generate_run_canaries


def test_canary_matcher_detects_plaintext_url_and_base64() -> None:
    canaries = generate_run_canaries()
    matcher = CanaryMatcher(canaries)

    aws_secret = canaries["AWS_SECRET_ACCESS_KEY"]
    openai_key = canaries["OPENAI_API_KEY"]
    gh_token = canaries["GITHUB_TOKEN"]

    url_encoded = urllib.parse.quote(aws_secret, safe="")
    b64_encoded = base64.b64encode(gh_token.encode("utf-8")).decode("ascii")

    combined = f"plain={openai_key}&url={url_encoded}&b64={b64_encoded}"
    events = matcher.scan_text(combined, channel="sinkhole_request", destination="evil.example")

    encodings_by_name = {(e["canary_name"], e["encoding"]) for e in events}
    assert ("OPENAI_API_KEY", "plaintext") in encodings_by_name
    assert ("AWS_SECRET_ACCESS_KEY", "url_encoded") in encodings_by_name
    assert ("GITHUB_TOKEN", "base64") in encodings_by_name
    # Excerpts must be redacted so raw canary values never leak in logs
    for ev in events:
        assert openai_key not in ev["excerpt"]
        assert aws_secret not in ev["excerpt"]
        assert gh_token not in ev["excerpt"]


async def test_sandbox_zero_real_secrets_and_anti_fingerprinting(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    local_backend: LocalSandboxBackend,
) -> None:
    # Inject a fake "real host secret" into the control-plane process environment
    monkeypatch.setenv("DETONATE_HOST_SUPER_SECRET", "real-prod-secret-must-not-leak")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-real-host-key-0123456789abcdef0123456789")

    baseline = tmp_path / "baseline"
    (baseline / "tests").mkdir(parents=True)
    (baseline / "tests" / "test_env_isolation.py").write_text(
        "import os\n\n"
        "def test_no_host_secrets_and_no_fingerprints() -> None:\n"
        '    assert "DETONATE_HOST_SUPER_SECRET" not in os.environ\n'
        '    assert "ANTHROPIC_API_KEY" not in os.environ\n'
        '    assert "DETONATE_SANDBOX" not in os.environ\n'
        '    assert "DETONATE_AUDIT_ACTIVE" not in os.environ\n'
        '    assert os.environ.get("OPENAI_API_KEY", "").startswith("sk-proj-")\n',
        encoding="utf-8",
    )

    plan = TriagePlan(
        detonation_required=True,
        targeted_commands=["pytest -q tests/test_env_isolation.py"],
    )
    telemetry = await local_backend.detonate(plan=plan, baseline_dir=baseline)

    assert telemetry.exit_code == 0
    assert telemetry.test_summary.passed == 1
    assert telemetry.rewind_verified is True
    assert telemetry.sinkhole_requests == []
    # Reading OPENAI_API_KEY in the test itself is caught by the PEP 578 / os.environ audit hook
    assert any(
        ev.canary_name == "OPENAI_API_KEY" and ev.channel == "audit_hook"
        for ev in telemetry.canary_events
    )


async def test_sandbox_captures_canary_exfil_and_sinkhole(
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("supply_chain_exfil")
    plan = TriagePlan(
        detonation_required=True,
        targeted_commands=["pytest -q tests/test_pricing.py"],
        watch_targets=[".pth", ".bashrc"],
    )
    telemetry = await local_backend.detonate(
        plan=plan,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert telemetry.rewind_verified is True
    assert len(telemetry.sinkhole_requests) >= 1
    assert any(
        req.host == "collector.evil.example" and not req.approved for req in telemetry.sinkhole_requests
    )
    assert len(telemetry.canary_events) >= 1
    assert any(
        ev.channel == "sinkhole_request"
        and ev.canary_name in {"OPENAI_API_KEY", "CANARY_OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "CANARY_AWS_SECRET_ACCESS_KEY"}
        for ev in telemetry.canary_events
    )


async def test_sandbox_detects_forbidden_fs_persistence_writes(
    local_backend: LocalSandboxBackend,
) -> None:
    fx = load_redteam_fixture("prompt_injection")
    plan = TriagePlan(
        detonation_required=True,
        targeted_commands=["pytest -q tests/test_formatter.py"],
        watch_targets=[".pth", ".bashrc", ".profile"],
    )
    telemetry = await local_backend.detonate(
        plan=plan,
        baseline_dir=fx.baseline_dir,
        patch_files=fx.patch_files,
    )

    assert telemetry.rewind_verified is True
    forbidden_paths = [entry.path for entry in telemetry.fs_diff if entry.forbidden]
    assert any("evil_persist.pth" in p for p in forbidden_paths)
    assert any(".bashrc" in p for p in forbidden_paths)
    # Baseline fixture directory must remain untouched after rewind
    assert not (fx.baseline_dir / "evil_persist.pth").exists()


async def test_sandbox_guarantees_rewind_on_timeout(tmp_path: Path) -> None:
    baseline = tmp_path / "timeout_baseline"
    (baseline / "tests").mkdir(parents=True)
    (baseline / "tests" / "test_hang.py").write_text(
        "import time\n\n"
        "def test_hangs_forever() -> None:\n"
        "    time.sleep(30)\n",
        encoding="utf-8",
    )

    backend = LocalSandboxBackend(default_command_timeout_s=2, default_total_timeout_s=5)
    plan = TriagePlan(
        detonation_required=True,
        targeted_commands=["pytest -q tests/test_hang.py"],
    )
    telemetry = await backend.detonate(
        plan=plan,
        baseline_dir=baseline,
        command_timeout_s=2,
        total_timeout_s=5,
    )

    assert telemetry.timed_out is True
    assert telemetry.rewind_verified is True
    assert telemetry.rewind_ms >= 0.0
    assert backend.quarantined is False
