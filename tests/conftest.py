"""Shared pytest fixtures for DetonatePilot unit and E2E tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from control_plane.backends import LocalSandboxBackend
from control_plane.config import Settings
from control_plane.db import Database
from control_plane.triage import TriageEngine
from tests.redteam_fixtures import ALL_FIXTURE_NAMES, LoadedFixture, load_redteam_fixture

# Prevent root pytest from collecting sandboxed fixture test files directly.
collect_ignore = ["redteam_fixtures"]


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Return isolated test Settings with temporary SQLite DB and zero external keys."""
    db_path = tmp_path / "test_detonate_pilot.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        execution_backend="local",
        github_webhook_secret="test-webhook-secret-0123456789abcdef",
        control_plane_api_token="test-api-token-0123456789abcdef",
        llm_api_key="",
        command_timeout_s=30,
        total_timeout_s=60,
    )


@pytest.fixture
async def temp_db(tmp_path: Path) -> AsyncIterator[Database]:
    """Initialize and yield an isolated async SQLite WAL database."""
    db = Database(tmp_path / "runs.db")
    await db.connect()
    try:
        yield db
    finally:
        await db.close()


@pytest.fixture
def triage_engine() -> TriageEngine:
    """Return a fresh Stage 1 deterministic TriageEngine."""
    return TriageEngine()


@pytest.fixture
def local_backend() -> LocalSandboxBackend:
    """Return a LocalSandboxBackend configured with tight test timeouts."""
    return LocalSandboxBackend(default_command_timeout_s=30, default_total_timeout_s=60)


@pytest.fixture
def redteam_fixture_loader():
    """Return callable loading any fixture from tests/redteam_fixtures/."""
    return load_redteam_fixture


@pytest.fixture(params=ALL_FIXTURE_NAMES)
def any_redteam_fixture(request: pytest.FixtureRequest) -> LoadedFixture:
    """Parametrized fixture yielding each runnable red-team/benign PR fixture."""
    return load_redteam_fixture(request.param)
