"""API, auth lock, SSE Last-Event-ID replay, and approval idempotency tests."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import httpx

from app.config import Settings
from app.db import Database
from app.main import create_app


def _test_settings(tmp_path: Path) -> Settings:
    return Settings(
        sprites_token="tok_test",
        pristine_base_checkpoint_id="ckpt_1",
        pristine_sentinel_sha256="sha_1",
        github_connection_id="gh_1",
        openrouter_connection_id="or_1",
        detonate_owner_secret="super-secret-owner-token-12345",
        session_signing_key="super-secret-signing-key-12345678",
        sqlite_path=str(tmp_path / "api.db"),
        frontend_dist_dir=str(tmp_path / "missing_dist"),
    )


async def test_auth_lock_and_login_cookie_flow(tmp_path: Path):
    settings = _test_settings(tmp_path)
    db = Database(settings.sqlite_path)
    await db.connect()
    github = AsyncMock()
    github.get_user.return_value = "octo"
    github.list_inbox.return_value = []

    app = create_app(
        settings,
        db_override=db,
        github_override=github,
        llm_override=AsyncMock(),
        sprites_override=AsyncMock(),
    )
    try:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                # Unauthenticated requests must fail with 401
                assert (await client.get("/api/v1/inbox")).status_code == 401
                assert (await client.post("/api/v1/detonations", json={"target_url": "https://github.com/a/b/pull/1"})).status_code == 401

                # Wrong secret fails 401
                assert (await client.post("/api/v1/auth/login", json={"token": "wrong"})).status_code == 401

                # Correct secret sets HttpOnly session cookie
                login_resp = await client.post("/api/v1/auth/login", json={"token": settings.detonate_owner_secret})
                assert login_resp.status_code == 200
                assert "detonate_session=" in login_resp.headers.get("set-cookie", "")

                # Authenticated cookie works + /health passes force_refresh flag
                me = await client.get("/api/v1/auth/me")
                assert me.status_code == 200
                h1 = await client.get("/api/v1/health")
                h2 = await client.get("/api/v1/health?refresh=true")
                assert h1.status_code == 200 and h2.status_code == 200
                github.get_user.assert_any_await(force_refresh=False)
                github.get_user.assert_any_await(force_refresh=True)

                # Invalid PR URL -> 422
                bad_pr = await client.post(
                    "/api/v1/detonations",
                    json={"target_url": "https://evil.com/a/b/pull/1"},
                    headers={"Authorization": f"Bearer {settings.detonate_owner_secret}"},
                )
                assert bad_pr.status_code == 422
    finally:
        await db.close()


async def test_approve_idempotency_and_sse_last_event_id_replay(tmp_path: Path):
    settings = _test_settings(tmp_path)
    db = Database(settings.sqlite_path)
    await db.connect()
    github = AsyncMock()
    github.post_pr_comment.return_value = (999, "https://github.com/octo/demo/pull/1#issuecomment-999")

    app = create_app(
        settings,
        db_override=db,
        github_override=github,
        llm_override=AsyncMock(),
        sprites_override=AsyncMock(),
    )
    try:
        await db.create_detonation(
            detonation_id="det_ready",
            owner="owner",
            target_url="https://github.com/octo/demo/pull/1",
            repo_owner="octo",
            repo_name="demo",
            pr_number=1,
            allow_pypi_fallback=False,
        )
        await db.update_detonation("det_ready", state="awaiting_decision", head_sha="sha_head_1")
        await db.append_event("det_ready", phase="intaking", severity="INFO", kind="intake_complete", summary="ev1")
        await db.append_event("det_ready", phase="awaiting_decision", severity="CRITICAL", kind="verdict_ready", summary="ev2")

        auth = {"Authorization": f"Bearer {settings.detonate_owner_secret}"}
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
                # SSE replay with Last-Event-ID=1 returns only seq=2 plus stream_end sentinel
                sse = await client.get("/api/v1/detonations/det_ready/events", headers={**auth, "Last-Event-ID": "1"})
                assert sse.status_code == 200
                assert "id: 2" in sse.text
                assert "id: 1" not in sse.text
                assert "event: stream_end" in sse.text

                # Wrong head SHA rejected (409)
                stale = await client.post(
                    "/api/v1/detonations/det_ready/approve",
                    json={"action": "post_comment", "expected_head_sha": "stale_sha", "comment_markdown": "hi"},
                    headers={**auth, "Idempotency-Key": "k-stale"},
                )
                assert stale.status_code == 409
                github.post_pr_comment.assert_not_called()

                # Approve twice with same Idempotency-Key -> only 1 GitHub comment written
                payload = {"action": "post_comment", "expected_head_sha": "sha_head_1", "comment_markdown": "Audit ok"}
                r1 = await client.post("/api/v1/detonations/det_ready/approve", json=payload, headers={**auth, "Idempotency-Key": "k-1"})
                r2 = await client.post("/api/v1/detonations/det_ready/approve", json=payload, headers={**auth, "Idempotency-Key": "k-1"})
                assert r1.status_code == 200 and r2.status_code == 200
                assert r1.json()["replayed"] is False
                assert r2.json()["replayed"] is True
                assert r2.json()["comment_url"] == "https://github.com/octo/demo/pull/1#issuecomment-999"
                github.post_pr_comment.assert_called_once()
    finally:
        await db.close()
