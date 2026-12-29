"""Unit tests for GitHub webhook HMAC verification, commit-SHA idempotency, Check Runs, and PR comments."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import httpx
from fastapi import FastAPI

from control_plane.config import Settings
from control_plane.db import Database
from control_plane.schemas import (
    DetonationTelemetry,
    ForensicFinding,
    ForensicVerdict,
    PolicyDecision,
    TestSummary,
)
from control_plane.webhooks.github_client import CHECK_RUN_NAME, GitHubClient
from control_plane.webhooks.renderer import REPORT_MARKER, render_pr_comment
from control_plane.webhooks.router import router as webhooks_router


def _sign_payload(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _sample_pr_webhook(head_sha: str = "11223344556677889900aabbccddeeff00112233") -> dict[str, Any]:
    return {
        "action": "opened",
        "number": 42,
        "repository": {"full_name": "acme/demo-repo", "private": False},
        "pull_request": {
            "number": 42,
            "title": "Add helper function",
            "body": "Clean PR",
            "author_association": "CONTRIBUTOR",
            "user": {"login": "alice"},
            "head": {"sha": head_sha, "repo": {"full_name": "acme/demo-repo", "fork": False}},
            "base": {"sha": "0000000000000000000000000000000000000000", "repo": {"full_name": "acme/demo-repo"}},
        },
        "installation": {"id": 999},
    }


class _RecordingOrchestrator:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def handle_webhook_pr(self, **kwargs: Any) -> None:
        self.calls.append(kwargs)


async def test_webhook_hmac_validation_and_commit_sha_idempotency(
    test_settings: Settings,
    temp_db: Database,
) -> None:
    app = FastAPI()
    app.state.settings = test_settings
    app.state.db = temp_db
    orchestrator = _RecordingOrchestrator()
    app.state.orchestrator = orchestrator
    app.include_router(webhooks_router)

    payload_bytes = json.dumps(_sample_pr_webhook()).encode("utf-8")
    valid_sig = _sign_payload(payload_bytes, test_settings.github_webhook_secret)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Missing signature -> 401
        r_missing = await client.post(
            "/webhooks/github",
            content=payload_bytes,
            headers={"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "deliv-1"},
        )
        assert r_missing.status_code == 401

        # 2. Invalid signature -> 401
        r_invalid = await client.post(
            "/webhooks/github",
            content=payload_bytes,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-2",
                "X-Hub-Signature-256": "sha256=" + "0" * 64,
            },
        )
        assert r_invalid.status_code == 401

        # 3. Valid signature -> 202 Accepted, dispatches once
        r_first = await client.post(
            "/webhooks/github",
            content=payload_bytes,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-3",
                "X-Hub-Signature-256": valid_sig,
            },
        )
        assert r_first.status_code == 202
        body_first = r_first.json()
        assert body_first["accepted"] is True
        assert body_first["deduplicated"] is False
        first_run_id = body_first["run_id"]
        assert first_run_id
        assert len(orchestrator.calls) == 1

        # 4. Second webhook for same (repo, pr_number, head_sha) with new delivery ID -> 200 deduplicated
        r_dup = await client.post(
            "/webhooks/github",
            content=payload_bytes,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "deliv-4",
                "X-Hub-Signature-256": valid_sig,
            },
        )
        assert r_dup.status_code == 200
        body_dup = r_dup.json()
        assert body_dup["deduplicated"] is True
        assert body_dup["run_id"] == first_run_id
        # Must NOT trigger a duplicate detonation
        assert len(orchestrator.calls) == 1


async def test_github_client_check_run_and_idempotent_comment_update(test_settings: Settings) -> None:
    recorded_requests: list[tuple[str, str, dict[str, Any] | None]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        recorded_requests.append((request.method, str(request.url), body))
        if request.method == "POST" and request.url.path.endswith("/check-runs"):
            return httpx.Response(201, json={"id": 777})
        if request.method == "GET" and request.url.path.endswith("/issues/42/comments"):
            return httpx.Response(
                200,
                json=[
                    {"id": 100, "body": "Human reviewer comment"},
                    {"id": 202, "body": f"{REPORT_MARKER}\nPrevious bot report"},
                ],
            )
        if request.method == "PATCH" and request.url.path.endswith("/issues/comments/202"):
            return httpx.Response(200, json={"id": 202})
        return httpx.Response(404, json={"message": "unexpected"})

    pat_settings = test_settings.model_copy(update={"github_token": "ghp_test_token_value"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler))

    verdict = ForensicVerdict(
        status="BLOCK",
        policy_locked=True,
        risk_score=95,
        summary="Blocked due to honey-canary exfiltration.",
        findings=[
            ForensicFinding(
                source="CORRELATED",
                severity="CRITICAL",
                category="supply_chain",
                title="Canary secret exfiltrated",
                evidence="POST collector.evil.example carried OPENAI_API_KEY",
                file_path="tests/test_pricing.py",
                line=15,
            )
        ],
    )
    policy = PolicyDecision(
        status="BLOCK",
        immutable_block=True,
        floor_risk_score=95,
        reasons=["Honey-canary exfiltration detected"],
        triggered_rules=["canary_exfiltration_detected"],
    )
    telemetry = DetonationTelemetry(
        exit_code=0,
        duration_ms=900.0,
        rewind_ms=3.2,
        rewind_verified=True,
        test_summary=TestSummary(passed=2, failed=0),
    )

    async with GitHubClient(pat_settings, http_client=mock_http) as gh:
        check_id = await gh.publish_check_run(
            "acme/demo-repo",
            "11223344556677889900aabbccddeeff00112233",
            verdict,
            telemetry=telemetry,
            policy=policy,
            pr_number=42,
            run_id="run_test123",
        )
        assert check_id == 777

        comment_md = render_pr_comment(
            verdict,
            telemetry=telemetry,
            policy=policy,
            repo="acme/demo-repo",
            pr_number=42,
            head_sha="11223344556677889900aabbccddeeff00112233",
            run_id="run_test123",
        )
        assert comment_md.startswith(REPORT_MARKER)
        assert "[CORRELATED]" in comment_md

        updated_id = await gh.upsert_pr_comment("acme/demo-repo", 42, comment_md)
        assert updated_id == 202

    # Verify Check Run payload used failure conclusion and CHECK_RUN_NAME
    check_req = next(r for r in recorded_requests if r[0] == "POST" and r[1].endswith("/check-runs"))
    assert check_req[2] is not None
    assert check_req[2]["name"] == CHECK_RUN_NAME
    assert check_req[2]["conclusion"] == "failure"

    # Verify existing comment 202 was updated via PATCH (no duplicate POST comment)
    assert any(r[0] == "PATCH" and r[1].endswith("/issues/comments/202") for r in recorded_requests)
    assert not any(r[0] == "POST" and r[1].endswith("/issues/42/comments") for r in recorded_requests)
