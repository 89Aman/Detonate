"""Tests for GitHub App bot commenting and Fly Connector fallback."""

from __future__ import annotations

import httpx
import jwt
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import Settings
from app.connectors.github import GitHubConnector


def _generate_test_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


async def test_post_pr_comment_uses_github_app_when_configured():
    pem = _generate_test_pem()
    settings = Settings(
        github_connection_id="gh_conn_1",
        github_app_id="123456",
        github_app_private_key=pem.replace("\n", "\\n"),
    )

    with respx.mock(assert_all_called=True) as mock:
        inst_route = mock.get("https://api.github.com/repos/octo/demo/installation").mock(
            return_value=httpx.Response(200, json={"id": 9876})
        )
        tok_route = mock.post("https://api.github.com/app/installations/9876/access_tokens").mock(
            return_value=httpx.Response(201, json={"token": "ghs_inst_tok"})
        )
        comment_route = mock.post("https://api.github.com/repos/octo/demo/issues/42/comments").mock(
            return_value=httpx.Response(
                201,
                json={"id": 555, "html_url": "https://github.com/octo/demo/pull/42#issuecomment-555"},
            )
        )

        async with httpx.AsyncClient() as client:
            gh = GitHubConnector(client, settings)
            cid, url = await gh.post_pr_comment("octo", "demo", 42, "Bot report")

    assert cid == 555
    assert url.endswith("#issuecomment-555")

    auth_hdr = inst_route.calls[0].request.headers["authorization"]
    assert auth_hdr.startswith("Bearer ")
    decoded = jwt.decode(auth_hdr.split(" ", 1)[1], options={"verify_signature": False})
    assert decoded["iss"] == "123456"
    assert tok_route.called
    assert comment_route.calls[0].request.headers["authorization"] == "Bearer ghs_inst_tok"


async def test_post_pr_comment_falls_back_to_fly_connector():
    settings = Settings(
        github_connection_id="gh_conn_1",
        github_app_id="",
        github_app_private_key="",
    )
    with respx.mock(assert_all_called=True) as mock:
        route = mock.post("https://api.sprites.dev/v1/gateway/github/gh_conn_1/repos/octo/demo/issues/7/comments").mock(
            return_value=httpx.Response(
                201,
                json={"id": 77, "html_url": "https://github.com/octo/demo/pull/7#issuecomment-77"},
            )
        )
        async with httpx.AsyncClient() as client:
            gh = GitHubConnector(client, settings)
            cid, url = await gh.post_pr_comment("octo", "demo", 7, "Fallback report")

    assert route.called
    assert cid == 77
    assert url.endswith("#issuecomment-77")
