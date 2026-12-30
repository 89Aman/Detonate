"""Unit tests for BYOK Vault provider auto-detection and live model discovery."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from control_plane.vault.service import VaultService, detect_provider_by_prefix


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        return self._payload


class _FakeAsyncClient:
    def __init__(self, routes: dict[str, _FakeResponse], **_: Any) -> None:
        self._routes = routes

    async def __aenter__(self) -> _FakeAsyncClient:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    async def get(self, url: str, headers: dict[str, str] | None = None) -> _FakeResponse:
        _ = headers
        return self._routes.get(url, _FakeResponse(401, {}))


def test_detect_provider_by_prefix() -> None:
    assert detect_provider_by_prefix("sk-or-v1-abc1234567890") == "openrouter"
    assert detect_provider_by_prefix("xai-abc1234567890") == "grok"
    assert detect_provider_by_prefix("gsk_abc1234567890") == "groq"
    assert detect_provider_by_prefix("AIzaSyAbc1234567890") == "gemini"
    assert detect_provider_by_prefix("sk-ant-api03-abc123456") == "anthropic"
    assert detect_provider_by_prefix("sk-proj-abc1234567890") == "openai"
    assert detect_provider_by_prefix("custom-opaque-key-1234") is None


@pytest.mark.asyncio
async def test_detect_and_list_models_openrouter() -> None:
    routes = {
        "https://openrouter.ai/api/v1/auth/key": _FakeResponse(200, {"data": {"label": "dev"}}),
        "https://openrouter.ai/api/v1/models": _FakeResponse(
            200,
            {
                "data": [
                    {"id": "openai/gpt-4o-mini"},
                    {"id": "anthropic/claude-3.5-sonnet"},
                ]
            },
        ),
    }
    svc = VaultService(store=None)
    with patch("control_plane.vault.service.httpx.AsyncClient", side_effect=lambda **kw: _FakeAsyncClient(routes, **kw)):
        res = await svc.detect_and_list_models("sk-or-v1-testkey1234567890")

    assert res["detected"] is True
    assert res["provider"] == "openrouter"
    assert res["valid"] is True
    assert res["recommended_model"] == "anthropic/claude-3.5-sonnet"
    assert res["available_models"] == ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet"]


@pytest.mark.asyncio
async def test_detect_and_list_models_grok_and_gemini() -> None:
    grok_routes = {
        "https://api.x.ai/v1/models": _FakeResponse(200, {"data": [{"id": "grok-3-beta"}, {"id": "grok-2-latest"}]}),
    }
    svc = VaultService(store=None)
    with patch("control_plane.vault.service.httpx.AsyncClient", side_effect=lambda **kw: _FakeAsyncClient(grok_routes, **kw)):
        grok_res = await svc.detect_and_list_models("xai-testkey1234567890")

    assert grok_res["provider"] == "grok"
    assert grok_res["valid"] is True
    assert grok_res["recommended_model"] == "grok-2-latest"
    assert "grok-3-beta" in grok_res["available_models"]

    gemini_routes = {
        "https://generativelanguage.googleapis.com/v1beta/models": _FakeResponse(
            200,
            {"models": [{"name": "models/gemini-2.5-pro"}, {"name": "models/gemini-2.5-flash"}]},
        ),
    }
    with patch("control_plane.vault.service.httpx.AsyncClient", side_effect=lambda **kw: _FakeAsyncClient(gemini_routes, **kw)):
        gem_res = await svc.detect_and_list_models("AIzaSyTestKey1234567890")

    assert gem_res["provider"] == "gemini"
    assert gem_res["valid"] is True
    assert gem_res["recommended_model"] == "gemini-2.5-flash"
    assert gem_res["available_models"] == ["gemini-2.5-pro", "gemini-2.5-flash"]


@pytest.mark.asyncio
async def test_detect_and_list_models_unknown_prefix_probes_providers() -> None:
    routes = {
        "https://api.groq.com/openai/v1/models": _FakeResponse(
            200,
            {"data": [{"id": "llama-3.3-70b-versatile"}]},
        ),
    }
    svc = VaultService(store=None)
    with patch("control_plane.vault.service.httpx.AsyncClient", side_effect=lambda **kw: _FakeAsyncClient(routes, **kw)):
        res = await svc.detect_and_list_models("opaque-token-1234567890")

    assert res["detected"] is True
    assert res["provider"] == "groq"
    assert res["valid"] is True
    assert res["recommended_model"] == "llama-3.3-70b-versatile"
