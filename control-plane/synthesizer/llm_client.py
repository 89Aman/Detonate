"""Async multi-provider LLM client with SSRF URL validation and graceful failover."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from control_plane.config import Settings, validate_llm_base_url
from control_plane.logging import get_logger

logger = get_logger(__name__)

PROVIDER_URLS: dict[str, str] = {
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "openai": "https://api.openai.com/v1/chat/completions",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    "groq": "https://api.groq.com/openai/v1/chat/completions",
    "grok": "https://api.x.ai/v1/chat/completions",
    "ollama": "http://localhost:11434/v1/chat/completions",
}

DEFAULT_PROVIDER_MODELS: dict[str, str] = {
    "openrouter": "anthropic/claude-3.5-sonnet",
    "openai": "gpt-4o-mini",
    "gemini": "gemini-2.5-flash",
    "groq": "llama-3.3-70b-versatile",
    "grok": "grok-2-latest",
    "ollama": "llama3.1",
}

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True)
class LlmCandidate:
    """Resolved provider endpoint and credentials for a failover attempt."""

    provider: str
    endpoint: str
    api_key: str
    model: str


def resolve_provider_endpoint(
    provider: str,
    base_url: str | None = None,
    *,
    allow_local: bool = False,
) -> str:
    """Resolve and SSRF-validate an OpenAI-compatible chat completions URL."""
    clean_provider = provider.strip().lower()
    if base_url and base_url.strip():
        validated = validate_llm_base_url(base_url, allow_local=allow_local)
        if validated.endswith("/chat/completions"):
            return validated
        if validated.endswith("/v1"):
            return f"{validated}/chat/completions"
        return f"{validated}/v1/chat/completions"

    default_url = PROVIDER_URLS.get(clean_provider, PROVIDER_URLS["openrouter"])
    validate_llm_base_url(default_url, allow_local=allow_local)
    return default_url


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    text = raw_text.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    fence_match = _JSON_FENCE_RE.search(text)
    if fence_match:
        try:
            parsed = json.loads(fence_match.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    return None


class MultiProviderLlmClient:
    """Sequential multi-provider failover client with SSRF validation and bounded timeouts."""

    def __init__(self, settings: Settings, *, timeout_s: float = 30.0) -> None:
        self.settings = settings
        self.timeout_s = timeout_s
        self.candidates = self._build_candidates(settings)

    @staticmethod
    def _provider_api_key(settings: Settings, provider: str, is_primary: bool) -> str:
        key_map = {
            "openrouter": settings.openrouter_api_key,
            "openai": settings.openai_api_key,
            "gemini": settings.gemini_api_key,
            "groq": settings.groq_api_key,
        }
        specific = key_map.get(provider, "").strip()
        if specific:
            return specific
        if is_primary:
            return settings.llm_api_key.strip()
        return ""

    def _build_candidates(self, settings: Settings) -> list[LlmCandidate]:
        providers: list[str] = [settings.llm_provider.strip().lower()]
        for fallback in settings.fallback_providers_list:
            if fallback not in providers:
                providers.append(fallback)

        candidates: list[LlmCandidate] = []
        for idx, provider in enumerate(providers):
            is_primary = idx == 0
            api_key = self._provider_api_key(settings, provider, is_primary)
            base_url = settings.llm_base_url if is_primary else ""
            is_sprites_gateway = base_url.strip().startswith("https://api.sprites.dev/v1/gateway/")
            if provider != "ollama" and not api_key and not is_sprites_gateway:
                continue

            try:
                endpoint = resolve_provider_endpoint(
                    provider, base_url=base_url, allow_local=settings.is_dev_or_test
                )
            except ValueError as exc:
                logger.warning(
                    "Skipping LLM provider due to invalid/SSRF-blocked URL",
                    extra={"provider": provider, "error": str(exc)},
                )
                continue

            model = (
                settings.llm_model.strip()
                if is_primary and settings.llm_model.strip()
                else DEFAULT_PROVIDER_MODELS.get(provider, "gpt-4o-mini")
            )
            candidates.append(
                LlmCandidate(
                    provider=provider,
                    endpoint=endpoint,
                    api_key=api_key,
                    model=model,
                )
            )
        return candidates

    @property
    def is_configured(self) -> bool:
        """Return True if at least one validated LLM provider candidate is ready."""
        return len(self.candidates) > 0

    async def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_s: float | None = None,
    ) -> dict[str, Any] | None:
        """Call configured LLM providers in failover order, returning parsed JSON or None."""
        if not self.candidates:
            return None

        effective_timeout = timeout_s if timeout_s is not None else self.timeout_s
        async with httpx.AsyncClient(timeout=effective_timeout, follow_redirects=False) as client:
            for candidate in self.candidates:
                headers = {"Content-Type": "application/json"}
                if candidate.api_key:
                    headers["Authorization"] = f"Bearer {candidate.api_key}"
                if candidate.provider == "openrouter":
                    headers["HTTP-Referer"] = "https://detonatepilot.local"
                    headers["X-Title"] = "DetonatePilot Forensic Gate"

                body: dict[str, Any] = {
                    "model": candidate.model,
                    "temperature": 0.0,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                }
                if candidate.provider in {"openai", "openrouter", "groq"}:
                    body["response_format"] = {"type": "json_object"}

                try:
                    resp = await client.post(candidate.endpoint, headers=headers, json=body)
                    if resp.status_code >= 400:
                        logger.warning(
                            "LLM provider returned error status; failing over",
                            extra={
                                "provider": candidate.provider,
                                "status_code": resp.status_code,
                            },
                        )
                        continue
                    data = resp.json()
                    content = (
                        data.get("choices", [{}])[0]
                        .get("message", {})
                        .get("content", "")
                    )
                    parsed = _extract_json_object(str(content))
                    if parsed is not None:
                        return parsed
                    logger.warning(
                        "LLM provider returned non-JSON content; failing over",
                        extra={"provider": candidate.provider},
                    )
                except (httpx.HTTPError, ValueError, KeyError, IndexError) as exc:
                    logger.warning(
                        "LLM provider request failed; failing over",
                        extra={"provider": candidate.provider, "error": str(exc)},
                    )
                    continue

        return None
