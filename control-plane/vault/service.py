"""Control-plane BYOK Vault service (store, rotate, mask, decrypt, validate-ping)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from control_plane.logging import get_logger
from control_plane.vault.crypto import decrypt_secret, encrypt_secret, generate_kek

logger = get_logger(__name__)

SUPPORTED_VAULT_PROVIDERS: tuple[str, ...] = ("gemini", "openrouter", "openai", "anthropic", "groq", "grok")

_VALIDATION_ENDPOINTS: dict[str, tuple[str, str]] = {
    "openai": ("https://api.openai.com/v1/models", "bearer"),
    "openrouter": ("https://openrouter.ai/api/v1/auth/key", "bearer"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/models", "x-goog-api-key"),
    "anthropic": ("https://api.anthropic.com/v1/models", "x-api-key"),
    "groq": ("https://api.groq.com/openai/v1/models", "bearer"),
    "grok": ("https://api.x.ai/v1/models", "bearer"),
}

_MODEL_LIST_ENDPOINTS: dict[str, tuple[str, str]] = {
    **_VALIDATION_ENDPOINTS,
    "openrouter": ("https://openrouter.ai/api/v1/models", "bearer"),
}

DEFAULT_VAULT_MODELS: dict[str, str] = {
    "openrouter": "anthropic/claude-3.5-sonnet",
    "grok": "grok-2-latest",
    "groq": "llama-3.3-70b-versatile",
    "gemini": "gemini-2.5-flash",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet-latest",
}


def detect_provider_by_prefix(api_key: str) -> str | None:
    """Infer an LLM provider from well-known API key prefixes."""
    cleaned = api_key.strip()
    if not cleaned:
        return None
    if cleaned.startswith("sk-or-"):
        return "openrouter"
    if cleaned.startswith("xai-"):
        return "grok"
    if cleaned.startswith("gsk_"):
        return "groq"
    if cleaned.startswith("AIza"):
        return "gemini"
    if cleaned.startswith("sk-ant-"):
        return "anthropic"
    if cleaned.startswith("sk-proj-") or cleaned.startswith("sk-"):
        return "openai"
    return None


def _build_auth_headers(auth_style: str, api_key: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    if auth_style == "bearer":
        headers["Authorization"] = f"Bearer {api_key}"
    elif auth_style == "x-goog-api-key":
        headers["x-goog-api-key"] = api_key
    elif auth_style == "x-api-key":
        headers["x-api-key"] = api_key
        headers["anthropic-version"] = "2023-06-01"
    return headers


def _extract_model_ids(provider: str, payload: Any, *, limit: int = 100) -> list[str]:
    """Extract deduplicated model IDs from provider /models JSON responses."""
    if not isinstance(payload, dict):
        return []
    seen: set[str] = set()
    models: list[str] = []

    if provider == "gemini":
        items = payload.get("models")
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if name.startswith("models/"):
                    name = name[len("models/") :]
                if name and name not in seen:
                    seen.add(name)
                    models.append(name)
                    if len(models) >= limit:
                        break
        return models

    items = payload.get("data")
    if isinstance(items, list):
        for item in items:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("id") or "").strip()
            if model_id and model_id not in seen:
                seen.add(model_id)
                models.append(model_id)
                if len(models) >= limit:
                    break
    return models


class VaultService:
    """Manages encrypted BYOK LLM provider keys strictly inside the Control Plane."""

    def __init__(self, store: Any, kek_b64: str = "") -> None:
        self.store = store
        self._kek_b64 = kek_b64.strip() or generate_kek()
        if not kek_b64.strip():
            logger.warning("BYOK_MASTER_KEK_B64 is unset; using ephemeral process-local KEK.")

    @staticmethod
    def _normalize_provider(provider: str) -> str:
        clean = provider.strip().lower()
        if clean not in SUPPORTED_VAULT_PROVIDERS:
            raise ValueError(
                f"Unsupported provider '{provider}'. Supported: {', '.join(SUPPORTED_VAULT_PROVIDERS)}."
            )
        return clean

    @staticmethod
    def _aad(installation_id: str, provider: str) -> bytes:
        return f"{installation_id}:{provider}".encode()

    @staticmethod
    def _mask_record(record: dict[str, Any]) -> dict[str, Any]:
        return {
            "installation_id": str(record.get("installation_id", "")),
            "provider": str(record.get("provider", "")),
            "last4": str(record.get("last4", "")),
            "masked_key": f"••••{record.get('last4', '')}",
            "status": str(record.get("status", "active")),
            "key_version": int(record.get("key_version", 1)),
            "created_at": record.get("created_at"),
            "updated_at": record.get("updated_at"),
        }

    async def store_key(
        self,
        *,
        installation_id: str,
        provider: str,
        api_key: str,
    ) -> dict[str, Any]:
        """Encrypt and persist (or rotate) a provider API key, returning masked metadata only."""
        clean_provider = self._normalize_provider(provider)
        env = encrypt_secret(
            api_key,
            self._kek_b64,
            aad=self._aad(installation_id, clean_provider),
        )
        saved = await self.store.upsert_vault_key(
            installation_id=installation_id,
            provider=clean_provider,
            wrapped_dek_b64=env.wrapped_dek,
            encrypted_key_b64=env.ciphertext,
            nonce_b64=env.nonce,
            last4=env.last4,
        )
        return self._mask_record(saved)

    async def rotate_key(
        self,
        *,
        installation_id: str,
        provider: str,
        new_api_key: str,
    ) -> dict[str, Any]:
        """Rotate an existing provider API key with a fresh DEK and nonce."""
        return await self.store_key(
            installation_id=installation_id,
            provider=provider,
            api_key=new_api_key,
        )

    async def list_masked_keys(self, installation_id: str) -> list[dict[str, Any]]:
        """List stored BYOK keys for an installation with only masked last-4 metadata."""
        rows = await self.store.list_vault_keys(installation_id)
        return [self._mask_record(r) for r in rows]

    async def decrypt_key(self, installation_id: str, provider: str) -> str | None:
        """Decrypt a stored provider key for Control-Plane-only LLM calls."""
        clean_provider = self._normalize_provider(provider)
        record = await self.store.get_vault_key(installation_id, clean_provider)
        if not record or record.get("status", "active") != "active":
            return None
        return decrypt_secret(
            wrapped_dek_b64=str(record["wrapped_dek_b64"]),
            nonce_b64=str(record["nonce_b64"]),
            ciphertext_b64=str(record["encrypted_key_b64"]),
            kek_b64=self._kek_b64,
            aad=self._aad(installation_id, clean_provider),
        )

    async def validate_ping(
        self,
        provider: str,
        api_key: str,
        *,
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
        """Verify a provider API key with a lightweight outbound GET request."""
        clean_provider = self._normalize_provider(provider)
        cleaned_key = api_key.strip()
        if not cleaned_key:
            return {"valid": False, "provider": clean_provider, "status_code": 0, "detail": "Empty API key."}

        url, auth_style = _VALIDATION_ENDPOINTS[clean_provider]
        headers = _build_auth_headers(auth_style, cleaned_key)

        try:
            async with httpx.AsyncClient(timeout=timeout_s) as client:
                resp = await client.get(url, headers=headers)
            valid = 200 <= resp.status_code < 300
            return {
                "valid": valid,
                "provider": clean_provider,
                "status_code": resp.status_code,
                "detail": "Key verified." if valid else f"Provider returned HTTP {resp.status_code}.",
            }
        except httpx.HTTPError as exc:
            return {
                "valid": False,
                "provider": clean_provider,
                "status_code": 0,
                "detail": f"Validation request failed: {type(exc).__name__}",
            }

    async def _list_live_models(
        self,
        provider: str,
        api_key: str,
        *,
        timeout_s: float = 10.0,
    ) -> list[str]:
        url, auth_style = _MODEL_LIST_ENDPOINTS[provider]
        headers = _build_auth_headers(auth_style, api_key.strip())
        try:
            async with httpx.AsyncClient(timeout=timeout_s) as client:
                resp = await client.get(url, headers=headers)
            if 200 <= resp.status_code < 300:
                models = _extract_model_ids(provider, resp.json())
                if models:
                    return models
        except (httpx.HTTPError, ValueError):
            pass
        fallback = DEFAULT_VAULT_MODELS.get(provider, "")
        return [fallback] if fallback else []

    async def detect_and_list_models(
        self,
        api_key: str,
        *,
        provider_hint: str | None = None,
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
        """Auto-detect the LLM provider for an API key and return available + recommended models."""
        cleaned_key = api_key.strip()
        if not cleaned_key:
            return {
                "detected": False,
                "provider": None,
                "valid": False,
                "recommended_model": "",
                "available_models": [],
                "detail": "Empty API key.",
            }

        prefix_match = detect_provider_by_prefix(cleaned_key)
        hint_clean = (provider_hint or "").strip().lower()
        if hint_clean not in SUPPORTED_VAULT_PROVIDERS:
            hint_clean = ""

        candidates: list[str] = []
        for candidate in (prefix_match, hint_clean, *SUPPORTED_VAULT_PROVIDERS):
            if candidate and candidate not in candidates:
                candidates.append(candidate)

        matched_provider: str | None = None
        if prefix_match:
            res = await self.validate_ping(prefix_match, cleaned_key, timeout_s=timeout_s)
            if res.get("valid"):
                matched_provider = prefix_match

        if matched_provider is None:
            remaining = [p for p in candidates if p != prefix_match]
            results = await asyncio.gather(
                *(self.validate_ping(p, cleaned_key, timeout_s=timeout_s) for p in remaining),
                return_exceptions=False,
            )
            for p, res in zip(remaining, results, strict=True):
                if res.get("valid"):
                    matched_provider = p
                    break

        if matched_provider is None:
            fallback_provider = prefix_match
            fallback_model = DEFAULT_VAULT_MODELS.get(fallback_provider, "") if fallback_provider else ""
            return {
                "detected": fallback_provider is not None,
                "provider": fallback_provider,
                "valid": False,
                "recommended_model": fallback_model,
                "available_models": [fallback_model] if fallback_model else [],
                "detail": (
                    f"Matched {fallback_provider} prefix, but key validation did not succeed."
                    if fallback_provider
                    else "Could not verify key against any supported provider."
                ),
            }

        available_models = await self._list_live_models(
            matched_provider,
            cleaned_key,
            timeout_s=timeout_s,
        )
        default_model = DEFAULT_VAULT_MODELS.get(matched_provider, "")
        if default_model and default_model in available_models:
            recommended_model = default_model
        elif available_models:
            recommended_model = available_models[0]
        else:
            recommended_model = default_model

        return {
            "detected": True,
            "provider": matched_provider,
            "valid": True,
            "recommended_model": recommended_model,
            "available_models": available_models,
            "detail": f"Detected {matched_provider} and loaded {len(available_models)} available model(s).",
        }
