"""Control-plane BYOK Vault service (store, rotate, mask, decrypt, validate-ping)."""

from __future__ import annotations

from typing import Any

import httpx

from control_plane.logging import get_logger
from control_plane.vault.crypto import decrypt_secret, encrypt_secret, generate_kek

logger = get_logger(__name__)

SUPPORTED_VAULT_PROVIDERS: tuple[str, ...] = ("gemini", "openrouter", "openai", "anthropic")

_VALIDATION_ENDPOINTS: dict[str, tuple[str, str]] = {
    "openai": ("https://api.openai.com/v1/models", "bearer"),
    "openrouter": ("https://openrouter.ai/api/v1/auth/key", "bearer"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/models", "x-goog-api-key"),
    "anthropic": ("https://api.anthropic.com/v1/models", "x-api-key"),
}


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
        headers: dict[str, str] = {}
        if auth_style == "bearer":
            headers["Authorization"] = f"Bearer {cleaned_key}"
        elif auth_style == "x-goog-api-key":
            headers["x-goog-api-key"] = cleaned_key
        elif auth_style == "x-api-key":
            headers["x-api-key"] = cleaned_key
            headers["anthropic-version"] = "2023-06-01"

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
