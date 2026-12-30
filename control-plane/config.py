"""Fail-closed configuration for DetonatePilot Control Plane."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_PATTERNS = (
    "change-me",
    "changeme",
    "placeholder",
    "replace-me",
    "your-",
    "dev-only",
    "dev-secret",
    "insecure",
    "default-secret",
    "example-secret",
    "supersecret",
)

_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "169.254.169.254",
    "fd00:ec2::254",
}


def _is_weak_or_placeholder_secret(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 16:
        return True
    lower = cleaned.lower()
    return any(pattern in lower for pattern in _PLACEHOLDER_PATTERNS)


def validate_llm_base_url(url: str, *, allow_local: bool = False) -> str:
    """Validate an outbound LLM/API base URL against SSRF and insecure schemes."""
    raw = url.strip()
    if not raw:
        return ""

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if parsed.username or parsed.password:
        raise ValueError("URL must not contain embedded credentials.")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("URL must include a valid hostname.")

    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal"):
        raise ValueError(f"Blocked internal/metadata host in URL: {host}")

    is_localhost = host in {"localhost", "127.0.0.1", "::1"}
    if scheme != "https" and not (allow_local and scheme == "http" and is_localhost):
        raise ValueError(f"URL scheme '{scheme}' is not allowed; HTTPS is required.")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if ip.is_loopback:
            if not allow_local:
                raise ValueError(f"Loopback IP is not allowed in URL: {host}")
        elif (
            ip.is_private
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Non-public IP address is not allowed in URL: {host}")
    elif is_localhost and not allow_local:
        raise ValueError("Localhost URL is not allowed outside development/test mode.")

    return raw.rstrip("/")


class Settings(BaseSettings):
    """Control-plane settings with fail-closed production validation."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"

    # Execution & Storage backend selection
    execution_backend: Literal["local", "sprites"] = "local"
    storage_backend: Literal["sqlite", "firestore"] = "sqlite"
    database_path: str = "./data/detonate_pilot.db"

    # Firebase / GCP configuration (control plane only)
    firebase_project_id: str = ""
    firebase_storage_bucket: str = ""
    google_application_credentials: str = ""

    # Base64-encoded 32-byte AES-256 Master KEK for BYOK Vault
    byok_master_kek_b64: str = ""

    # Control-plane auth secrets (must be set in production)
    control_plane_api_token: str = ""
    session_signing_key: str = ""

    # GitHub App & webhook credentials (control plane only)
    github_webhook_secret: str = ""
    github_app_id: str = ""
    github_private_key_b64: str = ""
    github_token: str = ""

    # LLM synthesizer config (control plane only)
    llm_provider: str = "openrouter"
    llm_api_key: str = ""
    llm_model: str = "anthropic/claude-3.5-sonnet"
    llm_base_url: str = ""
    llm_fallback_providers: str = ""
    openai_api_key: str = ""
    openrouter_api_key: str = ""
    gemini_api_key: str = ""
    groq_api_key: str = ""

    # Sandbox limits & Fly.io Sprites config
    allow_pypi_fallback: bool = False
    command_timeout_seconds: int = Field(default=60, ge=5, le=600)
    detonation_timeout_seconds: int = Field(default=120, ge=10, le=900)
    docker_sandbox_image: str = "detonate-pilot-execution:latest"

    fly_api_token: str = ""
    sprite_chamber_name: str = "chamber-detonate"
    sprite_pristine_checkpoint_id: str = "v5"
    sprite_sentinel_sha256: str = ""
    sprites_api_base: str = "https://api.sprites.dev"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Sentry observability (optional; leave empty to disable)
    sentry_dsn: str = ""
    sentry_environment: str = ""
    sentry_traces_sample_rate: float | None = None

    @property
    def is_dev_or_test(self) -> bool:
        return self.app_env in ("development", "test")

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def fallback_providers_list(self) -> list[str]:
        return [p.strip().lower() for p in self.llm_fallback_providers.split(",") if p.strip()]

    @model_validator(mode="after")
    def _validate_security_invariants(self) -> Settings:
        allow_local = self.is_dev_or_test

        if self.llm_base_url:
            self.llm_base_url = validate_llm_base_url(self.llm_base_url, allow_local=allow_local)

        if self.sprites_api_base:
            self.sprites_api_base = validate_llm_base_url(self.sprites_api_base, allow_local=allow_local)

        if not self.is_dev_or_test:
            missing_or_weak: list[str] = []
            for field_name in (
                "github_webhook_secret",
                "control_plane_api_token",
                "session_signing_key",
            ):
                val = getattr(self, field_name)
                if _is_weak_or_placeholder_secret(val):
                    missing_or_weak.append(field_name.upper())

            if self.execution_backend == "sprites" and _is_weak_or_placeholder_secret(self.fly_api_token):
                missing_or_weak.append("FLY_API_TOKEN")

            if missing_or_weak:
                joined = ", ".join(missing_or_weak)
                raise ValueError(
                    f"Fail-closed startup error in '{self.app_env}' mode: "
                    f"missing, short (<16 chars), or placeholder secret(s): {joined}."
                )

        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
