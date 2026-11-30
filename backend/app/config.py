"""Application settings for Detonate controller."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    sprites_token: str = Field(default="")
    ctrl_sprite_name: str = Field(default="ctrl-detonate")
    chamber_sprite_name: str = Field(default="chamber-detonate")

    pristine_base_checkpoint_id: str = Field(default="")
    pristine_sentinel_sha256: str = Field(default="")

    github_connection_id: str = Field(default="")
    github_app_id: str = Field(default="")
    github_app_private_key: str = Field(default="")
    openrouter_connection_id: str = Field(default="")
    openrouter_model: str = Field(default="google/gemini-2.5-flash")
    sprites_gateway_base: str = Field(default="https://api.sprites.dev/v1/gateway")

    detonate_owner_secret: str = Field(default="change-me-owner-secret-min-24-chars")
    session_signing_key: str = Field(default="change-me-session-signing-key-32-chars")

    sqlite_path: str = Field(default="/var/lib/detonate/detonate.db")
    frontend_dist_dir: str = Field(
        default=str(Path(__file__).resolve().parents[3] / "frontend" / "dist")
    )

    detonation_stage_timeout_s: int = Field(default=45, ge=5, le=120)
    detonation_wall_timeout_s: int = Field(default=90, ge=10, le=300)
    max_tarball_bytes: int = Field(default=15_728_640, ge=1024, le=50_000_000)

    def resolved_sprites_token(self) -> str:
        return self.sprites_token or os.environ.get("SPRITE_TOKEN", "")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
