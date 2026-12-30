"""Sentry SDK initialization for the DetonatePilot FastAPI Control Plane."""

from __future__ import annotations

import sentry_sdk
from sentry_sdk.integrations.fastapi import FastApiIntegration
from sentry_sdk.integrations.starlette import StarletteIntegration

from control_plane import __version__
from control_plane.config import Settings

_initialized_dsn: str | None = None


def init_sentry(cfg: Settings) -> bool:
    """Initialize Sentry for the Control Plane when SENTRY_DSN is configured."""
    global _initialized_dsn
    dsn = cfg.sentry_dsn.strip()
    if not dsn:
        return False
    if _initialized_dsn == dsn and sentry_sdk.is_initialized():
        return True

    environment = cfg.sentry_environment.strip() or cfg.app_env
    traces_sample_rate = (
        cfg.sentry_traces_sample_rate
        if cfg.sentry_traces_sample_rate is not None
        else (1.0 if cfg.is_dev_or_test else 0.1)
    )

    sentry_sdk.init(
        dsn=dsn,
        environment=environment,
        release=f"detonate-pilot@{__version__}",
        traces_sample_rate=traces_sample_rate,
        integrations=[
            StarletteIntegration(),
            FastApiIntegration(),
        ],
    )
    sentry_sdk.set_tag("service", "backend")
    _initialized_dsn = dsn
    return True
