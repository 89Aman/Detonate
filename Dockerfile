# syntax=docker/dockerfile:1
# Optimized multi-stage Cloud Run build for Detonate Control Plane API.
# Dependencies are installed in a cached layer before app code is copied so
# code-only commits rebuild in seconds and keep Cloud Build costs minimal.

# ---------------------------------------------------------------------------
# Stage 1: Builder (installs locked Python dependencies with uv)
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /uvx /bin/

WORKDIR /app

# Dependency layer: stays cached unless pyproject.toml or uv.lock changes
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project \
    || uv sync --no-dev --no-install-project

# App package layer: installs control_plane/execution_plane mapping cleanly (<2s)
COPY control-plane/ ./control-plane/
COPY execution-plane/ ./execution-plane/
RUN uv sync --frozen --no-dev --no-editable \
    || uv sync --no-dev --no-editable

# ---------------------------------------------------------------------------
# Stage 2: Minimal Runtime Image (non-root, no build tools)
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}" \
    PORT=8080

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10002 appuser \
    && useradd --uid 10002 --gid 10002 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --chown=appuser:appuser control-plane/ ./control-plane/
COPY --chown=appuser:appuser execution-plane/ ./execution-plane/

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/api/v1/health', timeout=3)"]

CMD ["sh", "-c", "exec uvicorn control_plane.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
