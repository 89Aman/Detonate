# syntax=docker/dockerfile:1
# Fast multi-stage Cloud Run build for Detonate Control Plane API.
# - Stage 1 installs locked dependencies ONCE (cached unless pyproject.toml/uv.lock change).
# - Stage 2 copies .venv and maps control-plane -> control_plane & execution-plane -> execution_plane
#   directly via PYTHONPATH=/app (zero second uv sync, zero apt-get overhead).

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /bin/

WORKDIR /app

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project \
    || uv sync --no-dev --no-install-project

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH="/app" \
    PATH="/app/.venv/bin:${PATH}" \
    PORT=8080

RUN groupadd --gid 10002 appuser \
    && useradd --uid 10002 --gid 10002 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /app/.venv /app/.venv
COPY --chown=appuser:appuser control-plane/ ./control_plane/
COPY --chown=appuser:appuser execution-plane/ ./execution_plane/

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/api/v1/health', timeout=3)"]

CMD ["sh", "-c", "exec uvicorn control_plane.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
