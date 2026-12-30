# Contributing to Detonate

Thank you for your interest in contributing to Detonate. This guide helps you set up a local development environment, run checks, and submit clean pull requests.

Please also review our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md) before contributing.

## Architecture Overview

Detonate is split into three main components:

- `control-plane/`: FastAPI REST/SSE API, GitHub App webhooks, deterministic triage, policy gate, BYOK Vault, and LLM synthesizer.
- `execution-plane/`: Isolated sandbox execution harness, telemetry collectors, and honey-canary/network traps.
- `web/`: React 18 + TypeScript + Vite + Tailwind CSS v4 dashboard.

## Prerequisites

- **Python** `3.12+`
- **uv** (`https://docs.astral.sh/uv/`) for Python dependency and virtualenv management
- **Node.js** `20+` and `npm`
- **Git**

## Local Development Setup

### 1. Clone and Configure Environment

```bash
git clone https://github.com/89Aman/Detonate.git
cd Detonate
```

For local frontend development, copy `web/.env.example` to `web/.env` and leave `VITE_FIREBASE_API_KEY` empty to run in Local Demo Mode, or provide your own Firebase web app values:

```bash
cp web/.env.example web/.env
```

Never commit `.env`, `.env.*` (except `.env.example`), `.key`, `.pem`, or `.db` files.

### 2. Backend (Control Plane)

Install dependencies with `uv` and start the FastAPI server using local SQLite storage and the local subprocess execution backend:

```bash
uv sync --dev
STORAGE_BACKEND=sqlite EXECUTION_BACKEND=local uv run uvicorn control_plane.main:app --reload --port 8000
```

On Windows PowerShell:

```powershell
uv sync --dev
$env:STORAGE_BACKEND = "sqlite"
$env:EXECUTION_BACKEND = "local"
uv run uvicorn control_plane.main:app --reload --port 8000
```

Health check: `http://127.0.0.1:8000/api/v1/health`

### 3. Frontend (`web/`)

```bash
cd web
npm install
npm run dev
```

Vite serves the frontend at `http://localhost:5173` and proxies `/api` and `/webhooks` to `http://127.0.0.1:8000`.

## Running Tests & Linting

Run these checks before opening a pull request:

```bash
# Backend unit tests
uv run pytest -q

# Backend lint
uv run ruff check control-plane execution-plane tests

# Frontend typecheck and production build
cd web && npm run build
```

## Pull Request Workflow

1. Check existing [issues](https://github.com/89Aman/Detonate/issues) (look for `good first issue` or `help wanted` labels).
2. Create a focused branch from `main` (e.g. `fix/repo-policy-id` or `feat/code-split-routes`).
3. Keep changes scoped and add or update tests for any behavior change.
4. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).
5. Ensure `pytest`, `ruff check`, and `npm run build` pass cleanly.
6. Open a pull request against `main` and fill out the PR template checklist.

## Reporting Security Issues

Do **not** open public GitHub issues for security vulnerabilities. Follow the disclosure instructions in [SECURITY.md](SECURITY.md).
