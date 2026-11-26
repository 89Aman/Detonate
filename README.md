# Detonate — Zero-Trust Personal PR Detonation Agent

**Built for Fly.io Hacksgiving 2026** · 2 Fly.io Sprites · 2 Zero-Secret Connectors · Sub-Second CoW Checkpoint Rewind

**Detonate** is a personal zero-trust security and behavioral execution agent that watches your GitHub PR review queue and lets you safely inspect, install, and detonate untrusted Python pull requests from your terminal (`detonate check <pr-url>`) or private Mission Control UI **before** ever running `gh pr checkout` or `uv sync` on your laptop.

---

## Architecture

```mermaid
flowchart LR
    CLI["Local CLI\ndetonate check <pr-url>"] -->|"HTTPS + Bearer Token (SSE)"| Control
    UI["Owner Browser\n(GitHub Inbox + Mission Control)"] -->|"HTTPS + HttpOnly Cookie"| Control

    subgraph FreePlan["Fly.io Free Plan (2 of 3 Sprites · $5/mo)"]
        Control["ctrl-detonate Sprite\nFastAPI + SQLite (WAL) + React UI\nZERO Unpack · Deterministic Diff Triage"]
        Chamber["chamber-detonate Sprite\nImmutable pristine-base CoW Checkpoint\nPre-baked: uv cache + harness + ECDSA CA\nZERO Connectors · ZERO Secrets · Deny-All Net"]
    end

    subgraph FlyGateway["Fly.io Control Plane (Zero-Secret Connectors)"]
        GH["GitHub Connector\nctrl=200 · chamber=403"]
        OR["OpenRouter Connector\nctrl=200 · chamber=403"]
    end

    Control -->|"Gateway HTTP (no raw keys)"| GH
    Control -->|"1 Compact Synthesis Call (~2s)"| OR
    Control -->|"Raw Tarball Stream + Single Streaming Exec\nParallel Restore to pristine-base (~0.7s)"| Chamber
    Chamber -.->|"Gateway Probe = 403 DENIED"| FlyGateway
```

### Why Fly.io Sprites + Connectors Make This Unique
- **Zero-Secret Connectors (`200` vs `403`):** Only `ctrl-detonate` holds access to the GitHub and OpenRouter Connectors. `chamber-detonate` receives `HTTP 403 Forbidden` (verified live on every detonation) and contains zero real credentials.
- **Immutable `pristine-base` CoW Rewind (`< 1s`):** `uv`, `pytest`, `strace`, `openssl`, pre-warmed wheels, `/opt/detonate/harness.py`, and a sandbox-only ECDSA Root CA are baked once. Every run rewinds `chamber-detonate` in parallel with OpenRouter synthesis.
- **Zero-Unpack Controller Boundary:** `ctrl-detonate` streams raw GitHub tarball bytes directly into `chamber-detonate` and never extracts or imports untrusted repository code.
- **Defense-in-Depth Telemetry:** Combines narrow `strace` (`execve,connect,unlink,unlinkat`), a zero-noise PEP 578 `sys.addaudithook` (`sitecustomize.py`), an ephemeral sandbox-only HTTPS MitM sinkhole (with honest `sni_only` reporting for pinned TLS), inert honey-canaries, and pre/post filesystem SHA-256 diffing.
- **Honest Behavioral Verdicts:** Detonate never outputs a misleading `SAFE` stamp; verdicts use `NO_MALICIOUS_BEHAVIOR_OBSERVED`, `SUSPICIOUS_BEHAVIOR_DETECTED`, `MALICIOUS_BEHAVIOR_CONFIRMED`, or `INCONCLUSIVE`, with deterministic post-LLM floor overrides so prompt injections in `README.md` cannot suppress confirmed telemetry.

---

## Repository Structure

```text
├── backend/              # FastAPI + SQLite WAL + sprites-py orchestrator + triage + pytest suite
├── chamber/              # Standalone forensic runner & PEP 578 audit hook baked into pristine-base
├── cli/                  # Zero-dependency local terminal CLI (`python cli/detonate.py check <pr-url>`)
├── demo-fixture/         # Clean csvkit-lite base + PR #1 (booby-trapped) + PR #2 (clean)
├── docs/                 # DETONATE_PRD.md, base.md, and OWNER_TODO.md
├── frontend/             # React + Vite + Tailwind Mission Control UI
└── scripts/              # setup_sprites.py (--bake/--verify), deploy_control.py, seed_demo_repo.py
```

---

## Quickstart

### 1. Fly.io Setup (Step 0)
Follow [docs/OWNER_TODO.md](docs/OWNER_TODO.md) to create `ctrl-detonate` and `chamber-detonate`, configure the **GitHub** and **OpenRouter** Connectors (with `"Allow all sprites"` disabled and only `ctrl-detonate` permitted), verify `200` vs `403` in Fly's Gateway Playground, and copy `.env.example` to `.env`.

### 2. Provision & Verify Live Gate
```bash
cd backend && uv sync && cd ..
uv run --project backend python scripts/setup_sprites.py --bake --verify
```

### 3. Build Frontend & Deploy Controller Sprite
```bash
cd frontend && npm install && npm run build && cd ..
uv run --project backend python scripts/deploy_control.py
```

### 4. Use the Personal CLI (`detonate check`)
```bash
export DETONATE_URL="https://ctrl-detonate-<org>.sprites.app"
export DETONATE_TOKEN="<your-DETONATE_OWNER_SECRET>"

python cli/detonate.py health
python cli/detonate.py inbox
python cli/detonate.py check https://github.com/<owner>/<repo>/pull/1
```

Exit codes: `0` (`NO_MALICIOUS_BEHAVIOR_OBSERVED`), `2` (`SUSPICIOUS_BEHAVIOR_DETECTED`), `3` (`MALICIOUS_BEHAVIOR_CONFIRMED`), `1` (error/inconclusive), `4` (auth error).

---

## Threat Model & Honest Limitations
- Behavioral verdicts cover **observed package installation, pytest execution, and changed-module imports** inside `chamber-detonate`. Unexecuted sleeper code paths still require human code review.
- Standard Python/`curl` HTTPS exfiltration is decrypted inside the sandbox using the ephemeral ECDSA CA; certificate-pinned TLS clients are transparently flagged as `sni_only` alongside `strace connect()` IP/port telemetry.
- Zero GitHub writes occur before explicit owner approval (`POST /api/v1/detonations/{id}/approve`).

## License
[MIT](LICENSE)
