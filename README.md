# Detonate — Zero-Trust PR Detonation Agent

Zero-trust behavioral execution agent built on 2 Fly.io Sprites and zero-secret Connectors.

**Detonate** watches your GitHub PR review queue and lets you inspect, install, and detonate untrusted Python pull requests inside an isolated sandbox from your terminal or Mission Control UI before checking them out locally.

## Architecture

```mermaid
flowchart LR
    Client["CLI / Mission Control UI"] -->|HTTPS| Control["ctrl-detonate Sprite"]
    Control -->|Tarball Stream| Chamber["chamber-detonate Sprite"]
    Control -->|Allowed 200| Connectors["Fly.io Connectors"]
    Chamber -.->|Denied 403| Connectors
```

### Key Properties
- **Zero-Secret Connectors (`200` vs `403`):** Only `ctrl-detonate` can access the GitHub and OpenRouter Connectors. `chamber-detonate` holds zero credentials and receives `HTTP 403 Forbidden` (verified live on every run).
- **Immutable `pristine-base` CoW Rewind:** `uv`, `pytest`, `strace`, `openssl`, pre-warmed wheels, `/opt/detonate/harness.py`, and a sandbox-only ECDSA Root CA are baked into a checkpoint that rewinds before each detonation.
- **Zero-Unpack Controller Boundary:** `ctrl-detonate` streams raw GitHub tarball bytes directly into `chamber-detonate` and never extracts or imports untrusted repository code.
- **Defense-in-Depth Telemetry:** Combines narrow `strace` (`execve,connect,unlink,unlinkat`), a PEP 578 `sys.addaudithook` (`sitecustomize.py`), an ephemeral sandbox-only HTTPS MitM sinkhole (with `sni_only` reporting for pinned TLS), inert honey-canaries, and pre/post filesystem SHA-256 diffing.
- **Deterministic Verdict Floors:** Verdicts use `NO_MALICIOUS_BEHAVIOR_OBSERVED`, `SUSPICIOUS_BEHAVIOR_DETECTED`, `MALICIOUS_BEHAVIOR_CONFIRMED`, or `INCONCLUSIVE`, with post-LLM floor overrides so prompt injections in untrusted PRs cannot suppress confirmed telemetry.

## Repository Structure

```text
├── backend/              # FastAPI + SQLite WAL + sprites-py orchestrator + triage + pytest suite
├── chamber/              # Standalone forensic runner & PEP 578 audit hook baked into pristine-base
├── cli/                  # Zero-dependency local terminal CLI
├── demo-fixture/         # Clean csvkit-lite base + PR #1 (booby-trapped) + PR #2 (clean)
├── docs/                 # DETONATE_PRD.md, base.md, and OWNER_TODO.md
├── frontend/             # React + Vite + Tailwind Mission Control UI
└── scripts/              # setup_sprites.py, deploy_control.py, seed_demo_repo.py
```

## Threat Model & Limitations
- Behavioral verdicts cover observed package installation, `pytest` execution, and changed-module imports inside `chamber-detonate`. Unexecuted code paths still require human review.
- Standard Python/`curl` HTTPS traffic is decrypted inside the sandbox using the ephemeral ECDSA CA; certificate-pinned TLS clients are flagged as `sni_only` alongside `strace connect()` IP/port telemetry.
- Zero GitHub writes occur before explicit owner approval.

## License
[MIT](LICENSE)
