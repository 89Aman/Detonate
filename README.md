![Detonate Banner](./docs/assets/banner.png)

# Detonate

**Zero-Trust Pull Request Verification Engine** — combining deterministic static triage, parallel specialist code review, and isolated runtime sandboxing into a single, evidence-backed merge verdict.

---

## Overview

Modern pull-request checks split into two incomplete halves: static AI reviewers that miss obfuscated runtime behavior, and CI pipelines that execute untrusted PR code inside environments holding real repository credentials.

**Detonate** unifies both stages:
- **Deterministic Static Triage:** Parses diffs and file trees in milliseconds to classify pull requests into **Tier 0** (docs/CSS fast-path), **Tier 1** (application logic), or **Tier 2** (manifests, lockfiles, CI workflows, install hooks, or dynamic execution primitives).
- **Parallel Specialist Review:** Dispatches dedicated **Security**, **Logic & Correctness**, and **Dependency & Supply-Chain** specialists over the diff, returning structured file, line, severity, and patch recommendations.
- **Isolated Runtime Detonation:** Executes untrusted code inside ephemeral Copy-on-Write sandboxes seeded with decoy canary credentials and routed through an ECDSA MitM HTTPS sinkhole that blocks and logs unauthorized egress.
- **Evidence Correlation & Policy Gate:** Cross-references static flags with runtime telemetry under an immutable deterministic policy floor to publish one consolidated GitHub Check Run (`Safe to merge`, `Needs a look`, or `Blocked`) and live dashboard verdict.

---

## System Architecture

```text
GitHub Pull Request Webhook (HMAC-SHA256 + SHA Idempotency)
   │
   ▼
Control Plane (FastAPI + Firebase Auth + Cloud Firestore + Firebase Storage)
   ├── Stage 1: Deterministic Static Triage (Tier 0 / 1 / 2)
   ├── Stage 2 (Parallel for Tier 2):
   │     ├── PatchPilot Specialists (Security / Logic / Dependencies via BYOK Vault)
   │     └── Detonate Sandbox (CoW Container + Canary Secrets + HTTPS Sinkhole)
   └── Stage 3: Immutable Policy Gate + Verdict Synthesizer
         ├── Consolidated GitHub Check Run & Inline Annotations
         ├── Live Firestore Sync to Web Dashboard (Firebase Hosting)
         └── HMAC-Signed Forensic JSON Bundle (Firebase Storage)
```

---

## Security & Isolation Guarantees

- **Strict Secret Air-Gap:** Tenant LLM API keys (`gemini`, `openrouter`, `openai`, `anthropic`) are encrypted at rest with **AES-256-GCM envelope encryption** (per-tenant Data Encryption Key wrapped by a Master Key Encryption Key) and are never injected into the execution sandbox.
- **Zero-Trust Egress:** All outbound sandbox traffic is intercepted by a local TLS sinkhole. Real external exfiltration is dropped, and metadata endpoints (`169.254.169.254`, `.internal`, RFC1918 ranges) are blocked.
- **Fail-Closed Validation:** Webhook signatures are verified with constant-time HMAC-SHA256; Firestore Security Rules enforce default-deny access and lock `byok_vault_keys`, `idempotency_keys`, and `system_state` exclusively to the Control Plane Admin SDK.

---

## Core API Endpoints

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `POST` | `/webhooks/github` | HMAC-SHA256 | Ingests `pull_request` and `/detonate` `issue_comment` events |
| `GET` | `/api/v1/health` | Public | Control-plane, execution backend, and quarantine status |
| `GET` / `POST` | `/api/v1/installations` | Firebase ID Token | List or register GitHub App installations |
| `GET` / `PUT` | `/api/v1/installations/{id}/vault` | Firebase ID Token | Manage write-only BYOK LLM keys (masked last-4 display) |
| `GET` / `PATCH` | `/api/v1/repos/{id}/policy` | Firebase ID Token | Configure auto-checks, strict mode, and egress allowlists |
| `GET` | `/api/v1/runs` | Firebase ID Token | List pull request verification runs |
| `POST` | `/api/v1/runs/{id}/re-detonate` | Firebase ID Token | Re-run verification on an existing commit SHA |
| `GET` | `/api/v1/runs/{id}/bundle` | Firebase ID Token | Export an HMAC-SHA256 signed JSON forensic bundle |

---

## Documentation & Policies

- [Product & System Specification (v2)](./docs/v2.md)
- [Architecture Plan](./ARCHITECTURE_PLAN.md)
- [License (MIT)](./LICENSE)
- [Security Policy](./SECURITY.md)
- [Privacy Policy](./PRIVACY_POLICY.md)
- [Terms of Service](./TERMS_OF_SERVICE.md)
- [Acceptable Use Policy](./ACCEPTABLE_USE_POLICY.md)
- [Code of Conduct](./CODE_OF_CONDUCT.md)
