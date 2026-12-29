# Resume Highlights & System Design Pitch — DetonatePilot

> All metrics below are strictly grounded in verified local benchmark runs (`benchmarks/results.json`, 5 iterations/workload via `local_subprocess` backend on Python 3.13.3) and automated test execution (`uv run pytest -v`, 32/32 passing). Fly.io Sprites CoW configs (`fly.toml`, `fly.chamber.toml`, `FlySpritesBackend`) are included for production cloud deployment.

---

## Senior-Level Resume Bullet Points

- **Architected a zero-secret PR forensic verification platform (`DetonatePilot`)** separating a trusted FastAPI control plane from an egress-locked, stdlib-only execution plane (`execution-plane/`), combining static diff triage, per-run random honey-canaries, an ephemeral ECDSA HTTP/HTTPS MitM sinkhole, PEP 578 audit hooks, and SHA-256 filesystem blast diffing; **raised attack/defect detection from 33.3% (static-only baseline) to 100.0% with 0.0% false positives** across 5 red-team and benign PR workloads.
- **Engineered a deterministic, prompt-injection-proof Policy Gate (`PolicyGate`) ahead of LLM synthesis** with randomized `<untrusted_pr_data nonce="...">` delimiters and immutable floor enforcement (`apply_policy_floor`), achieving a **100.0% immutable `BLOCK` rate on active supply-chain exfiltration and prompt-injection PRs** (vs. 0.0% static-only) while guaranteeing that hostile LLM outputs can never downgrade a security block.
- **Built a sub-10ms fast-path triage engine and guaranteed `try/finally` workspace rewind loop**, skipping detonation for provably benign docs-only PRs (**8.30 ms P50 / 9.35 ms P95** local pipeline latency) while completing full sandboxed detonation and verified `.sentinel` rewind in **1.32–1.64 s P50** (**5.05–6.22 ms P50** local ephemeral rewind, 100% rewind verification rate) with automatic chamber quarantine on integrity failure and production Fly.io Sprites CoW backend support.
- **Delivered production GitHub App & Inspector UI integration** featuring constant-time `X-Hub-Signature-256` HMAC verification, commit-SHA idempotency, GitHub Check Runs with file/line annotations, single in-place PR comment updates (`<!-- detonate-pilot-report:v1 -->`), fail-closed secret/SSRF validation, and a React 18 + TypeScript + Vite real-time SSE Forensic Inspector (**32/32 unit & end-to-end pytest checks passing, 0 ruff lint errors**).

---

## 60-Second System Design Interview Pitch

> "AI coding agents and open-source contributors are flooding repositories with pull requests that look clean on the surface but fail at runtime or hide supply-chain payloads in test hooks and dependency files. Pure static AI code reviewers guess—they can't execute code, they miss runtime exfiltration, and they're trivially tricked by prompt injection hidden in PR comments or diffs.
>
> I built **DetonatePilot**, a three-stage PR forensic verification platform with a strict **Control Plane vs. Execution Plane trust boundary**. The Control Plane holds GitHub App keys, LLM credentials, and the database, and runs Stage 1 deterministic triage—redacting secrets before any LLM sees them and skipping detonation for docs-only PRs in **8.3 ms P50**. For code PRs, Stage 2 streams only the patch, an allow-listed command plan, and **per-run random honey-canaries** into an egress-locked, zero-secret execution chamber armed with an ephemeral ECDSA HTTPS MitM sinkhole, PEP 578 audit hooks, and SHA-256 filesystem diffing.
>
> The critical security invariant is **Stage 3A: a deterministic Policy Gate that runs *before* the LLM**. Any canary leak, unapproved sinkhole egress, forbidden persistence write, or failed rewind triggers an immutable `BLOCK` that the Stage 3B Forensic Synthesizer LLM cannot downgrade—even under direct prompt injection. Every run finishes with a guaranteed `try/finally` workspace rewind verified against a `.sentinel` SHA-256 hash—taking **~5–6 ms P50** in the local sandbox runner and backed by Fly.io Sprites CoW snapshots in production—bringing red-team detection from **33.3% static-only to 100%** with zero false positives."
