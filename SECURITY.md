# Security Policy

## Supported Versions

Security updates are provided for the latest `main` branch release of PatchPilot × Detonate.

| Version | Supported |
| :--- | :--- |
| `0.1.x` (`main`) | Yes |

## Architecture Security Boundaries

1. **BYOK Envelope Encryption:** Tenant LLM API keys are encrypted in the Control Plane using AES-256-GCM with a per-tenant random 256-bit Data Encryption Key (DEK) wrapped by a Master Key Encryption Key (KEK). Plaintext keys are decrypted strictly in memory during Control Plane requests and are never stored in Firestore or injected into execution sandboxes.
2. **Firestore & Storage Isolation:** Client access is governed by default-deny `firestore.rules` and `storage.rules`. Sensitive server collections (`byok_vault_keys`, `idempotency_keys`, `system_state`) reject all client reads and writes.
3. **Zero-Trust Sandbox Egress:** Execution sandboxes receive only ephemeral decoy canary credentials, run with non-root privileges and resource limits, and route outbound traffic through an isolated sinkhole that drops real external connections and blocks cloud metadata endpoints.
4. **Webhook & SSRF Hardening:** Inbound GitHub webhooks require valid `X-Hub-Signature-256` HMAC-SHA256 verification. Outbound LLM/API base URLs enforce HTTPS and reject loopback, private, link-local, and metadata IP ranges outside development/test mode.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories** ("Report a vulnerability" in the repository Security tab) with:
- A clear description of the affected component and attack vector.
- Minimal reproduction steps or proof-of-concept payload.
- Potential impact on tenant isolation, BYOK confidentiality, or sandbox containment.

We aim to acknowledge reports within 48 hours and provide a remediation timeline once reproduced.
