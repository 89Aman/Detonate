# Privacy Policy

**Effective Date:** 2026-12-29

This Privacy Policy explains how **PatchPilot × Detonate** collects, processes, and protects information when you use the web dashboard, Control Plane API, and GitHub App integration.

## 1. Information We Process

- **Account & Identity Data:** When you sign in via Firebase Authentication (GitHub or Google OAuth), we process your Firebase UID, display name, email address (if provided by the identity provider), and GitHub account login.
- **Repository & Pull Request Metadata:** Repository full names, pull request numbers, commit SHAs, branch names, PR titles/authors, and unified diffs submitted for verification.
- **BYOK LLM Credentials:** Optional API keys you supply for Gemini, OpenRouter, OpenAI, or Anthropic. These keys are encrypted immediately using AES-256-GCM envelope encryption; only the last four characters (`key_last4`) are retained in readable metadata for UI display.
- **Verification Telemetry:** Static specialist findings, sandbox command execution summaries, intercepted sinkhole request metadata, and signed forensic bundles.

## 2. How We Use Information

We process data strictly to:
- Authenticate your session and enforce tenant/organization membership access controls.
- Run automated static code review and isolated runtime verification on authorized pull requests.
- Publish GitHub Check Runs, inline annotations, and live status updates in the dashboard.
- Detect and prevent abuse, replay attacks, and unauthorized egress.

## 3. Infrastructure & Subprocessors

- **Firebase Authentication, Cloud Firestore, Firebase Storage, and Firebase Hosting (Google Cloud):** Used for user authentication, tenant-scoped metadata storage, live UI synchronization, forensic bundle storage, and static web hosting.
- **LLM Providers (BYOK):** Diffs and file context are transmitted only to the LLM provider configured by the repository's installation administrator using their own encrypted BYOK credential.

## 4. Data Retention & Deletion

- **Telemetry & Sandbox Logs:** Raw runtime telemetry and forensic bundles are retained for up to **30 days** (or shorter if configured per installation) and are automatically purged thereafter.
- **BYOK Keys:** You may rotate or delete your stored API keys at any time from **Settings → API Keys**.
- **Account & Installation Removal:** Uninstalling the GitHub App or deleting your account removes associated installation, repository, and run records via cascading deletion.

## 5. Security

We enforce default-deny Firestore Security Rules, strict server-only isolation for encrypted vault keys, constant-time HMAC webhook verification, and hardware/container isolation for untrusted code execution. No real repository or cloud credentials are ever injected into execution sandboxes.
