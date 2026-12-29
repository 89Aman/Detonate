# Acceptable Use Policy

**Effective Date:** 2026-12-29

This Acceptable Use Policy governs the use of **PatchPilot × Detonate** across the web application, Control Plane API, and execution sandboxes.

## Permitted Use

You may use the Service to analyze, test, and verify pull requests and software changes on repositories for which you have explicit administrative or contributor authorization.

## Prohibited Activities

You may **not** use the Service to:

1. **Attempt Sandbox Escape or Infrastructure Attacks:** Probe, exploit, bypass, or stress-test sandbox isolation, kernel boundaries, sinkhole proxies, cloud metadata endpoints, or Control Plane APIs outside authorized security research disclosed via [SECURITY.md](./SECURITY.md).
2. **Distribute or Host Malware:** Intentionally submit malicious payloads, ransomware, cryptominers, or botnet agents for any purpose other than controlled, authorized defensive verification.
3. **Scan Unauthorized Repositories:** Connect or trigger verification against third-party repositories without the repository owner's permission.
4. **Abuse Quotas or Compute:** Bypass rate limits, automate excessive `/detonate` triggers, or use execution sandboxes as general-purpose compute or CI runners for unrelated workloads.
5. **Violate Applicable Law:** Use the Service in violation of export control laws, intellectual property rights, or data protection regulations.

Violations may result in immediate quarantine of the offending installation, revocation of API access, and permanent termination.
