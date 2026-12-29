import { ArrowLeft } from "lucide-react";
import { Link } from "react-router-dom";
import { usePageMeta } from "../lib/seo";

export type LegalDocKind = "privacy" | "terms" | "acceptable-use" | "security";

interface LegalSection {
  heading: string;
  body: string;
}

interface LegalDocument {
  title: string;
  description: string;
  canonicalPath: string;
  updatedAt: string;
  sections: LegalSection[];
}

const LEGAL_DOCS: Record<LegalDocKind, LegalDocument> = {
  privacy: {
    title: "Privacy Policy — PatchPilot × Detonate",
    description:
      "How PatchPilot × Detonate collects, encrypts, retains, and protects account, repository, BYOK key, and telemetry data.",
    canonicalPath: "/privacy",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Information We Process",
        body: "We process Firebase Authentication identity details (UID, display name, email, GitHub login), connected repository and pull request metadata, AES-256-GCM encrypted BYOK LLM credentials (with only last-4 characters visible), and verification telemetry.",
      },
      {
        heading: "2. Infrastructure & Isolation",
        body: "Authentication, database sync, forensic bundle storage, and hosting run on Firebase. Plaintext BYOK keys are decrypted strictly in Control Plane memory and never enter execution sandboxes.",
      },
      {
        heading: "3. Retention & Deletion",
        body: "Raw sandbox telemetry and forensic bundles auto-expire after 30 days. You can rotate or remove BYOK keys anytime in Settings or delete your installation to cascade-remove associated records.",
      },
    ],
  },
  terms: {
    title: "Terms of Service — PatchPilot × Detonate",
    description:
      "Terms governing the use of PatchPilot × Detonate pull request verification, BYOK keys, and automated merge verdicts.",
    canonicalPath: "/terms",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Authorized Repositories",
        body: "You may connect and analyze only repositories that you own or are explicitly authorized to administer.",
      },
      {
        heading: "2. Bring Your Own Key (BYOK)",
        body: "You remain responsible for your LLM provider terms, quotas, and billing when supplying Gemini, OpenRouter, OpenAI, or Anthropic API keys.",
      },
      {
        heading: "3. Automated Verdicts & Warranty Disclaimer",
        body: "Verdicts and suggested patches are decision-support signals provided on an 'as is' basis without warranty. Maintainers remain responsible for final merge decisions.",
      },
    ],
  },
  "acceptable-use": {
    title: "Acceptable Use Policy — PatchPilot × Detonate",
    description:
      "Permitted uses and prohibited activities across PatchPilot × Detonate sandboxes, APIs, and web dashboard.",
    canonicalPath: "/acceptable-use",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Permitted Use",
        body: "Use the service to verify pull requests, detect secret leaks, and catch supply-chain or logic defects in authorized repositories.",
      },
      {
        heading: "2. Prohibited Activities",
        body: "Do not attempt sandbox escapes, probe cloud metadata endpoints, distribute malware, scan unauthorized third-party repositories, or abuse compute quotas.",
      },
    ],
  },
  security: {
    title: "Security Policy — PatchPilot × Detonate",
    description:
      "Security architecture, BYOK AES-256-GCM envelope encryption, zero-trust egress sinkhole, and vulnerability reporting.",
    canonicalPath: "/security",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Zero-Trust Isolation",
        body: "Execution sandboxes receive only decoy canary secrets and route outbound traffic through an isolated sinkhole that drops real external exfiltration and blocks private/metadata IP ranges.",
      },
      {
        heading: "2. Firestore & Vault Protection",
        body: "Client access uses default-deny Firestore Security Rules. Encrypted BYOK keys, idempotency records, and system state are locked exclusively to the Control Plane Admin SDK.",
      },
      {
        heading: "3. Reporting Vulnerabilities",
        body: "Report security vulnerabilities privately via GitHub Security Advisories rather than opening public issues.",
      },
    ],
  },
};

export function LegalPage({ kind }: { kind: LegalDocKind }) {
  const doc = LEGAL_DOCS[kind];
  usePageMeta({
    title: doc.title,
    description: doc.description,
    canonicalPath: doc.canonicalPath,
  });

  return (
    <main className="mx-auto max-w-3xl px-4 py-8 sm:px-6">
      <Link
        to="/"
        className="mb-6 inline-flex items-center gap-1.5 text-sm hover:underline"
        style={{ color: "var(--ink-secondary)" }}
      >
        <ArrowLeft className="h-4 w-4" strokeWidth={1.75} />
        Back to Pull Requests
      </Link>

      <header className="mb-8 border-b pb-5" style={{ borderColor: "var(--border-hairline)" }}>
        <h1 className="text-2xl font-semibold tracking-tight">{doc.title.split(" — ")[0]}</h1>
        <p className="mt-1 text-xs tabular" style={{ color: "var(--ink-muted)" }}>
          Effective Date: {doc.updatedAt}
        </p>
      </header>

      <div className="space-y-6">
        {doc.sections.map((section) => (
          <section
            key={section.heading}
            className="rounded-md border p-5"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
            }}
          >
            <h2 className="text-base font-medium">{section.heading}</h2>
            <p className="mt-2 text-sm leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              {section.body}
            </p>
          </section>
        ))}
      </div>
    </main>
  );
}
