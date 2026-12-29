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
    title: "Privacy Policy — Detonate",
    description:
      "How Detonate collects, encrypts, retains, and protects account, repository, key, and check data.",
    canonicalPath: "/privacy",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Information We Process",
        body: "We process your sign-in details (name, email, and GitHub username), connected repository and pull request details, encrypted AI provider keys (showing only the last 4 characters), and pull request check results.",
      },
      {
        heading: "2. Infrastructure & Isolation",
        body: "Your saved keys are encrypted at rest and decrypted only in our secure server memory during checks. Untrusted pull request code never has access to your real keys or credentials.",
      },
      {
        heading: "3. Retention & Deletion",
        body: "Detailed check logs and exported reports automatically expire after 30 days. You can rotate or remove your keys anytime in Settings, or disconnect your installation to remove associated records.",
      },
    ],
  },
  terms: {
    title: "Terms of Service — Detonate",
    description:
      "Terms governing the use of Detonate pull request checks, your own AI keys, and automated merge verdicts.",
    canonicalPath: "/terms",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Authorized Repositories",
        body: "You may connect and check only repositories that you own or are explicitly authorized to administer.",
      },
      {
        heading: "2. Your AI Provider Keys",
        body: "You remain responsible for your AI provider terms, usage limits, and billing when supplying Gemini, OpenRouter, OpenAI, or Anthropic keys.",
      },
      {
        heading: "3. Automated Verdicts & Warranty Disclaimer",
        body: "Verdicts and suggested fixes are decision-support signals provided on an 'as is' basis without warranty. Maintainers remain responsible for final merge decisions.",
      },
    ],
  },
  "acceptable-use": {
    title: "Acceptable Use Policy — Detonate",
    description:
      "Permitted uses and prohibited activities across Detonate checks and the web dashboard.",
    canonicalPath: "/acceptable-use",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Permitted Use",
        body: "Use the service to verify pull requests, detect secret leaks, and catch supply-chain or logic defects in authorized repositories.",
      },
      {
        heading: "2. Prohibited Activities",
        body: "Do not attempt to break out of isolated check environments, probe internal networks, distribute malware, scan unauthorized repositories, or abuse compute limits.",
      },
    ],
  },
  security: {
    title: "Security Policy — Detonate",
    description:
      "Security isolation, key encryption, blocked outbound requests, and vulnerability reporting.",
    canonicalPath: "/security",
    updatedAt: "2026-12-29",
    sections: [
      {
        heading: "1. Isolated Checks",
        body: "Pull request checks run in isolated environments with decoy credentials only. Outbound network requests to unknown servers are blocked and recorded.",
      },
      {
        heading: "2. Strict Data Protection",
        body: "Your encrypted keys and internal verification records are strictly blocked from browser access and accessible only to authorized server processes.",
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
