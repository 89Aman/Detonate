import { Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { usePageMeta } from "../lib/seo";

export function NotFoundPage() {
  usePageMeta({
    title: "Not Found — PatchPilot × Detonate",
    description: "The requested pull request verification run could not be found.",
    noindex: true,
  });

  return (
    <main className="mx-auto flex max-w-5xl flex-col items-center justify-center px-4 py-24 text-center sm:px-6">
      <p className="tabular text-xs font-medium uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
        404
      </p>
      <h1 className="mt-2 text-lg font-semibold" style={{ color: "var(--ink-primary)" }}>
        This run doesn&apos;t exist or was removed.
      </h1>
      <Link
        to="/"
        className="mt-6 inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
        style={{
          backgroundColor: "var(--action-bg)",
          color: "var(--action-ink)",
        }}
      >
        <ArrowLeft className="h-4 w-4" />
        Back to Pull Requests
      </Link>
    </main>
  );
}
