import { AlertCircle, ArrowLeft, RefreshCw } from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { usePageMeta } from "../lib/seo";

const REASON_MESSAGES: Record<string, { title: string; body: string }> = {
  auth: {
    title: "Sign-in could not be completed",
    body: "Please try signing in again. If a browser popup was blocked, allow popups or try again.",
  },
  permission: {
    title: "Access restricted",
    body: "You do not have permission to view this page or repository.",
  },
  network: {
    title: "Connection issue",
    body: "We could not reach the service right now. Check your internet connection and try again.",
  },
  unknown: {
    title: "Something went wrong",
    body: "An unexpected issue occurred. Your repositories and settings are safe.",
  },
};

export function ErrorPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const reason = params.get("reason") || "unknown";
  const copy = REASON_MESSAGES[reason] ?? REASON_MESSAGES.unknown;

  usePageMeta({
    title: "Something Went Wrong — Detonate",
    description: "Recover from a sign-in or connection issue in Detonate.",
    noindex: true,
  });

  return (
    <main className="mx-auto flex max-w-2xl flex-col items-center justify-center px-4 py-20 text-center sm:px-6">
      <div
        className="mb-4 flex h-12 w-12 items-center justify-center rounded-full border"
        style={{
          backgroundColor: "var(--surface-base)",
          borderColor: "var(--border-hairline)",
        }}
      >
        <AlertCircle className="h-5 w-5" style={{ color: "var(--status-block)" }} />
      </div>
      <h1 className="text-xl font-semibold" style={{ color: "var(--ink-primary)" }}>
        {copy.title}
      </h1>
      <p className="mt-2 max-w-md text-sm" style={{ color: "var(--ink-secondary)" }}>
        {copy.body}
      </p>
      <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
        <button
          type="button"
          onClick={() => navigate(-1)}
          className="inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
          style={{
            backgroundColor: "var(--action-bg)",
            color: "var(--action-ink)",
          }}
        >
          <RefreshCw className="h-4 w-4" />
          Try Again
        </button>
        <Link
          to="/login"
          className="inline-flex min-h-[44px] items-center rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)]"
          style={{
            backgroundColor: "var(--surface-base)",
            borderColor: "var(--border-hairline)",
            color: "var(--ink-primary)",
          }}
        >
          Sign In
        </Link>
        <Link
          to="/"
          className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)]"
          style={{
            backgroundColor: "var(--surface-base)",
            borderColor: "var(--border-hairline)",
            color: "var(--ink-secondary)",
          }}
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Home
        </Link>
      </div>
    </main>
  );
}
