import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, RefreshCw, Search, Terminal } from "lucide-react";
import { usePageMeta } from "../lib/seo";
import {
  formatMs,
  formatRelativeTime,
  normalizeRunSummary,
  type RunSummary,
  type VerdictDecision,
} from "../lib/api";

type StatusFilter = "ALL" | VerdictDecision;

interface PullRequestsPageProps {
  runs: RunSummary[];
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onOpenDemoModal: () => void;
}

function verdictMeta(run: RunSummary): {
  label: string;
  color: string;
} {
  if (run.status !== "completed" && run.status !== "failed" && run.status !== "timed_out") {
    return { label: "Checking...", color: "var(--ink-secondary)" };
  }
  if (run.verdict === "BLOCK") {
    return { label: "Blocked", color: "var(--status-block)" };
  }
  if (run.verdict === "WARN") {
    return { label: "Needs a look", color: "var(--status-warn)" };
  }
  if (run.verdict === "PASS") {
    return { label: "Safe", color: "var(--status-safe)" };
  }
  if (run.status === "failed" || run.status === "timed_out") {
    return { label: "Needs a look", color: "var(--status-warn)" };
  }
  return { label: "Safe", color: "var(--status-safe)" };
}

export function PullRequestsPage({
  runs,
  loading,
  error,
  onRetry,
  onOpenDemoModal,
}: PullRequestsPageProps) {
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<StatusFilter>("ALL");

  usePageMeta({
    title: "Pull Requests — Detonate",
    description:
      "Review automated pull request verdicts, secret leak detections, and exact code fixes.",
    canonicalPath: "/",
  });

  const counts = useMemo(() => {
    let blocked = 0;
    let warn = 0;
    let safe = 0;
    for (const r of runs) {
      if (r.verdict === "BLOCK") blocked += 1;
      else if (r.verdict === "WARN") warn += 1;
      else if (r.verdict === "PASS") safe += 1;
    }
    return { all: runs.length, blocked, warn, safe };
  }, [runs]);

  const filteredRuns = useMemo(() => {
    const q = search.trim().toLowerCase();
    return runs.filter((run) => {
      if (filter !== "ALL" && run.verdict !== filter) {
        return false;
      }
      if (!q) return true;
      const haystack = `${run.repo} #${run.pr_number} ${run.pr_title} ${run.summary_headline ?? ""}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [runs, filter, search]);

  const filterLabel =
    filter === "BLOCK"
      ? "blocked"
      : filter === "WARN"
        ? "needs a look"
        : filter === "PASS"
          ? "safe"
          : "";

  const pills: { id: StatusFilter; label: string; count?: number }[] = [
    { id: "ALL", label: "All" },
    { id: "BLOCK", label: "Blocked", count: counts.blocked },
    { id: "WARN", label: "Needs a look", count: counts.warn },
    { id: "PASS", label: "Safe", count: counts.safe },
  ];

  return (
    <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
        <h1 className="text-xl font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
          Pull Requests
        </h1>

        <div className="flex items-center gap-2">
          <div className="relative flex-1 sm:w-72">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2"
              style={{ color: "var(--ink-muted)" }}
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search PRs or repos..."
              aria-label="Search pull requests or repositories"
              className="h-11 w-full rounded-[var(--radius-sm)] border pl-9 pr-3 text-sm"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            />
          </div>

          <button
            type="button"
            onClick={onOpenDemoModal}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3 text-sm font-medium sm:hidden hover:bg-[var(--surface-hover)]"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
              color: "var(--ink-primary)",
            }}
          >
            <Terminal className="h-4 w-4" />
            Demo
          </button>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2" role="tablist" aria-label="Filter by verdict">
        {pills.map((pill) => {
          const active = filter === pill.id;
          return (
            <button
              key={pill.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setFilter(pill.id)}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium"
              style={{
                backgroundColor: active ? "var(--surface-hover)" : "transparent",
                borderColor: active ? "var(--border-strong)" : "var(--border-hairline)",
                color: active ? "var(--ink-primary)" : "var(--ink-secondary)",
              }}
            >
              <span>{pill.label}</span>
              {typeof pill.count === "number" && pill.count > 0 && (
                <span className="tabular text-xs" style={{ color: "var(--ink-muted)" }}>
                  ({pill.count})
                </span>
              )}
            </button>
          );
        })}
      </div>

      {error && (
        <div
          className="mt-6 flex flex-col justify-between gap-3 rounded-[var(--radius-md)] border px-4 py-3 sm:flex-row sm:items-center"
          style={{
            backgroundColor: "rgba(239, 68, 68, 0.08)",
            borderColor: "rgba(239, 68, 68, 0.3)",
          }}
          role="alert"
        >
          <div className="flex items-center gap-2.5 text-sm" style={{ color: "var(--ink-primary)" }}>
            <AlertCircle className="h-4 w-4 shrink-0" style={{ color: "var(--status-block)" }} />
            <span>Could not load pull requests. Check your connection and try again.</span>
          </div>
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex min-h-[44px] shrink-0 items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)]"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
              color: "var(--ink-primary)",
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </button>
        </div>
      )}

      <div
        className="mt-6 overflow-hidden rounded-[var(--radius-md)] border"
        style={{
          backgroundColor: "var(--surface-base)",
          borderColor: "var(--border-hairline)",
        }}
      >
        {loading && runs.length === 0 ? (
          <div className="divide-y" style={{ borderColor: "var(--border-hairline)" }}>
            {Array.from({ length: 5 }).map((_, idx) => (
              <div
                key={idx}
                className="skeleton-pulse flex h-[64px] items-center justify-between gap-4 px-4"
                style={{ borderColor: "var(--border-hairline)" }}
              >
                <div className="flex items-center gap-4">
                  <div
                    className="h-3 w-20 rounded"
                    style={{ backgroundColor: "var(--surface-hover)" }}
                  />
                  <div className="space-y-1.5">
                    <div
                      className="h-3.5 w-56 rounded"
                      style={{ backgroundColor: "var(--surface-hover)" }}
                    />
                    <div
                      className="h-3 w-40 rounded"
                      style={{ backgroundColor: "var(--surface-hover)" }}
                    />
                  </div>
                </div>
                <div
                  className="h-3 w-24 rounded"
                  style={{ backgroundColor: "var(--surface-hover)" }}
                />
              </div>
            ))}
          </div>
        ) : runs.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
            <img
              src="/banner.png"
              alt="Detonate zero-trust pull request verification architecture"
              width={1200}
              height={675}
              fetchPriority="high"
              decoding="async"
              className="mb-6 w-full max-w-xl rounded-[var(--radius-md)] border object-cover"
              style={{ borderColor: "var(--border-hairline)" }}
            />
            <p className="max-w-md text-sm" style={{ color: "var(--ink-secondary)" }}>
              No pull requests checked yet. Connect a GitHub repository to automatically check new
              PRs.
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              <Link
                to="/onboarding"
                className="inline-flex min-h-[44px] items-center rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
                style={{
                  backgroundColor: "var(--action-bg)",
                  color: "var(--action-ink)",
                }}
              >
                Connect Repository
              </Link>
              <button
                type="button"
                onClick={onOpenDemoModal}
                className="inline-flex min-h-[44px] items-center rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)]"
                style={{
                  backgroundColor: "var(--surface-canvas)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-primary)",
                }}
              >
                Test a Demo PR
              </button>
            </div>
          </div>
        ) : filteredRuns.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
            <p className="text-sm" style={{ color: "var(--ink-secondary)" }}>
              {search.trim()
                ? "No matching pull requests found."
                : `No ${filterLabel} pull requests right now.`}
            </p>
            <button
              type="button"
              onClick={() => {
                setFilter("ALL");
                setSearch("");
              }}
              className="mt-3 min-h-[44px] px-3 text-sm font-medium underline underline-offset-4 hover:opacity-80"
              style={{ color: "var(--ink-primary)" }}
            >
              Clear filter
            </button>
          </div>
        ) : (
          <ul className="divide-y" style={{ borderColor: "var(--border-hairline)" }}>
            {filteredRuns.map((rawRun) => {
              const run = normalizeRunSummary(rawRun);
              const meta = verdictMeta(run);
              const subtitle = run.summary_headline || "Check completed";
              return (
                <li key={run.run_id} style={{ borderColor: "var(--border-hairline)" }}>
                  <button
                    type="button"
                    onClick={() => navigate(`/runs/${encodeURIComponent(run.run_id)}`)}
                    className="flex min-h-[64px] w-full items-center justify-between gap-4 px-4 py-3 text-left hover:bg-[var(--surface-hover)]"
                  >
                    <div className="flex min-w-0 items-start gap-4 sm:items-center">
                      <span
                        className="inline-flex w-28 shrink-0 items-center gap-2 text-xs font-medium"
                        style={{ color: meta.color }}
                      >
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ backgroundColor: meta.color }}
                        />
                        <span>{meta.label}</span>
                      </span>

                      <div className="min-w-0">
                        <div className="flex items-baseline gap-2">
                          <span
                            className="tabular shrink-0 text-xs"
                            style={{ color: "var(--ink-muted)" }}
                          >
                            #{run.pr_number || "—"}
                          </span>
                          <span
                            className="truncate text-sm font-medium"
                            style={{ color: "var(--ink-primary)" }}
                          >
                            {run.pr_title}
                          </span>
                        </div>
                        <p
                          className="mt-0.5 truncate text-xs"
                          style={{ color: "var(--ink-secondary)" }}
                        >
                          <span>{run.repo}</span>
                          <span className="mx-1.5" style={{ color: "var(--ink-muted)" }}>
                            ·
                          </span>
                          <span>{subtitle}</span>
                        </p>
                      </div>
                    </div>

                    <div className="hidden shrink-0 items-center gap-4 text-xs sm:flex">
                      <span style={{ color: "var(--ink-muted)" }}>
                        {formatRelativeTime(run.created_at)}
                      </span>
                      <span
                        className="tabular w-12 text-right"
                        style={{ color: "var(--ink-secondary)" }}
                      >
                        {formatMs(run.duration_ms ?? run.triage_ms)}
                      </span>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </main>
  );
}
