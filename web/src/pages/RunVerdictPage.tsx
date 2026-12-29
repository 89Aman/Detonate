import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { usePageMeta } from "../lib/seo";
import {
  AlertCircle,
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  RefreshCw,
} from "lucide-react";
import {
  exportForensicBundle,
  formatMs,
  getRun,
  reDetonateRun,
  safeExternalUrl,
  toFriendlyError,
  type ForensicFinding,
  type RunDetail,
  type SeverityLevel,
} from "../lib/api";

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

function severityBadge(severity: SeverityLevel): { label: string; color: string } {
  if (severity === "CRITICAL" || severity === "HIGH") {
    return { label: "Critical", color: "var(--status-block)" };
  }
  if (severity === "MEDIUM") {
    return { label: "Warning", color: "var(--status-warn)" };
  }
  return { label: "Note", color: "var(--ink-secondary)" };
}

function verdictBannerInfo(run: RunDetail): {
  label: string;
  headline: string;
  color: string;
} {
  if (run.status !== "completed" && run.status !== "failed" && run.status !== "timed_out") {
    return {
      label: "Checking",
      headline: "Checking pull request changes and running safety checks...",
      color: "var(--ink-secondary)",
    };
  }
  if (run.verdict === "BLOCK") {
    return {
      label: "Blocked",
      headline:
        run.forensic_verdict?.summary ||
        run.summary_headline ||
        "Blocked: This pull request failed a security policy check.",
      color: "var(--status-block)",
    };
  }
  if (run.verdict === "WARN") {
    return {
      label: "Needs a look",
      headline:
        run.forensic_verdict?.summary ||
        run.summary_headline ||
        "Needs a look: Potential issues were found that should be reviewed before merging.",
      color: "var(--status-warn)",
    };
  }
  return {
    label: "Safe to merge",
    headline:
      run.forensic_verdict?.summary ||
      run.summary_headline ||
      "Safe to merge — No issues found.",
    color: "var(--status-safe)",
  };
}

export function RunVerdictPage() {
  const { id } = useParams<{ id: string }>();
  const [run, setRun] = useState<RunDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [rerunning, setRerunning] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [detailsOpen, setDetailsOpen] = useState(false);

  const loadRun = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const detail = await getRun(id);
      setRun(detail);
    } catch (err) {
      setError(toFriendlyError(err, "Could not load this pull request verdict. Please try again."));
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void loadRun();
  }, [loadRun]);

  const verdictTitle = run
    ? `#${run.pr_number || run.run_id.slice(0, 6)} ${verdictBannerInfo(run).label} — Detonate`
    : "Pull Request Verdict — Detonate";
  usePageMeta({
    title: verdictTitle,
    description: run?.summary_headline || "Pull request security and runtime verification verdict.",
    noindex: true,
  });

  const sortedFindings = useMemo<ForensicFinding[]>(() => {
    const list = run?.forensic_verdict?.findings ?? [];
    return [...list].sort(
      (a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9),
    );
  }, [run]);

  const handleRerun = async () => {
    if (!id) return;
    setRerunning(true);
    try {
      const updated = await reDetonateRun(id);
      setRun(updated);
    } catch (err) {
      setError(toFriendlyError(err, "Could not re-run this check. Please try again."));
    } finally {
      setRerunning(false);
    }
  };

  const handleExportBundle = async () => {
    if (!id) return;
    setExporting(true);
    try {
      const bundle = await exportForensicBundle(id);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `forensic-bundle-${id}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(toFriendlyError(err, "Could not download the report. Please try again."));
    } finally {
      setExporting(false);
    }
  };

  const handleCopyFix = async (findingId: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(findingId);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === findingId ? null : prev));
      }, 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  if (loading && !run) {
    return (
      <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
        <div className="skeleton-pulse space-y-4">
          <div className="h-6 w-40 rounded" style={{ backgroundColor: "var(--surface-base)" }} />
          <div className="h-28 w-full rounded-[var(--radius-md)]" style={{ backgroundColor: "var(--surface-base)" }} />
          <div className="h-44 w-full rounded-[var(--radius-md)]" style={{ backgroundColor: "var(--surface-base)" }} />
        </div>
      </main>
    );
  }

  if (error && !run) {
    return (
      <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
        <Link
          to="/app"
          className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-medium hover:opacity-80"
          style={{ color: "var(--ink-secondary)" }}
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Pull Requests
        </Link>
        <div
          className="mt-6 flex flex-col justify-between gap-3 rounded-[var(--radius-md)] border px-4 py-4 sm:flex-row sm:items-center"
          style={{
            backgroundColor: "rgba(239, 68, 68, 0.08)",
            borderColor: "rgba(239, 68, 68, 0.3)",
          }}
        >
          <div className="flex items-center gap-2.5 text-sm">
            <AlertCircle className="h-4 w-4 shrink-0" style={{ color: "var(--status-block)" }} />
            <span>Could not load this pull request check. Check your connection and try again.</span>
          </div>
          <button
            type="button"
            onClick={() => void loadRun()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)]"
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
      </main>
    );
  }

  if (!run) return null;

  const banner = verdictBannerInfo(run);
  const githubUrl = safeExternalUrl(run.pr_url);
  const commands = run.telemetry?.commands_executed ?? [];
  const networkRequests = run.telemetry?.sinkhole_requests ?? [];
  const fsDiff = run.telemetry?.fs_diff ?? [];
  const techEventCount = commands.length + networkRequests.length + fsDiff.length;

  return (
    <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/app"
          className="inline-flex min-h-[44px] items-center gap-1.5 text-sm font-medium hover:opacity-80"
          style={{ color: "var(--ink-secondary)" }}
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Pull Requests
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={exporting}
            onClick={() => void handleExportBundle()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)] disabled:opacity-50"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
              color: "var(--ink-primary)",
            }}
          >
            <Download className="h-4 w-4" />
            {exporting ? "Exporting..." : "Export Forensic Bundle"}
          </button>
          <button
            type="button"
            disabled={rerunning}
            onClick={() => void handleRerun()}
            className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90 disabled:opacity-50"
            style={{
              backgroundColor: "var(--action-bg)",
              color: "var(--action-ink)",
            }}
          >
            <RefreshCw className={`h-4 w-4 ${rerunning ? "animate-spin" : ""}`} />
            {rerunning ? "Re-running..." : "Re-run Check"}
          </button>
        </div>
      </div>

      {error && (
        <div
          className="mt-4 rounded-[var(--radius-sm)] border px-4 py-3 text-sm"
          style={{
            backgroundColor: "rgba(239, 68, 68, 0.08)",
            borderColor: "rgba(239, 68, 68, 0.3)",
            color: "var(--ink-primary)",
          }}
        >
          {error}
        </div>
      )}

      {/* Verdict Header */}
      <section
        className="mt-6 rounded-[var(--radius-md)] border p-5 sm:p-6"
        style={{
          backgroundColor: "var(--surface-base)",
          borderColor: "var(--border-hairline)",
        }}
      >
        <div className="flex flex-wrap items-center gap-2.5">
          <span
            className="inline-flex items-center gap-2 rounded-[var(--radius-sm)] border px-2.5 py-1 text-xs font-semibold"
            style={{
              borderColor: "var(--border-strong)",
              backgroundColor: "var(--surface-canvas)",
              color: banner.color,
            }}
          >
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: banner.color }} />
            {banner.label}
          </span>
          <h1 className="text-lg font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
            #{run.pr_number || "—"} {run.pr_title}
          </h1>
        </div>

        <p className="mt-1.5 text-xs" style={{ color: "var(--ink-secondary)" }}>
          <span>{run.repo}</span>
          {run.pr_author && (
            <>
              <span className="mx-1.5" style={{ color: "var(--ink-muted)" }}>·</span>
              <span>by @{run.pr_author}</span>
            </>
          )}
          <span className="mx-1.5" style={{ color: "var(--ink-muted)" }}>·</span>
          <span className="tabular">
            Checked in {formatMs(run.duration_ms ?? run.triage_ms)}
          </span>
        </p>

        <p className="mt-4 text-base font-medium" style={{ color: "var(--ink-primary)" }}>
          {banner.headline}
        </p>
      </section>

      {/* Issues to Fix */}
      <section className="mt-8">
        <h2
          className="text-xs font-semibold uppercase tracking-wider"
          style={{ color: "var(--ink-muted)" }}
        >
          Issues to Fix ({sortedFindings.length})
        </h2>

        {sortedFindings.length === 0 ? (
          <div
            className="mt-3 rounded-[var(--radius-md)] border px-5 py-6 text-sm"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
              color: "var(--ink-secondary)",
            }}
          >
            No issues found in this pull request.
          </div>
        ) : (
          <div
            className="mt-3 divide-y rounded-[var(--radius-md)] border"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
            }}
          >
            {sortedFindings.map((finding, idx) => {
              const badge = severityBadge(finding.severity);
              const isCopied = copiedId === finding.id;
              return (
                <article
                  key={finding.id}
                  className="p-5 sm:p-6"
                  style={{ borderColor: "var(--border-hairline)" }}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <h3 className="text-base font-semibold" style={{ color: "var(--ink-primary)" }}>
                      <span className="tabular mr-2" style={{ color: "var(--ink-muted)" }}>
                        {idx + 1}.
                      </span>
                      {finding.title}
                    </h3>
                    <span
                      className="rounded-[var(--radius-sm)] border px-2 py-0.5 text-xs font-medium"
                      style={{
                        borderColor: "var(--border-hairline)",
                        backgroundColor: "var(--surface-canvas)",
                        color: badge.color,
                      }}
                    >
                      {badge.label}
                    </span>
                  </div>

                  {finding.citation && (
                    <p
                      className="mt-1 font-mono text-xs"
                      style={{ color: "var(--ink-secondary)" }}
                    >
                      {finding.citation}
                    </p>
                  )}

                  {finding.description && (
                    <p className="mt-3 text-sm leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                      {finding.description}
                    </p>
                  )}

                  {finding.remediation && (
                    <pre
                      className="mt-4 overflow-x-auto rounded-[var(--radius-sm)] border p-3.5 font-mono text-xs"
                      style={{
                        backgroundColor: "var(--surface-canvas)",
                        borderColor: "var(--border-hairline)",
                        color: "var(--ink-primary)",
                      }}
                    >
                      <code>{finding.remediation}</code>
                    </pre>
                  )}

                  <div className="mt-4 flex flex-wrap items-center gap-2">
                    {finding.remediation && (
                      <button
                        type="button"
                        onClick={() => void handleCopyFix(finding.id, finding.remediation)}
                        className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)]"
                        style={{
                          backgroundColor: "var(--surface-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: "var(--ink-primary)",
                        }}
                      >
                        {isCopied ? (
                          <>
                            <Check className="h-4 w-4" style={{ color: "var(--status-safe)" }} />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-4 w-4" />
                            Copy Fix
                          </>
                        )}
                      </button>
                    )}

                    {githubUrl && (
                      <a
                        href={githubUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)]"
                        style={{
                          backgroundColor: "var(--surface-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: "var(--ink-secondary)",
                        }}
                      >
                        View on GitHub
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Collapsed Technical Details Drawer */}
      <section className="mt-8">
        <button
          type="button"
          onClick={() => setDetailsOpen((prev) => !prev)}
          aria-expanded={detailsOpen}
          className="flex min-h-[44px] w-full items-center justify-between rounded-[var(--radius-md)] border px-4 py-3 text-left text-sm font-medium hover:bg-[var(--surface-hover)]"
          style={{
            backgroundColor: "var(--surface-base)",
            borderColor: "var(--border-hairline)",
            color: "var(--ink-secondary)",
          }}
        >
          <span className="flex items-center gap-2">
            {detailsOpen ? (
              <ChevronDown className="h-4 w-4" />
            ) : (
              <ChevronRight className="h-4 w-4" />
            )}
            <span>
              Show technical details ({techEventCount} sandbox{" "}
              {techEventCount === 1 ? "event" : "events"})
            </span>
          </span>
        </button>

        {detailsOpen && (
          <div
            className="mt-2 space-y-6 rounded-[var(--radius-md)] border p-5"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
            }}
          >
            {/* Process / Command Timeline */}
            <div>
              <h3
                className="text-xs font-semibold uppercase tracking-wider"
                style={{ color: "var(--ink-muted)" }}
              >
                Command Timeline ({commands.length})
              </h3>
              {commands.length === 0 ? (
                <p className="mt-2 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  No sandbox commands were executed for this check.
                </p>
              ) : (
                <ul className="mt-2 space-y-1.5 font-mono text-xs" style={{ color: "var(--ink-primary)" }}>
                  {commands.map((cmd, i) => (
                    <li
                      key={i}
                      className="rounded-[var(--radius-sm)] border px-3 py-2"
                      style={{
                        backgroundColor: "var(--surface-canvas)",
                        borderColor: "var(--border-hairline)",
                      }}
                    >
                      $ {cmd}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* Blocked / Observed Network Requests */}
            <div>
              <h3
                className="text-xs font-semibold uppercase tracking-wider"
                style={{ color: "var(--ink-muted)" }}
              >
                Outbound Network Requests ({networkRequests.length})
              </h3>
              {networkRequests.length === 0 ? (
                <p className="mt-2 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  No outbound network requests observed.
                </p>
              ) : (
                <ul className="mt-2 space-y-1.5 font-mono text-xs">
                  {networkRequests.map((req, i) => (
                    <li
                      key={i}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-sm)] border px-3 py-2"
                      style={{
                        backgroundColor: "var(--surface-canvas)",
                        borderColor: "var(--border-hairline)",
                      }}
                    >
                      <span style={{ color: "var(--ink-primary)" }}>
                        {req.method} {req.scheme}://{req.host}
                        {req.path}
                      </span>
                      <span
                        style={{
                          color: req.approved ? "var(--status-safe)" : "var(--status-block)",
                        }}
                      >
                        {req.approved ? "Allowed" : "Blocked"}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* File Diffs */}
            <div>
              <h3
                className="text-xs font-semibold uppercase tracking-wider"
                style={{ color: "var(--ink-muted)" }}
              >
                Sandbox File Changes ({fsDiff.length})
              </h3>
              {fsDiff.length === 0 ? (
                <p className="mt-2 text-xs" style={{ color: "var(--ink-secondary)" }}>
                  No filesystem modifications recorded.
                </p>
              ) : (
                <ul className="mt-2 space-y-1.5 font-mono text-xs">
                  {fsDiff.map((entry, i) => (
                    <li
                      key={i}
                      className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border px-3 py-2"
                      style={{
                        backgroundColor: "var(--surface-canvas)",
                        borderColor: "var(--border-hairline)",
                      }}
                    >
                      <span style={{ color: "var(--ink-primary)" }}>
                        [{entry.action}] {entry.path}
                      </span>
                      {entry.forbidden && (
                        <span style={{ color: "var(--status-block)" }}>Restricted path</span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </section>
    </main>
  );
}
