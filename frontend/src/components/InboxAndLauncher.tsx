import React, { useState } from "react";
import { Flame, GitPullRequest, RefreshCw, ShieldCheck, AlertOctagon } from "lucide-react";
import type { DetonationSummary, InboxItem } from "../types";

interface Props {
  inbox: InboxItem[];
  recentRuns: DetonationSummary[];
  activeId: string | null;
  launching: boolean;
  onRefreshInbox: () => void;
  onLaunch: (url: string, allowFallback: boolean) => Promise<void>;
  onSelectRun: (id: string) => void;
}

export function InboxAndLauncher({
  inbox,
  recentRuns,
  activeId,
  launching,
  onRefreshInbox,
  onLaunch,
  onSelectRun,
}: Props) {
  const [url, setUrl] = useState("");
  const [allowFallback, setAllowFallback] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setError("");
    try {
      await onLaunch(url.trim(), allowFallback);
      setUrl("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start detonation");
    }
  };

  return (
    <aside className="space-y-4">
      {/* Manual PR Launcher */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3 flex items-center gap-2">
          <Flame className="w-4 h-4 text-cyan-400" />
          Detonate Any Public Python PR
        </h2>
        <form onSubmit={handleSubmit} className="space-y-3">
          <input
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://github.com/owner/repo/pull/1"
            aria-label="GitHub Pull Request URL"
            required
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-cyan-500"
          />
          <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={allowFallback}
              onChange={(e) => setAllowFallback(e.target.checked)}
              className="rounded border-slate-700 bg-slate-950 text-cyan-500 focus:ring-cyan-500"
            />
            <span>Allow bounded 30s PyPI fallback if wheel uncached</span>
          </label>
          {error && (
            <div role="alert" className="text-xs text-rose-300 bg-rose-950/60 border border-rose-500/30 rounded-lg px-2.5 py-1.5">
              {error}
            </div>
          )}
          <button
            type="submit"
            disabled={launching || !url.trim()}
            className="w-full rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold py-2 text-xs transition focus:outline-none focus:ring-2 focus:ring-cyan-300"
          >
            {launching ? "Launching Blast Chamber..." : "Detonate in Isolated Chamber"}
          </button>
        </form>
      </section>

      {/* Proactive GitHub PR Review Inbox */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-2">
            <GitPullRequest className="w-4 h-4 text-emerald-400" />
            GitHub PR Review Inbox
          </h2>
          <button
            type="button"
            onClick={onRefreshInbox}
            className="p-1 rounded-md text-slate-400 hover:text-slate-100 hover:bg-slate-800 focus:outline-none focus:ring-2 focus:ring-cyan-500"
            aria-label="Refresh GitHub Inbox"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>

        {inbox.length === 0 ? (
          <p className="text-xs text-slate-500 py-2">
            No open PRs in your GitHub review queue yet. Paste any public Python PR URL above.
          </p>
        ) : (
          <ul className="space-y-2 max-h-72 overflow-y-auto pr-1">
            {inbox.map((pr) => (
              <li
                key={`${pr.repo_owner}/${pr.repo_name}#${pr.pr_number}`}
                className="rounded-lg border border-slate-800 bg-slate-950/80 p-2.5 space-y-1.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      {pr.repo_owner}/{pr.repo_name}#{pr.pr_number}
                    </div>
                    <div className="text-xs font-medium text-slate-100 truncate" title={pr.title}>
                      {pr.title}
                    </div>
                  </div>
                  {pr.last_verdict && (
                    <span
                      className={`shrink-0 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-mono ${
                        pr.last_verdict === "NO_MALICIOUS_BEHAVIOR_OBSERVED"
                          ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                          : "bg-rose-500/15 text-rose-300 border border-rose-500/30"
                      }`}
                    >
                      {pr.last_verdict === "NO_MALICIOUS_BEHAVIOR_OBSERVED" ? (
                        <ShieldCheck className="w-3 h-3" />
                      ) : (
                        <AlertOctagon className="w-3 h-3" />
                      )}
                      {pr.last_risk_level}
                    </span>
                  )}
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-slate-500">by {pr.author}</span>
                  <button
                    type="button"
                    disabled={launching}
                    onClick={() => onLaunch(pr.html_url, allowFallback)}
                    className="rounded bg-slate-800 hover:bg-cyan-500 hover:text-slate-950 px-2.5 py-1 text-[11px] font-semibold text-cyan-300 transition focus:outline-none focus:ring-2 focus:ring-cyan-500"
                  >
                    Detonate
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Recent Runs */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">Recent Detonations</h2>
        {recentRuns.length === 0 ? (
          <p className="text-xs text-slate-500">No detonations recorded yet.</p>
        ) : (
          <ul className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
            {recentRuns.map((run) => {
              const selected = run.id === activeId;
              return (
                <li key={run.id}>
                  <button
                    type="button"
                    onClick={() => onSelectRun(run.id)}
                    className={`w-full text-left rounded-lg border px-2.5 py-2 transition focus:outline-none focus:ring-2 focus:ring-cyan-500 ${
                      selected
                        ? "border-cyan-500/60 bg-cyan-950/30"
                        : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span className="text-slate-300 truncate">
                        {run.repo_owner}/{run.repo_name}#{run.pr_number}
                      </span>
                      <span className="text-slate-400">
                        {run.timings_ms?.total_ms ? `${(run.timings_ms.total_ms / 1000).toFixed(1)}s` : run.state}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-1">
                      <span className="text-[11px] text-slate-500 truncate">{run.pr_title ?? run.id}</span>
                      {run.risk_level && (
                        <span
                          className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                            run.risk_level === "LOW"
                              ? "bg-emerald-500/15 text-emerald-300"
                              : run.risk_level === "MEDIUM"
                              ? "bg-amber-500/15 text-amber-300"
                              : "bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          {run.risk_score ?? "?"}/100
                        </span>
                      )}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </aside>
  );
}
