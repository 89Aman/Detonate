import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  RefreshCw,
  GitPullRequest,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { DetonationSummary, InboxItem } from "../types";
import {
  formatDurationSeconds,
  isRunActive,
  verdictShortLabel,
  verdictTone,
} from "./uiHelpers";

interface Props {
  inbox: InboxItem[];
  recentRuns: DetonationSummary[];
  activeId: string | null;
  launching: boolean;
  refreshingInbox?: boolean;
  onRefreshInbox: () => void;
  onLaunch: (url: string, allowFallback: boolean) => Promise<void>;
  onSelectRun: (id: string) => void;
}

type RailTab = "inbox" | "history";

function StatusIcon({
  tone,
  size = "w-3.5 h-3.5",
}: {
  tone: "safe" | "warn" | "danger" | "running";
  size?: string;
}) {
  switch (tone) {
    case "safe":
      return <ShieldCheck className={`${size} text-[#10b981] shrink-0`} aria-hidden="true" strokeWidth={1.5} />;
    case "warn":
      return <AlertTriangle className={`${size} text-[#FBBF24] shrink-0`} aria-hidden="true" strokeWidth={1.5} />;
    case "danger":
      return <ShieldAlert className={`${size} text-[#F87171] shrink-0`} aria-hidden="true" strokeWidth={1.5} />;
    case "running":
      return <Loader2 className={`${size} text-[#10b981] shrink-0 animate-spin`} aria-hidden="true" strokeWidth={1.5} />;
  }
}

function toneTextClass(tone: "safe" | "warn" | "danger" | "running"): string {
  switch (tone) {
    case "safe":
      return "text-[#10b981]";
    case "warn":
      return "text-[#FBBF24]";
    case "danger":
      return "text-[#F87171]";
    case "running":
      return "text-[#10b981]";
  }
}

export function InboxAndLauncher({
  inbox,
  recentRuns,
  activeId,
  launching,
  refreshingInbox = false,
  onRefreshInbox,
  onLaunch,
  onSelectRun,
}: Props) {
  const [url, setUrl] = useState("");
  const [allowFallback, setAllowFallback] = useState(false);
  const [optionsOpen, setOptionsOpen] = useState(false);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<RailTab>(inbox.length > 0 ? "inbox" : "history");
  const userTouchedTabRef = useRef(false);

  useEffect(() => {
    if (!userTouchedTabRef.current) {
      setTab(inbox.length > 0 ? "inbox" : "history");
    }
  }, [inbox.length]);

  const handleSelectTab = (next: RailTab) => {
    userTouchedTabRef.current = true;
    setTab(next);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setError("");
    try {
      await onLaunch(url.trim(), allowFallback);
      setUrl("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start scan. Check the PR URL and try again.");
    }
  };

  return (
    <aside className="flex flex-col h-full bg-[#0f131b] border-r border-[#252c3d]">
      {/* Quick PR input */}
      <div className="p-4 border-b border-[#252c3d]">
        <div className="mb-3 text-[14px] font-semibold">Pull request URL</div>
        <form onSubmit={handleSubmit} className="space-y-2">
          <div className="flex gap-1.5">
            <input
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://github.com/…"
              aria-label="GitHub pull request URL"
              required
              className="min-w-0 flex-1 h-8 rounded-lg border border-[#252c3d] hover:border-[#323B4B] focus:border-[#10b981] focus:outline-none bg-[#0b0e14] px-2.5 text-[12px] font-mono text-[#f1f5f9] transition-colors"
            />
            <button
              type="submit"
              disabled={launching || !url.trim()}
              className="shrink-0 h-8 rounded-lg bg-[#f1f5f9] hover:bg-white disabled:opacity-45 disabled:cursor-not-allowed text-[#0b0e14] font-medium px-3 text-[12px] transition-colors"
            >
              {launching ? "Starting…" : "Scan"}
            </button>
          </div>

          <div className="flex items-center justify-between">
            <button
              type="button"
              onClick={() => setOptionsOpen((prev) => !prev)}
              aria-expanded={optionsOpen}
              className="inline-flex items-center gap-1 text-[12px] text-[#94a3b8] hover:text-[#A8B3C2] transition-colors"
            >
              {optionsOpen ? (
                <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
              ) : (
                <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
              )}
              <span>Options</span>
              {allowFallback && !optionsOpen && (
                <span className="ml-1 text-[#10b981]">· PyPI fallback on</span>
              )}
            </button>
          </div>

          {optionsOpen && (
            <label className="flex items-start gap-2 pt-0.5 text-[12px] text-[#A8B3C2] cursor-pointer select-none">
              <input
                type="checkbox"
                checked={allowFallback}
                onChange={(e) => setAllowFallback(e.target.checked)}
                className="mt-0.5 rounded border-[#323B4B] bg-[#0b0e14] accent-[#10b981]"
              />
              <span className="leading-snug">Allow 30s PyPI fallback if dependency isn&apos;t cached</span>
            </label>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[rgba(248,113,113,0.28)] bg-[rgba(239,68,68,0.09)] px-2.5 py-2 text-[12px] text-[#FECACA]"
            >
              {error}
            </div>
          )}
        </form>
      </div>

      {/* Unified Rail Switcher */}
      <div className="px-3.5 py-2 border-b border-[#252c3d] flex items-center justify-between gap-2">
        <div
          role="tablist"
          aria-label="Pull request lists"
          className="inline-flex items-center rounded-lg bg-[#0b0e14] p-0.5 border border-[#252c3d]"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "inbox"}
            onClick={() => handleSelectTab("inbox")}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors ${
              tab === "inbox"
                ? "bg-[#181d2a] text-[#f1f5f9]"
                : "text-[#94a3b8] hover:text-[#A8B3C2]"
            }`}
          >
            <span>Inbox</span>
            <span className="tabular-nums text-[11px] opacity-80">{inbox.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "history"}
            onClick={() => handleSelectTab("history")}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors ${
              tab === "history"
                ? "bg-[#181d2a] text-[#f1f5f9]"
                : "text-[#94a3b8] hover:text-[#A8B3C2]"
            }`}
          >
            <span>History</span>
            <span className="tabular-nums text-[11px] opacity-80">{recentRuns.length}</span>
          </button>
        </div>

        <button
            type="button"
            onClick={onRefreshInbox}
            aria-label="Refresh pull request lists"
            className="inline-flex items-center justify-center w-7 h-7 rounded-lg text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-[#181d2a] transition-colors"
            disabled={refreshingInbox}
            title="Refresh lists"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${refreshingInbox ? "animate-spin" : ""}`}
              aria-hidden="true" strokeWidth={1.5}
            />
          </button>
      </div>

      {/* Flat Hairline-Separated List */}
      <div className="flex-1 overflow-y-auto">
        {tab === "inbox" ? (
          inbox.length === 0 ? (
            <div className="p-4 text-[13px] text-[#94a3b8] leading-relaxed">
              No open pull requests waiting for your review. Paste any public Python PR URL above to scan it.
            </div>
          ) : (
            <ul className="divide-y divide-[#252c3d]">
              {inbox.map((pr) => {
                const selected = Boolean(activeId && activeId === pr.last_detonation_id);
                const tone = pr.last_verdict ? verdictTone(pr.last_verdict) : null;
                return (
                  <li key={`${pr.repo_owner}/${pr.repo_name}#${pr.pr_number}`}>
                    <button
                      type="button"
                      disabled={launching}
                      aria-current={selected ? "page" : undefined}
                      onClick={() =>
                        pr.last_detonation_id
                          ? onSelectRun(pr.last_detonation_id)
                          : void onLaunch(pr.html_url, allowFallback).catch((e: Error) => setError(e.message))
                      }
                      className={`w-full text-left px-4 py-3.5 transition-colors ${
                        selected ? "bg-[#181d2a]" : "hover:bg-[#181d2a]/60"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-[12px]">
                        {tone ? (
                          <span className={`inline-flex items-center gap-1.5 font-medium ${toneTextClass(tone)}`}>
                            <StatusIcon tone={tone} />
                            <span>{verdictShortLabel(pr.last_verdict)}</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-[#94a3b8]"><GitPullRequest size={14} aria-hidden="true" />Unscanned</span>
                        )}
                        <span className="font-mono text-[11px] text-[#94a3b8] tabular-nums">
                          #{pr.pr_number}
                        </span>
                      </div>

                      <div className="mt-1.5 text-[13px] font-medium text-[#f1f5f9] line-clamp-2 leading-snug">
                        {pr.title}
                      </div>

                      <div className="mt-0.5 text-[12px] text-[#94a3b8] truncate">
                        {pr.repo_owner}/{pr.repo_name}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )
        ) : recentRuns.length === 0 ? (
          <div className="p-5 text-[13px] text-[#94a3b8] leading-relaxed">
            No scans yet. Paste a GitHub PR URL above to run your first sandbox check.
          </div>
        ) : (
          <ul className="divide-y divide-[#252c3d]">
            {recentRuns.map((run) => {
              const selected = run.id === activeId;
              const tone = verdictTone(run.verdict, run.state);
              const statusText = verdictShortLabel(run.verdict, run.state);
              const duration = formatDurationSeconds(run.timings_ms?.total_ms);
              const active = isRunActive(run.state);

              return (
                <li key={run.id}>
                  <button
                    type="button"
                    onClick={() => onSelectRun(run.id)}
                    aria-current={selected ? "page" : undefined}
                    className={`w-full text-left px-4 py-3.5 transition-colors ${
                      selected ? "bg-[#181d2a]" : "hover:bg-[#181d2a]/60"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[12px]">
                      <span className={`inline-flex items-center gap-1.5 font-medium ${toneTextClass(tone)}`}>
                        {active ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" strokeWidth={1.5} />
                        ) : run.state === "published" && tone === "safe" ? (
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" strokeWidth={1.5} />
                        ) : (
                          <StatusIcon tone={tone} />
                        )}
                        <span>{statusText}</span>
                      </span>
                      <span className="font-mono tabular-nums text-[#94a3b8]">
                        {duration ?? (active ? "Live" : run.state === "failed" ? "Error" : "—")}
                      </span>
                    </div>

                    <div
                      className="mt-1.5 text-[13px] font-medium text-[#f1f5f9] line-clamp-2 leading-snug"
                      title={run.pr_title ?? run.target_url}
                    >
                      {run.pr_title ?? `${run.repo_owner}/${run.repo_name} #${run.pr_number}`}
                    </div>

                    <div className="mt-0.5 text-[12px] text-[#94a3b8] truncate tabular-nums">
                      {run.repo_owner}/{run.repo_name} #{run.pr_number}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </aside>
  );
}
