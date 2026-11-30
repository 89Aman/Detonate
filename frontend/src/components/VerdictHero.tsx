import {
  Clock3,
  GitCommitHorizontal,
  GitPullRequest,
  ChevronRight,
  AlertTriangle,
  ExternalLink,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { DetonationDetail } from "../types";
import { ApprovalPanel } from "./ApprovalPanel";
import {
  computeThreatAndTestSummary,
  formatDurationSeconds,
  riskLabel,
  safeHttpsUrl,
  verdictHeading,
  verdictTone,
  type EvidenceTabId,
} from "./uiHelpers";

interface Props {
  run: DetonationDetail;
  launching: boolean;
  onRerun: () => void;
  onSelectEvidenceTab: (tab: EvidenceTabId) => void;
  onApprove: (action: "post_comment" | "discard", markdown: string) => Promise<void>;
}

export function VerdictHero({
  run,
  launching,
  onRerun,
  onSelectEvidenceTab,
  onApprove,
}: Props) {
  const verdict = run.verdict_detail;
  const report = run.report;
  const rewind = run.rewind;
  const prUrl = safeHttpsUrl(run.target_url);
  const duration = formatDurationSeconds(run.timings_ms?.total_ms);
  const isFailed = run.state === "failed" || run.state === "timed_out";

  const tone = verdictTone(verdict?.verdict ?? run.verdict, run.state);
  const summaryStats = computeThreatAndTestSummary(run);

  const isolationVerified = Boolean(report?.gateway_isolation_proof.isolated);
  const rewindVerified = Boolean(rewind?.sentinel_verified);

  const scoreToneClass =
    tone === "safe"
      ? "text-[#10b981]"
      : tone === "warn"
      ? "text-[#FBBF24]"
      : "text-[#F87171]";

  const markedTick = verdict ? Math.round(verdict.risk_score / 5) : 0;

  return (
    <div className="space-y-5">
      {/* Compact PR Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[clamp(20px,2vw,27px)] font-semibold tracking-[-0.02em] text-[#f1f5f9] leading-snug break-words">
            {run.pr_title ?? `${run.repo_owner}/${run.repo_name} #${run.pr_number}`}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-[#94a3b8] tabular-nums">
            {prUrl ? (
              <a
                href={prUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-[#A8B3C2] hover:text-[#10b981] hover:underline transition-colors"
              >
                <GitPullRequest size={13} aria-hidden="true" /><span>
                  {run.repo_owner}/{run.repo_name} #{run.pr_number}
                </span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" strokeWidth={1.5} />
              </a>
            ) : (
              <span>
                {run.repo_owner}/{run.repo_name} #{run.pr_number}
              </span>
            )}
            {run.head_sha && (
              <>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1 font-mono"><GitCommitHorizontal size={14} aria-hidden="true" />{run.head_sha.slice(0, 7)}</span>
              </>
            )}
            {duration && (
              <>
                <span aria-hidden="true">·</span>
                <span className="inline-flex items-center gap-1 font-mono"><Clock3 size={12} aria-hidden="true" />{duration}</span>
              </>
            )}
          </div>
        </div>

        {(!isFailed || verdict) && <button
          type="button"
          disabled={launching}
          onClick={onRerun}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#252c3d] hover:border-[#323B4B] bg-[#121620] hover:bg-[#181d2a] disabled:opacity-45 px-3 py-1.5 text-[12px] font-medium text-[#A8B3C2] hover:text-[#f1f5f9] transition-colors shrink-0"
        >
          <RotateCw className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
          <span>Re-run</span>
        </button>}
      </div>

      {/* Primary Decision Surface */}
      <section className="rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden">
        {isFailed && !verdict ? (
          <>
            <div className="p-5 sm:p-6 space-y-2.5">
              <div className="flex items-center gap-2.5">
                <ShieldAlert className="w-5 h-5 text-[#F87171] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                <h2 className="text-[clamp(23px,2.1vw,32px)] font-semibold tracking-[-0.02em] leading-tight text-[#f1f5f9]">
                  {run.state === "timed_out" ? "Scan timed out" : "Scan failed"}
                </h2>
              </div>
              <p className="text-[14px] leading-[1.55] text-[#A8B3C2] max-w-[65ch]">
                {run.error_detail ||
                  "The sandbox run stopped before a security verdict could be produced. Retry the scan or inspect Logs for details."}
              </p>
            </div>
            <div className="border-t border-[#252c3d] px-5 py-3.5 sm:px-6 flex items-center gap-2.5">
              <button
                type="button"
                disabled={launching}
                onClick={onRerun}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#f1f5f9] hover:bg-white disabled:opacity-45 px-4 py-2 text-[13px] font-medium text-[#0b0e14] transition-colors"
              >
                <RotateCw className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
                <span>Retry scan</span>
              </button>
              <button
                type="button"
                onClick={() => onSelectEvidenceTab("logs")}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-[13px] font-medium text-[#A8B3C2] hover:text-[#f1f5f9] hover:bg-[#181d2a] transition-colors"
              >
                <span>View logs</span>
              </button>
            </div>
          </>
        ) : (
          <>
            <div className="p-5 sm:p-6 space-y-4">
              <div className="verdict-layout">
                <div className="min-w-0 space-y-3">
                  <div className={`verdict-title ${scoreToneClass}`}>
                    {tone === "safe" ? (
                      <ShieldCheck className="w-5 h-5 text-[#10b981] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                    ) : tone === "warn" ? (
                      <AlertTriangle className="w-5 h-5 text-[#FBBF24] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                    ) : (
                      <ShieldAlert className="w-5 h-5 text-[#F87171] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                    )}
                    <h2 className="text-[clamp(23px,2.1vw,32px)] font-semibold tracking-[-0.02em] leading-tight text-[#f1f5f9]">
                      {verdictHeading(verdict?.verdict ?? run.verdict)}
                    </h2>
                  </div>

                  {verdict && (
                    <p className="text-[14px] leading-[1.55] text-[#A8B3C2] max-w-[65ch]">
                      {verdict.executive_summary}
                      {verdict.floor_override_applied && (
                        <span className="ml-2 text-[12px] text-[#94a3b8]">
                          (Deterministic security floor applied)
                        </span>
                      )}
                    </p>
                  )}
                </div>

                {verdict && (
                  <div className="risk-readout">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="font-mono text-[42px] font-semibold tracking-[-0.02em] tabular-nums text-[#f1f5f9] leading-none">
                        {verdict.risk_score}
                        <span className="text-[13px] font-normal text-[#94a3b8]"> /100</span>
                      </span>
                      <span className={`risk-label ${scoreToneClass}`}>
                        {riskLabel(verdict.risk_level)}
                      </span>
                    </div>
                    <div className={`risk-ruler ${scoreToneClass}`} aria-hidden="true">
                      {Array.from({ length: 21 }, (_, tick) => (
                        <span
                          key={tick}
                          className={
                            tick === markedTick
                              ? "w-[3px] h-3 bg-current rounded-full"
                              : tick % 5 === 0
                              ? "w-[1.5px] h-2.5 bg-[#465165]"
                              : "w-[1.5px] h-1.5 bg-[#323B4B]"
                          }
                        />
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {verdict?.prompt_injection_detected && (
                <div className="inline-flex flex-wrap items-center gap-2 rounded-lg border border-[rgba(251,191,36,0.26)] bg-[rgba(245,158,11,0.08)] px-3 py-1.5 text-[12px]">
                  <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                  <span className="font-medium text-[#f1f5f9]">Prompt injection attempt ignored</span>
                  {verdict.prompt_injection_evidence.length > 0 && (
                    <button
                      type="button"
                      onClick={() => onSelectEvidenceTab("findings")}
                      className="text-[#FDE68A] hover:underline tabular-nums"
                    >
                      {verdict.prompt_injection_evidence.length}{" "}
                      {verdict.prompt_injection_evidence.length === 1 ? "pattern" : "patterns"} in Findings
                    </button>
                  )}
                </div>
              )}
            </div>

            {/* Quiet 3-metric telemetry strip */}
            <div className="border-t border-[#252c3d] grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#252c3d]">
              <button
                type="button"
                onClick={() => onSelectEvidenceTab("syscalls")}
                className="metric-link px-5 py-4 text-left hover:bg-[#181d2a] transition-colors flex items-center gap-2.5"
              >
                <div className="min-w-0">
                  <div className="text-[11px] text-[#94a3b8]">Gateway isolation</div>
                  <div className="text-[13px] font-mono font-medium text-[#f1f5f9]">
                    {isolationVerified
                      ? `Isolated · HTTP ${report?.gateway_isolation_proof.status_code ?? "unknown"}`
                      : "Unverified"}
                  </div>
                </div>
                <ChevronRight size={14} className="ml-auto shrink-0 text-[#94a3b8]" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => onSelectEvidenceTab("fs")}
                className="metric-link px-5 py-4 text-left hover:bg-[#181d2a] transition-colors flex items-center gap-2.5"
              >
                <div className="min-w-0">
                  <div className="text-[11px] text-[#94a3b8]">VM rewind</div>
                  <div className="text-[13px] font-mono font-medium text-[#f1f5f9] tabular-nums">
                    {rewindVerified && rewind ? `${rewind.restore_ms} ms` : "Unverified"}
                  </div>
                </div>
                <ChevronRight size={14} className="ml-auto shrink-0 text-[#94a3b8]" aria-hidden="true" />
              </button>

              <button
                type="button"
                onClick={() => onSelectEvidenceTab("logs")}
                className="metric-link px-5 py-4 text-left hover:bg-[#181d2a] transition-colors flex items-center gap-2.5"
              >
                <div className="min-w-0">
                  <div className="text-[11px] text-[#94a3b8]">Test suite</div>
                  <div
                    className={`text-[13px] font-mono font-medium tabular-nums ${
                      summaryStats.testsFailed ? "text-[#FBBF24]" : "text-[#f1f5f9]"
                    }`}
                  >
                    {summaryStats.testLabel}
                  </div>
                </div>
                <ChevronRight size={14} className="ml-auto shrink-0 text-[#94a3b8]" aria-hidden="true" />
              </button>
            </div>

            {/* Primary Approval Bar */}
            <ApprovalPanel run={run} onApprove={onApprove} />
          </>
        )}
      </section>
    </div>
  );
}
