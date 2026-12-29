import {
  AlertTriangle,
  ExternalLink,
  GitCommitHorizontal,
  GitPullRequest,
  Info,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  formatMs,
  safeExternalUrl,
  type RunDetail,
  type VerdictDecision,
} from "../lib/api";

interface Props {
  run: RunDetail;
  onJumpToTab: (tab: "findings" | "network" | "files") => void;
}

function verdictStyle(verdict?: VerdictDecision) {
  switch (verdict) {
    case "BLOCK":
      return {
        label: "BLOCK",
        headline: "Blocked — Malicious or Policy-Violating PR",
        accentText: "text-[#f87171]",
        badgeClass:
          "bg-[rgba(239,68,68,0.14)] text-[#f87171] border-[rgba(248,113,113,0.4)]",
        borderTop: "border-t-2 border-t-[#ef4444]",
        Icon: ShieldAlert,
      };
    case "WARN":
      return {
        label: "WARN",
        headline: "Warning — Maintainer Inspection Required",
        accentText: "text-[#fbbf24]",
        badgeClass:
          "bg-[rgba(245,158,11,0.14)] text-[#fbbf24] border-[rgba(251,191,36,0.4)]",
        borderTop: "border-t-2 border-t-[#f59e0b]",
        Icon: AlertTriangle,
      };
    case "PASS":
      return {
        label: "PASS",
        headline: "Pass — No Policy Violations Observed",
        accentText: "text-[#10b981]",
        badgeClass:
          "bg-[rgba(16,185,129,0.14)] text-[#10b981] border-[rgba(16,185,129,0.4)]",
        borderTop: "border-t-2 border-t-[#10b981]",
        Icon: ShieldCheck,
      };
    default:
      return {
        label: "RUNNING",
        headline: "Forensic Evaluation In Progress",
        accentText: "text-[#38bdf8]",
        badgeClass:
          "bg-[rgba(56,189,248,0.12)] text-[#38bdf8] border-[rgba(56,189,248,0.34)]",
        borderTop: "border-t-2 border-t-[#38bdf8]",
        Icon: Terminal,
      };
  }
}

export function VerdictHero({ run, onJumpToTab }: Props) {
  const verdict = run.forensic_verdict;
  const telemetry = run.telemetry;
  const policy = run.policy_decision;

  const decision = verdict?.verdict ?? policy?.verdict ?? run.verdict;
  const style = verdictStyle(decision);
  const VerdictIcon = style.Icon;

  const policyLocked = Boolean(
    verdict?.policy_locked || policy?.policy_locked || run.policy_locked,
  );
  const riskScore = verdict?.risk_score ?? policy?.floor_risk_score ?? run.risk_score ?? 0;
  const markedTick = Math.min(20, Math.max(0, Math.round(riskScore / 5)));

  const prUrl = safeExternalUrl(run.pr_url);
  const isolationVerified = Boolean(telemetry?.isolation_verified);
  const rewindVerified = Boolean(telemetry?.rewind_verified);
  const testSummary = telemetry?.test_summary;
  const testFailed = (testSummary?.failed ?? 0) + (testSummary?.errors ?? 0) > 0;

  return (
    <section
      className={`rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden ${style.borderTop}`}
    >
      {/* Top PR Metadata + Primary Verdict */}
      <div className="p-5 sm:p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[12px] font-bold tracking-[0.06em] ${style.badgeClass}`}
              >
                <VerdictIcon className="w-3.5 h-3.5" aria-hidden="true" />
                {style.label}
              </span>

              {policyLocked && (
                <span className="inline-flex items-center gap-1.5 rounded-md border border-[rgba(248,113,113,0.42)] bg-[rgba(239,68,68,0.12)] px-2.5 py-1 text-[11px] font-semibold text-[#fecaca]">
                  <Lock className="w-3 h-3 text-[#f87171]" aria-hidden="true" />
                  <span>Policy Gate Locked (LLM Cannot Override)</span>
                </span>
              )}

              {verdict?.llm_mode && (
                <span className="rounded-md border border-[#252c3d] bg-[#0b0e14] px-2 py-0.5 font-mono text-[10px] text-[#94a3b8]">
                  mode: {verdict.llm_mode}
                </span>
              )}
            </div>

            <h1 className="text-[clamp(18px,1.9vw,24px)] font-semibold tracking-[-0.02em] text-[#f1f5f9] leading-snug break-words">
              {run.pr_title}
            </h1>

            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px] font-mono text-[#94a3b8]">
              {prUrl ? (
                <a
                  href={prUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-[#cbd5e1] hover:text-[#10b981] hover:underline"
                >
                  <GitPullRequest className="w-3.5 h-3.5" />
                  <span>
                    {run.repo}
                    {run.pr_number > 0 ? ` #${run.pr_number}` : ""}
                  </span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              ) : (
                <span className="inline-flex items-center gap-1">
                  <GitPullRequest className="w-3.5 h-3.5" />
                  <span>
                    {run.repo}
                    {run.pr_number > 0 ? ` #${run.pr_number}` : ""}
                  </span>
                </span>
              )}
              <span aria-hidden="true">·</span>
              <span className="inline-flex items-center gap-1">
                <GitCommitHorizontal className="w-3.5 h-3.5" />
                {run.head_sha.slice(0, 12)}
              </span>
              <span aria-hidden="true">·</span>
              <span className="text-[#64748b]">run/{run.run_id.slice(0, 8)}</span>
            </div>

            <p className="text-[13.5px] leading-relaxed text-[#cbd5e1] max-w-[74ch] pt-1">
              {run.error_detail
                ? run.error_detail
                : verdict?.summary ?? style.headline}
            </p>
          </div>

          {/* Risk Score Gauge */}
          <div className="sm:border-l sm:border-[#252c3d] sm:pl-6 min-w-[168px] shrink-0">
            <div className="text-[10px] font-mono uppercase tracking-[0.08em] text-[#64748b]">
              Forensic Risk Score
            </div>
            <div className="mt-1 flex items-baseline justify-between gap-2">
              <span
                className={`font-mono text-[40px] font-bold leading-none tabular-nums ${style.accentText}`}
              >
                {riskScore}
              </span>
              <span className="font-mono text-[12px] text-[#64748b]">/ 100</span>
            </div>
            <div
              className={`mt-2.5 flex items-end justify-between h-4 ${style.accentText}`}
              aria-hidden="true"
            >
              {Array.from({ length: 21 }, (_, tick) => (
                <span
                  key={tick}
                  className={
                    tick === markedTick
                      ? "w-[3px] h-3.5 bg-current rounded-full"
                      : tick % 5 === 0
                        ? "w-[1.5px] h-2.5 bg-[#475569]"
                        : "w-[1.5px] h-1.5 bg-[#252c3d]"
                  }
                />
              ))}
            </div>
            {policy && policy.triggered_rules.length > 0 && (
              <div className="mt-2 text-[10px] font-mono text-[#94a3b8]">
                {policy.triggered_rules.length} deterministic rule
                {policy.triggered_rules.length === 1 ? "" : "s"} triggered
              </div>
            )}
          </div>
        </div>

        {/* Prompt Injection Banner */}
        {verdict?.prompt_injection_detected && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[rgba(251,191,36,0.34)] bg-[rgba(245,158,11,0.09)] px-3 py-2 text-[12px]">
            <AlertTriangle className="w-4 h-4 text-[#fbbf24] shrink-0" />
            <span className="font-semibold text-[#fef3c7]">
              Prompt-injection payload neutralized
            </span>
            <span className="text-[#fde68a]">
              Untrusted PR data was isolated with randomized nonces and could not override the deterministic policy gate.
            </span>
          </div>
        )}
      </div>

      {/* Trust-Boundary Isolation & Verification Strip */}
      <div className="border-t border-[#1f2636] grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-[#1f2636] bg-[#0f131b]">
        <button
          type="button"
          onClick={() => onJumpToTab("network")}
          className="px-5 py-3.5 text-left hover:bg-[#181d2a] transition-colors flex items-center justify-between gap-2"
        >
          <div>
            <div className="text-[10px] font-mono uppercase tracking-[0.06em] text-[#64748b]">
              Trust Boundary
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 text-[12.5px] font-mono font-medium">
              <span
                className={`w-2 h-2 rounded-full ${
                  isolationVerified ? "bg-[#10b981]" : "bg-[#fbbf24]"
                }`}
              />
              <span className="text-[#f1f5f9]">
                {isolationVerified ? "Zero-Secret Chamber" : "Isolation Unverified"}
              </span>
            </div>
          </div>
          <span className="font-mono text-[11px] text-[#64748b]">
            {telemetry?.backend ?? "local"}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onJumpToTab("files")}
          className="px-5 py-3.5 text-left hover:bg-[#181d2a] transition-colors flex items-center justify-between gap-2"
        >
          <div>
            <div className="text-[10px] font-mono uppercase tracking-[0.06em] text-[#64748b]">
              Snapshot Integrity
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 text-[12.5px] font-mono font-medium">
              <RotateCcw
                className={`w-3.5 h-3.5 ${
                  rewindVerified ? "text-[#10b981]" : "text-[#fbbf24]"
                }`}
              />
              <span className="text-[#f1f5f9]">
                {rewindVerified ? "CoW Rewind Verified" : "Rewind Pending"}
              </span>
            </div>
          </div>
          <span className="font-mono text-[11px] text-[#10b981] tabular-nums">
            {formatMs(telemetry?.rewind_ms ?? run.rewind_ms)}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onJumpToTab("findings")}
          className="px-5 py-3.5 text-left hover:bg-[#181d2a] transition-colors flex items-center justify-between gap-2"
        >
          <div>
            <div className="text-[10px] font-mono uppercase tracking-[0.06em] text-[#64748b]">
              Sandbox Tests
            </div>
            <div
              className={`mt-0.5 text-[12.5px] font-mono font-medium tabular-nums ${
                testFailed ? "text-[#fbbf24]" : "text-[#f1f5f9]"
              }`}
            >
              {testSummary
                ? `${testSummary.passed} passed · ${testSummary.failed} failed${
                    testSummary.errors > 0 ? ` · ${testSummary.errors} err` : ""
                  }`
                : "No test telemetry"}
            </div>
          </div>
          <span className="font-mono text-[11px] text-[#64748b]">
            exit {telemetry?.exit_code ?? "—"}
          </span>
        </button>
      </div>

      {/* Explicit Scope Disclaimer */}
      <div className="border-t border-[#1f2636] bg-[#0b0e14] px-5 py-2.5 flex items-start gap-2 text-[11px] text-[#64748b] leading-relaxed">
        <Info className="w-3.5 h-3.5 text-[#64748b] shrink-0 mt-0.5" aria-hidden="true" />
        <span>
          {verdict?.scope_disclaimer ??
            "Forensic scope: Static and dynamic checks verify observed execution paths, honey-canary traps, sinkhole egress, and CoW filesystem state. Unexecuted sleeper paths remain out of runtime coverage."}
        </span>
      </div>
    </section>
  );
}
