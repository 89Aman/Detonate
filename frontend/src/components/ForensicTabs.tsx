import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  GlobeLock,
  Lock,
  RotateCcw,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import type { DetonationDetail, DetonationEventRecord, Severity } from "../types";
import {
  computeThreatAndTestSummary,
  type EvidenceTabId,
} from "./uiHelpers";

interface Props {
  run: DetonationDetail;
  events: DetonationEventRecord[];
  initialOutput: boolean;
  activeTab: EvidenceTabId;
  onTabChange: (tab: EvidenceTabId) => void;
}

function severityTag(sev: Severity): string {
  switch (sev) {
    case "CRITICAL":
    case "HIGH":
      return "text-[#FECACA]";
    case "MEDIUM":
      return "text-[#FDE68A]";
    default:
      return "text-[#A8B3C2]";
  }
}

export function ForensicTabs({ run, events, activeTab, initialOutput, onTabChange }: Props) {
  const [logView, setLogView] = useState<"timeline" | "output">(initialOutput ? "output" : "timeline");

  const verdict = run.verdict_detail;
  const report = run.report;
  const rewind = run.rewind;
  const stats = computeThreatAndTestSummary(run);

  const sinkholeCount = report?.sinkhole_intercepts.length ?? 0;
  const fsDangerCount =
    (report?.fs_blast_diff.deleted.length ?? 0) +
    (report?.fs_blast_diff.persistence_hits.length ?? 0);
  const totalAlertCount = stats.highCritAlertCount + stats.lowMedAlertCount;

  const tabs: {
    id: EvidenceTabId;
    label: string;
    badge?: number;
    badgeTone?: "danger" | "neutral";
  }[] = [
    { id: "findings", label: "Findings" },
    {
      id: "sinkhole",
      label: "Network",
      badge: sinkholeCount > 0 ? sinkholeCount : undefined,
      badgeTone: "danger",
    },
    {
      id: "fs",
      label: "Files & Rewind",
      badge: fsDangerCount > 0 ? fsDangerCount : undefined,
      badgeTone: "danger",
    },
    {
      id: "syscalls",
      label: "Security Alerts",
      badge: totalAlertCount > 0 ? totalAlertCount : undefined,
      badgeTone: stats.highCritAlertCount > 0 ? "danger" : "neutral",
    },
    { id: "logs", label: "Logs" },
  ];

  return (
    <section className="rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden">
      {/* Clean Underline Tab Bar */}
      <div
        role="tablist"
        aria-label="Scan evidence sections"
        className="flex overflow-x-auto items-center gap-1 border-b border-[#252c3d] px-4 sm:px-5"
      >
        {tabs.map((t) => {
          const selected = activeTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={selected}
              id={`evidence-tab-${t.id}`}
              aria-controls="evidence-panel"
              tabIndex={selected ? 0 : -1}
              onKeyDown={e => {
                const index = tabs.indexOf(t);
                const next = { ArrowRight: (index + 1) % tabs.length, ArrowLeft: (index + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
                if (next === undefined) return;
                e.preventDefault();
                onTabChange(tabs[next].id);
                document.getElementById(`evidence-tab-${tabs[next].id}`)?.focus();
              }}
              onClick={() => onTabChange(t.id)}
              className={`relative shrink-0 px-3 py-3 text-[13px] font-medium border-b-2 -mb-px transition-colors inline-flex items-center gap-1.5 ${
                selected
                  ? "border-[#10b981] text-[#f1f5f9]"
                  : "border-transparent text-[#94a3b8] hover:text-[#f1f5f9]"
              }`}
            >
              <span>{t.label}</span>
              {typeof t.badge === "number" && t.badge > 0 && (
                <span
                  className={`font-mono text-[11px] font-medium tabular-nums leading-none ${
                    t.badgeTone === "danger"
                      ? "text-[#F87171]"
                      : "text-[#94a3b8]"
                  }`}
                >
                  {t.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div id="evidence-panel" role="tabpanel" aria-labelledby={`evidence-tab-${activeTab}`} className="p-5 sm:p-6">
        {activeTab === "findings" && (
          <div className="space-y-5">
            {verdict ? (
              <>
                <div>
                  <h3 className="text-[14px] font-semibold text-[#f1f5f9] mb-2.5">
                    Observed execution
                  </h3>
                  {verdict.attack_chain.length > 0 ? (
                    <ol className="execution-steps">
                      {verdict.attack_chain.map((step, i) => (
                        <li key={i}>
                          {step}
                        </li>
                      ))}
                    </ol>
                  ) : (
                    <p className="text-[14px] text-[#94a3b8]">
                      No notable execution steps recorded.
                    </p>
                  )}
                </div>

                {verdict.recommended_action && (
                  <div className="pt-4 border-t border-[#252c3d]">
                    <h3 className="text-[14px] font-semibold text-[#f1f5f9] mb-1.5">
                      Recommended action
                    </h3>
                    <p className="text-[14px] text-[#A8B3C2] leading-[1.55] max-w-[68ch]">
                      {verdict.recommended_action}
                    </p>
                  </div>
                )}

                {run.triage && run.triage.static_flags.length > 0 && (
                  <div className="pt-4 border-t border-[#252c3d]">
                    <h3 className="text-[14px] font-semibold text-[#f1f5f9] mb-2.5">
                      Static diff flags
                    </h3>
                    <ul className="divide-y divide-[#252c3d] text-[13px]">
                      {run.triage.static_flags.map((flag, idx) => (
                        <li key={idx} className="py-2 flex flex-wrap items-baseline gap-2">
                          <span
                            className={`text-[11px] font-medium ${severityTag(
                              flag.severity,
                            )}`}
                          >
                            {flag.severity}
                          </span>
                          <span className="font-mono text-[12px] text-[#f1f5f9]">{flag.file}</span>
                          <span className="text-[#A8B3C2]">{flag.detail}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {verdict.prompt_injection_detected && verdict.prompt_injection_evidence.length > 0 && (
                  <div className="border-t border-[#252c3d] pt-4 space-y-2">
                    <div className="flex items-center gap-2 text-[13px] font-semibold text-[#f1f5f9]">
                      <AlertTriangle className="w-4 h-4 text-[#FBBF24]" aria-hidden="true" strokeWidth={1.5} />
                      <span>Prompt injection patterns detected</span>
                    </div>
                    <ul className="list-disc list-inside space-y-1 text-[12px] font-mono text-[#FDE68A]">
                      {verdict.prompt_injection_evidence.map((ev, i) => (
                        <li key={i}>{ev}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Quiet 1-line metadata footer */}
                <div className="pt-4 border-t border-[#252c3d] flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#94a3b8]">
                  <span className="max-w-[68ch]">{verdict.scope_disclaimer}</span>
                </div>
              </>
            ) : (
              <p className="text-[13px] text-[#94a3b8]">
                No findings available for this run. Check the Logs tab for details.
              </p>
            )}
          </div>
        )}

        {activeTab === "sinkhole" && (
          <div>
            {!report || report.sinkhole_intercepts.length === 0 ? (
              <div className="flex items-center gap-2.5 text-[13px] text-[#A8B3C2]">
                <GlobeLock className="w-4 h-4 text-[#10b981] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                <span>Zero outbound HTTP or HTTPS requests were intercepted.</span>
              </div>
            ) : (
              <ul className="divide-y divide-[#252c3d]">
                {report.sinkhole_intercepts.map((item, idx) => (
                  <li key={idx} className="py-3.5 first:pt-0 last:pb-0 space-y-2.5 text-[12px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium text-[#FECACA] break-all">
                        {item.method} {item.scheme}://{item.host}:{item.port}
                        {item.path}
                      </span>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[11px] text-[#A8B3C2]">
                          {item.telemetry_mode.replaceAll("_", " ")}
                        </span>
                        {item.matched_canaries.map((c) => (
                          <span
                            key={c}
                            className="text-[11px] font-medium text-[#FECACA]"
                          >
                            Canary leaked: {c}
                          </span>
                        ))}
                      </div>
                    </div>
                    {item.note && <p className="text-[#FDE68A]">{item.note}</p>}
                    {item.body_excerpt && (
                      <pre className="rounded-lg bg-[#0b0e14] border border-[#252c3d] p-3 font-mono text-[12px] text-[#A8B3C2] overflow-x-auto whitespace-pre-wrap break-all">
                        {item.body_excerpt}
                      </pre>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}

        {activeTab === "fs" && (
          <div className="grid md:grid-cols-2 gap-6 md:divide-x md:divide-[#252c3d]">
            {/* Left: Filesystem changes */}
            <div className="space-y-4">
              <h3 className="text-[14px] font-semibold text-[#f1f5f9]">Filesystem changes</h3>
              {report ? (
                <div className="space-y-3 text-[12px]">
                  <div>
                    <div className="font-medium text-[#F87171] tabular-nums mb-1">
                      Deleted ({report.fs_blast_diff.deleted.length})
                    </div>
                    {report.fs_blast_diff.deleted.length === 0 ? (
                      <p className="text-[#94a3b8]">None</p>
                    ) : (
                      <ul className="font-mono text-[#FECACA] space-y-1">
                        {report.fs_blast_diff.deleted.map((f) => (
                          <li key={f} className="break-all">
                            {f}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div>
                    <div className="font-medium text-[#FBBF24] tabular-nums mb-1">
                      Persistence attempts ({report.fs_blast_diff.persistence_hits.length})
                    </div>
                    {report.fs_blast_diff.persistence_hits.length === 0 ? (
                      <p className="text-[#94a3b8]">None</p>
                    ) : (
                      <ul className="font-mono text-[#FDE68A] space-y-1">
                        {report.fs_blast_diff.persistence_hits.map((f) => (
                          <li key={f} className="break-all">
                            {f}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <div>
                    <div className="font-medium text-[#A8B3C2] tabular-nums mb-1">
                      Added ({report.fs_blast_diff.added.length})
                    </div>
                    {report.fs_blast_diff.added.length === 0 ? (
                      <p className="text-[#94a3b8]">None</p>
                    ) : (
                      <ul className="font-mono text-[#A8B3C2] space-y-1">
                        {report.fs_blast_diff.added.slice(0, 12).map((f) => (
                          <li key={f} className="break-all">
                            {f}
                          </li>
                        ))}
                        {report.fs_blast_diff.added.length > 12 && (
                          <li className="font-sans text-[#94a3b8] tabular-nums">
                            +{report.fs_blast_diff.added.length - 12} more files
                          </li>
                        )}
                      </ul>
                    )}
                  </div>
                </div>
              ) : (
                <p className="text-[13px] text-[#94a3b8]">Filesystem snapshot unavailable.</p>
              )}
            </div>

            {/* Right: VM Rewind Proof */}
            <div className="space-y-4 md:pl-6">
              <div className="flex items-center gap-2">
                <RotateCcw className="w-4 h-4 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                <h3 className="text-[14px] font-semibold text-[#f1f5f9]">VM rewind verification</h3>
              </div>

              {rewind ? (
                <dl className="divide-y divide-[#252c3d] text-[13px]">
                  <div className="py-2 flex items-center justify-between gap-3">
                    <dt className="text-[#94a3b8]">Checkpoint</dt>
                    <dd className="font-mono text-[12px] text-[#f1f5f9]">{rewind.checkpoint_id}</dd>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-3">
                    <dt className="text-[#94a3b8]">Restore time</dt>
                    <dd className="font-medium text-[#10b981] tabular-nums">
                      {rewind.restore_ms} ms
                    </dd>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-3">
                    <dt className="text-[#94a3b8]">Sentinel integrity</dt>
                    <dd className="inline-flex items-center gap-1.5 font-medium">
                      {rewind.sentinel_verified ? (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                          <span className="text-[#A7F3D0]">Verified</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="w-3.5 h-3.5 text-[#F87171]" aria-hidden="true" strokeWidth={1.5} />
                          <span className="text-[#FECACA]">Failed</span>
                        </>
                      )}
                    </dd>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-3">
                    <dt className="text-[#94a3b8]">Persistence cleared</dt>
                    <dd className="inline-flex items-center gap-1.5 font-medium">
                      {rewind.persistence_removed ? (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                          <span className="text-[#A7F3D0]">Confirmed</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="w-3.5 h-3.5 text-[#F87171]" aria-hidden="true" strokeWidth={1.5} />
                          <span className="text-[#FECACA]">Not confirmed</span>
                        </>
                      )}
                    </dd>
                  </div>
                  {rewind.observed_sentinel_sha256 && (
                    <div className="pt-2.5 space-y-1">
                      <dt className="text-[12px] text-[#94a3b8]">Sentinel SHA-256</dt>
                      <dd className="font-mono text-[11px] text-[#A8B3C2] break-all">
                        {rewind.observed_sentinel_sha256}
                      </dd>
                    </div>
                  )}
                </dl>
              ) : (
                <p className="text-[13px] text-[#94a3b8]">Rewind verification not recorded.</p>
              )}
            </div>
          </div>
        )}

        {activeTab === "syscalls" && (
          <div className="space-y-5">
            {report && (
              <div className="pb-4 border-b border-[#252c3d] flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <h3 className="text-[14px] font-semibold text-[#f1f5f9]">
                    Sandbox gateway isolation check
                  </h3>
                  <p className="text-[13px] text-[#A8B3C2]">
                    {report.gateway_isolation_proof.detail}
                  </p>
                </div>
                <span
                  className={`inline-flex items-center gap-1.5 text-[12px] font-medium tabular-nums ${
                    report.gateway_isolation_proof.isolated
                      ? "text-[#10b981]"
                      : "text-[#F87171]"
                  }`}
                >
                  {report.gateway_isolation_proof.isolated ? (
                    <Lock className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
                  ) : (
                    <ShieldAlert className="w-3.5 h-3.5 text-[#F87171]" aria-hidden="true" strokeWidth={1.5} />
                  )}
                  <span>
                    HTTP {report.gateway_isolation_proof.status_code ?? "—"}
                  </span>
                </span>
              </div>
            )}

            <div>
              <h3 className="text-[14px] font-semibold text-[#f1f5f9] mb-2.5">
                Runtime syscall &amp; Python audit alerts
              </h3>
              {!report ||
              (report.syscall_alerts.length === 0 && report.python_audit_alerts.length === 0) ? (
                <div className="flex items-center gap-2 text-[13px] text-[#A8B3C2]">
                  <CheckCircle2 className="w-4 h-4 text-[#10b981] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                  <span>No suspicious syscalls or sensitive file reads recorded.</span>
                </div>
              ) : (
                <ul className="divide-y divide-[#252c3d] text-[12px]">
                  {report.python_audit_alerts.map((a, i) => (
                    <li key={`py-${i}`} className="py-2.5 flex flex-wrap items-baseline gap-2">
                      <span
                        className={`text-[11px] font-medium ${severityTag(
                          a.severity,
                        )}`}
                      >
                        {a.severity}
                      </span>
                      <span className="font-mono text-[#f1f5f9]">{a.kind}</span>
                      <span className="text-[#A8B3C2] break-all">{a.detail}</span>
                      {a.source && <span className="font-mono text-[#94a3b8]">({a.source})</span>}
                    </li>
                  ))}
                  {report.syscall_alerts.map((a, i) => (
                    <li key={`sys-${i}`} className="py-2.5 flex flex-wrap items-baseline gap-2">
                      <span
                        className={`text-[11px] font-medium ${severityTag(
                          a.severity,
                        )}`}
                      >
                        {a.severity}
                      </span>
                      <span className="font-mono text-[#f1f5f9]">{a.kind}</span>
                      <span className="text-[#A8B3C2] break-all">{a.detail}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}

        {activeTab === "logs" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex items-center rounded-lg bg-[#0b0e14] p-0.5 border border-[#252c3d]">
                <button
                  type="button"
                  onClick={() => setLogView("timeline")}
                  className={`rounded-md px-2.5 py-1 text-[12px] font-medium tabular-nums transition-colors ${
                    logView === "timeline"
                      ? "bg-[#181d2a] text-[#f1f5f9]"
                      : "text-[#94a3b8] hover:text-[#A8B3C2]"
                  }`}
                >
                  Run timeline ({events.length})
                </button>
                <button
                  type="button"
                  onClick={() => setLogView("output")}
                  className={`rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors ${
                    logView === "output"
                      ? "bg-[#181d2a] text-[#f1f5f9]"
                      : "text-[#94a3b8] hover:text-[#A8B3C2]"
                  }`}
                >
                  Install &amp; test output
                </button>
              </div>

              {logView === "output" && report?.logs.truncated && (
                <span className="text-[12px] text-[#94a3b8]">Showing tail of captured output</span>
              )}
            </div>

            {logView === "timeline" ? (
              <div className="rounded-lg bg-[#0b0e14] border border-[#252c3d] max-h-80 overflow-y-auto divide-y divide-[#252c3d] text-[12px]">
                {events.length === 0 ? (
                  <div className="p-4 text-[#94a3b8]">No timeline events recorded.</div>
                ) : (
                  events.map((ev) => (
                    <div key={ev.seq} className="px-3.5 py-2 flex items-start gap-2.5">
                      <span
                        className={`shrink-0 text-[11px] font-medium ${severityTag(
                          ev.severity,
                        )}`}
                      >
                        {ev.severity}
                      </span>
                      <span className="shrink-0 font-mono text-[#94a3b8]">{ev.kind}</span>
                      <span className="text-[#A8B3C2] break-words">{ev.summary}</span>
                    </div>
                  ))
                )}
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[12px] text-[#94a3b8]">
                  <Terminal className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
                  <span>Escaped install and pytest output</span>
                </div>
                <pre className="rounded-lg bg-[#0b0e14] border border-[#252c3d] p-3.5 font-mono text-[12px] text-[#A8B3C2] overflow-x-auto max-h-80 whitespace-pre-wrap break-words">
                  {report
                    ? [report.logs.install_tail, report.logs.exec_tail]
                        .filter(Boolean)
                        .join("\n\n") || "No install or test output captured."
                    : "No logs captured yet."}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
