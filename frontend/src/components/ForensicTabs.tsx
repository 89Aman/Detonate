import { useState } from "react";
import {
  AlertTriangle,
  FileDiff,
  GlobeLock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { DetonationDetail } from "../types";

interface Props {
  run: DetonationDetail;
}

type TabId = "verdict" | "sinkhole" | "fs" | "syscalls" | "logs";

export function ForensicTabs({ run }: Props) {
  const [tab, setTab] = useState<TabId>("verdict");
  const verdict = run.verdict_detail;
  const report = run.report;
  const rewind = run.rewind;

  const tabs: { id: TabId; label: string; badge?: number }[] = [
    { id: "verdict", label: "Behavioral Verdict" },
    { id: "sinkhole", label: "Exfil Sinkhole", badge: report?.sinkhole_intercepts.length ?? 0 },
    {
      id: "fs",
      label: "FS Blast + Rewind",
      badge:
        (report?.fs_blast_diff.deleted.length ?? 0) +
        (report?.fs_blast_diff.persistence_hits.length ?? 0),
    },
    {
      id: "syscalls",
      label: "Syscalls & 403 Proof",
      badge: (report?.syscall_alerts.length ?? 0) + (report?.python_audit_alerts.length ?? 0),
    },
    { id: "logs", label: "Raw Logs" },
  ];

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
      <div className="flex flex-wrap border-b border-slate-800 bg-slate-950/70 px-2 pt-2 gap-1" role="tablist">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`px-3 py-2 text-xs font-medium rounded-t-lg border-b-2 transition flex items-center gap-1.5 focus:outline-none focus:ring-2 focus:ring-cyan-500 ${
              tab === t.id
                ? "border-cyan-400 text-cyan-200 bg-slate-900"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <span>{t.label}</span>
            {typeof t.badge === "number" && t.badge > 0 && (
              <span className="rounded-full bg-rose-500/20 text-rose-300 px-1.5 py-0.2 text-[10px] font-mono">
                {t.badge}
              </span>
            )}
          </button>
        ))}
      </div>

      <div className="p-4 text-sm">
        {tab === "verdict" && (
          <div className="space-y-4">
            {verdict ? (
              <>
                <div
                  className={`rounded-xl border p-4 flex flex-wrap items-center justify-between gap-4 ${
                    verdict.verdict === "NO_MALICIOUS_BEHAVIOR_OBSERVED"
                      ? "border-emerald-500/40 bg-emerald-950/25"
                      : verdict.verdict === "SUSPICIOUS_BEHAVIOR_DETECTED"
                      ? "border-amber-500/40 bg-amber-950/25"
                      : "border-rose-500/50 bg-rose-950/30"
                  }`}
                >
                  <div className="flex items-center gap-3">
                    {verdict.verdict === "NO_MALICIOUS_BEHAVIOR_OBSERVED" ? (
                      <ShieldCheck className="w-8 h-8 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="w-8 h-8 text-rose-400" />
                    )}
                    <div>
                      <div className="text-xs font-mono text-slate-400">
                        {verdict.llm_model} ({verdict.llm_ms}ms)
                        {verdict.floor_override_applied && " · Deterministic Security Floor Enforced"}
                      </div>
                      <h3 className="text-lg font-bold tracking-tight text-slate-100">{verdict.verdict}</h3>
                    </div>
                  </div>
                  <div className="text-right font-mono">
                    <div className="text-2xl font-bold text-slate-100">{verdict.risk_score}/100</div>
                    <div className="text-xs text-slate-300">{verdict.risk_level} RISK</div>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs text-slate-300">
                  <span className="font-semibold text-cyan-300">Scope Disclaimer: </span>
                  {verdict.scope_disclaimer}
                </div>

                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                    Executive Summary
                  </h4>
                  <p className="text-sm text-slate-200 leading-relaxed">{verdict.executive_summary}</p>
                </div>

                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                    Observed Attack / Execution Chain
                  </h4>
                  <ol className="list-decimal list-inside space-y-1 text-xs text-slate-300 font-mono">
                    {verdict.attack_chain.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ol>
                </div>

                {verdict.prompt_injection_detected && (
                  <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 space-y-1">
                    <div className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                      <AlertTriangle className="w-4 h-4" />
                      Prompt Injection Detected & Neutralized
                    </div>
                    <ul className="list-disc list-inside text-xs font-mono text-amber-100/90">
                      {verdict.prompt_injection_evidence.map((ev, i) => (
                        <li key={i}>{ev}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            ) : (
              <p className="text-xs text-slate-400">Verdict will appear once Blast Chamber finishes.</p>
            )}
          </div>
        )}

        {tab === "sinkhole" && (
          <div className="space-y-3">
            {!report || report.sinkhole_intercepts.length === 0 ? (
              <div className="text-xs text-slate-400 flex items-center gap-2">
                <GlobeLock className="w-4 h-4 text-emerald-400" />
                Zero outbound HTTP/HTTPS exfiltration attempts intercepted.
              </div>
            ) : (
              report.sinkhole_intercepts.map((item, idx) => (
                <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2 text-xs font-mono">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-rose-300 font-semibold">
                      {item.method} {item.scheme}://{item.host}:{item.port}
                      {item.path}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                        {item.telemetry_mode.toUpperCase()}
                      </span>
                      {item.matched_canaries.map((c) => (
                        <span key={c} className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-200 border border-rose-500/40">
                          LEAKED: {c}
                        </span>
                      ))}
                    </div>
                  </div>
                  {item.note && <div className="text-amber-300">{item.note}</div>}
                  {item.body_excerpt && (
                    <pre className="rounded bg-slate-900 p-2 text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                      {item.body_excerpt}
                    </pre>
                  )}
                </div>
              ))
            )}
          </div>
        )}

        {tab === "fs" && (
          <div className="grid md:grid-cols-2 gap-4 text-xs font-mono">
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
              <div className="flex items-center gap-2 font-sans text-xs font-semibold text-slate-300">
                <FileDiff className="w-4 h-4 text-rose-400" />
                Blast Radius Inside chamber-detonate
              </div>
              {report ? (
                <>
                  <div>
                    <span className="text-rose-400">Deleted ({report.fs_blast_diff.deleted.length}):</span>
                    <ul className="text-rose-200 pl-3 list-disc">
                      {report.fs_blast_diff.deleted.map((f) => (
                        <li key={f}>{f}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <span className="text-amber-400">Persistence Hits ({report.fs_blast_diff.persistence_hits.length}):</span>
                    <ul className="text-amber-200 pl-3 list-disc">
                      {report.fs_blast_diff.persistence_hits.map((f) => (
                        <li key={f}>{f}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <span className="text-slate-400">Added ({report.fs_blast_diff.added.length}):</span>
                    <ul className="text-slate-300 pl-3 list-disc">
                      {report.fs_blast_diff.added.slice(0, 12).map((f) => (
                        <li key={f}>{f}</li>
                      ))}
                    </ul>
                  </div>
                </>
              ) : (
                <div className="text-slate-500">Pending filesystem snapshot...</div>
              )}
            </div>

            <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-3 space-y-2">
              <div className="flex items-center gap-2 font-sans text-xs font-semibold text-emerald-300">
                <RotateCcw className="w-4 h-4" />
                Sprite Copy-on-Write Rewind Proof
              </div>
              {rewind ? (
                <dl className="space-y-1.5">
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Checkpoint ID:</dt>
                    <dd className="text-slate-100">{rewind.checkpoint_id}</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Restore Latency:</dt>
                    <dd className="text-emerald-300 font-bold">{rewind.restore_ms} ms</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Sentinel Verified:</dt>
                    <dd className={rewind.sentinel_verified ? "text-emerald-300" : "text-rose-300"}>
                      {String(rewind.sentinel_verified)}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Persistence Removed:</dt>
                    <dd className={rewind.persistence_removed ? "text-emerald-300" : "text-rose-300"}>
                      {String(rewind.persistence_removed)}
                    </dd>
                  </div>
                  <div className="text-[11px] text-slate-400 break-all pt-1 border-t border-emerald-500/20">
                    SHA-256: {rewind.observed_sentinel_sha256}
                  </div>
                </dl>
              ) : (
                <div className="text-slate-500">Waiting for checkpoint restore...</div>
              )}
            </div>
          </div>
        )}

        {tab === "syscalls" && (
          <div className="space-y-3 text-xs font-mono">
            {report && (
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <div className="text-slate-400 mb-1">Fly Connectors Gateway Isolation Proof (from chamber-detonate):</div>
                <div className={report.gateway_isolation_proof.isolated ? "text-emerald-300" : "text-rose-300"}>
                  HTTP {report.gateway_isolation_proof.status_code} · {report.gateway_isolation_proof.detail}
                </div>
              </div>
            )}
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-1.5">
              <div className="text-slate-400">Kernel strace & PEP 578 Python Audit Alerts:</div>
              {(!report || (report.syscall_alerts.length === 0 && report.python_audit_alerts.length === 0)) ? (
                <div className="text-slate-500">Zero suspicious syscalls or sensitive file opens recorded.</div>
              ) : (
                <>
                  {report.python_audit_alerts.map((a, i) => (
                    <div key={`py-${i}`} className="text-rose-300">
                      [PYTHON {a.severity}] {a.kind}: {a.detail} ({a.source})
                    </div>
                  ))}
                  {report.syscall_alerts.map((a, i) => (
                    <div key={`sys-${i}`} className="text-orange-300">
                      [STRACE {a.severity}] {a.kind}: {a.detail}
                    </div>
                  ))}
                </>
              )}
            </div>
          </div>
        )}

        {tab === "logs" && (
          <div className="space-y-3 text-xs font-mono">
            <div className="flex items-center gap-2 text-slate-400 font-sans">
              <Terminal className="w-4 h-4" />
              Escaped Install & Pytest Output
            </div>
            <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-slate-200 overflow-x-auto max-h-72 whitespace-pre-wrap break-words">
              {report ? `${report.logs.install_tail ?? ""}\n\n${report.logs.exec_tail ?? ""}` : "No logs captured yet."}
            </pre>
          </div>
        )}
      </div>
    </section>
  );
}
