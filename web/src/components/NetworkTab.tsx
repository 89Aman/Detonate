import {
  AlertOctagon,
  Globe,
  KeyRound,
  Lock,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import type { CanaryEvent, SinkholeRequest } from "../lib/api";

interface Props {
  sinkholeRequests: SinkholeRequest[];
  canaryEvents: CanaryEvent[];
}

function tlsBadgeClass(mode: string): string {
  const lower = mode.toLowerCase();
  if (lower.includes("mitm") || lower.includes("decrypt")) {
    return "bg-[rgba(16,185,129,0.12)] text-[#6ee7b7] border-[rgba(16,185,129,0.3)]";
  }
  if (lower.includes("sni")) {
    return "bg-[rgba(245,158,11,0.12)] text-[#fde68a] border-[rgba(251,191,36,0.3)]";
  }
  return "bg-[#181d2a] text-[#94a3b8] border-[#252c3d]";
}

export function NetworkTab({ sinkholeRequests, canaryEvents }: Props) {
  return (
    <div className="space-y-6">
      {/* Honey-Canary Events */}
      <section className="space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#f87171]" aria-hidden="true" />
            <h3 className="text-[12px] font-semibold uppercase tracking-[0.08em] text-[#cbd5e1]">
              Honey-Canary Trap Events ({canaryEvents.length})
            </h3>
          </div>
          {canaryEvents.length > 0 && (
            <span className="rounded border border-[rgba(248,113,113,0.4)] bg-[rgba(239,68,68,0.14)] px-2 py-0.5 font-mono text-[10px] font-bold text-[#fca5a5]">
              AUTO-BLOCK TRIGGERED
            </span>
          )}
        </div>

        {canaryEvents.length === 0 ? (
          <div className="rounded-xl border border-[#252c3d] bg-[#0f131b] p-5 flex items-center gap-3">
            <ShieldCheck className="w-5 h-5 text-[#10b981] shrink-0" />
            <div className="text-[12.5px] text-[#94a3b8]">
              Zero honey-canary tokens were leaked via egress, stdout/stderr, or filesystem writes.
            </div>
          </div>
        ) : (
          <div className="space-y-2.5">
            {canaryEvents.map((ev, idx) => (
              <div
                key={`${ev.canary_name}-${ev.source}-${idx}`}
                className="rounded-xl border border-[rgba(248,113,113,0.36)] bg-[rgba(239,68,68,0.06)] p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <AlertOctagon className="w-4 h-4 text-[#f87171] shrink-0" />
                    <span className="font-mono text-[13px] font-bold text-[#fecaca]">
                      {ev.canary_name}
                    </span>
                    <span className="rounded border border-[rgba(248,113,113,0.32)] bg-[#0b0e14] px-1.5 py-0.5 font-mono text-[10px] text-[#fca5a5]">
                      source: {ev.source}
                    </span>
                    <span className="rounded border border-[#252c3d] bg-[#0b0e14] px-1.5 py-0.5 font-mono text-[10px] text-[#94a3b8]">
                      encoding: {ev.encoding}
                    </span>
                  </div>
                  {ev.destination && (
                    <span className="font-mono text-[11px] text-[#f87171] break-all">
                      dst: {ev.destination}
                    </span>
                  )}
                </div>

                {ev.redacted_match && (
                  <pre className="rounded-lg border border-[#252c3d] bg-[#0b0e14] p-2.5 font-mono text-[11px] text-[#fecaca] overflow-x-auto whitespace-pre-wrap break-all">
                    {ev.redacted_match}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* HTTPS / HTTP Sinkhole Intercepts */}
      <section className="space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-[#38bdf8]" aria-hidden="true" />
            <h3 className="text-[12px] font-semibold uppercase tracking-[0.08em] text-[#cbd5e1]">
              Sinkhole Egress Intercepts ({sinkholeRequests.length})
            </h3>
          </div>
          <span className="text-[11px] font-mono text-[#64748b]">
            Loopback MitM sinkhole · Non-loopback egress denied
          </span>
        </div>

        {sinkholeRequests.length === 0 ? (
          <div className="rounded-xl border border-[#252c3d] bg-[#0f131b] p-5 flex items-center gap-3">
            <WifiOff className="w-5 h-5 text-[#10b981] shrink-0" />
            <div className="text-[12.5px] text-[#94a3b8]">
              No outbound HTTP/HTTPS requests were attempted during isolated detonation.
            </div>
          </div>
        ) : (
          <div className="rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#1f2636] bg-[#0f131b] text-[10px] font-mono uppercase tracking-[0.08em] text-[#64748b]">
                    <th className="py-2.5 px-3.5">Method</th>
                    <th className="py-2.5 px-3.5">Host &amp; Path</th>
                    <th className="py-2.5 px-3.5">TLS Mode</th>
                    <th className="py-2.5 px-3.5">Policy</th>
                    <th className="py-2.5 px-3.5">Canary Match</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1f2636] text-[12px] font-mono">
                  {sinkholeRequests.map((req, idx) => (
                    <tr
                      key={`${req.ts}-${req.host}-${idx}`}
                      className={
                        req.matched_canary
                          ? "bg-[rgba(239,68,68,0.08)]"
                          : "hover:bg-[#161b27]"
                      }
                    >
                      <td className="py-3 px-3.5 align-top">
                        <span className="rounded bg-[#0b0e14] border border-[#252c3d] px-1.5 py-0.5 text-[11px] font-semibold text-[#f1f5f9]">
                          {req.method}
                        </span>
                      </td>
                      <td className="py-3 px-3.5 align-top max-w-[360px]">
                        <div className="text-[#f1f5f9] break-all">
                          {req.host}
                          {req.port ? `:${req.port}` : ""}
                          <span className="text-[#94a3b8]">{req.path}</span>
                        </div>
                        {req.body_preview && (
                          <div className="mt-1.5 rounded border border-[#1f2636] bg-[#0b0e14] px-2 py-1 text-[10.5px] text-[#cbd5e1] break-all">
                            {req.body_preview}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3.5 align-top">
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${tlsBadgeClass(
                            req.tls_mode,
                          )}`}
                        >
                          <Lock className="w-2.5 h-2.5" />
                          {req.tls_mode}
                        </span>
                      </td>
                      <td className="py-3 px-3.5 align-top">
                        {req.approved ? (
                          <span className="rounded border border-[rgba(16,185,129,0.3)] bg-[rgba(16,185,129,0.1)] px-1.5 py-0.5 text-[10px] text-[#6ee7b7]">
                            APPROVED
                          </span>
                        ) : (
                          <span className="rounded border border-[rgba(248,113,113,0.34)] bg-[rgba(239,68,68,0.12)] px-1.5 py-0.5 text-[10px] font-semibold text-[#fca5a5]">
                            UNAPPROVED
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-3.5 align-top">
                        {req.matched_canary ? (
                          <div className="flex flex-wrap gap-1">
                            {(req.canary_names.length > 0
                              ? req.canary_names
                              : ["CANARY_MATCH"]
                            ).map((name) => (
                              <span
                                key={name}
                                className="rounded border border-[rgba(248,113,113,0.5)] bg-[rgba(239,68,68,0.2)] px-1.5 py-0.5 text-[10px] font-bold text-[#fecaca]"
                              >
                                {name}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-[#64748b] text-[11px]">none</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
