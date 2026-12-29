import {
  AlertTriangle,
  FileDiff,
  Fingerprint,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { formatMs, type FsDiffEntry } from "../lib/api";

interface Props {
  fsDiff: FsDiffEntry[];
  rewindMs?: number;
  rewindVerified: boolean;
  sentinelSha256?: string;
}

function actionBadgeClass(action: FsDiffEntry["action"]): string {
  switch (action) {
    case "added":
      return "bg-[rgba(16,185,129,0.12)] text-[#6ee7b7] border-[rgba(16,185,129,0.3)]";
    case "deleted":
      return "bg-[rgba(239,68,68,0.12)] text-[#fca5a5] border-[rgba(248,113,113,0.3)]";
    default:
      return "bg-[rgba(245,158,11,0.12)] text-[#fde68a] border-[rgba(251,191,36,0.3)]";
  }
}

export function FilesRewindTab({
  fsDiff,
  rewindMs,
  rewindVerified,
  sentinelSha256,
}: Props) {
  const forbiddenCount = fsDiff.filter((f) => f.forbidden || f.persistence).length;

  return (
    <div className="space-y-6">
      {/* CoW Rewind Verification Proof */}
      <section
        className={`rounded-xl border p-4 sm:p-5 ${
          rewindVerified
            ? "border-[rgba(16,185,129,0.32)] bg-[rgba(16,185,129,0.05)]"
            : "border-[rgba(251,191,36,0.34)] bg-[rgba(245,158,11,0.06)]"
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              {rewindVerified ? (
                <ShieldCheck className="w-5 h-5 text-[#10b981]" />
              ) : (
                <AlertTriangle className="w-5 h-5 text-[#fbbf24]" />
              )}
              <h3 className="text-[14px] font-semibold text-[#f1f5f9]">
                {rewindVerified
                  ? "CoW Snapshot Rewind Verified"
                  : "CoW Rewind Pending or Unverified"}
              </h3>
            </div>
            <p className="text-[12.5px] text-[#cbd5e1] max-w-[68ch]">
              {rewindVerified
                ? "The isolated execution workspace was restored to its clean baseline inside try/finally and passed post-rewind sentinel SHA-256 verification."
                : "Sentinel verification has not confirmed a pristine baseline restore yet. Quarantine triggers automatically if rewind fails."}
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <div className="rounded-lg border border-[#252c3d] bg-[#0b0e14] px-3 py-2 text-right">
              <div className="text-[10px] font-mono uppercase tracking-[0.06em] text-[#64748b]">
                Rewind Latency
              </div>
              <div className="mt-0.5 flex items-center justify-end gap-1.5 font-mono text-[16px] font-semibold text-[#10b981] tabular-nums">
                <RotateCcw className="w-3.5 h-3.5" />
                <span>{formatMs(rewindMs)}</span>
              </div>
            </div>
          </div>
        </div>

        <div className="mt-4 pt-3 border-t border-[#1f2636] flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] font-mono">
          <span className="inline-flex items-center gap-1.5 text-[#94a3b8]">
            <Fingerprint className="w-3.5 h-3.5 text-[#10b981]" />
            <span>sentinel_sha256:</span>
            <code className="rounded bg-[#0b0e14] border border-[#252c3d] px-1.5 py-0.5 text-[#f1f5f9] break-all">
              {sentinelSha256 || "not_reported"}
            </code>
          </span>
          <span className="text-[#64748b]">
            rewind_verified:{" "}
            <strong className={rewindVerified ? "text-[#10b981]" : "text-[#fbbf24]"}>
              {String(rewindVerified)}
            </strong>
          </span>
        </div>
      </section>

      {/* Filesystem Blast Diff */}
      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FileDiff className="w-4 h-4 text-[#fbbf24]" aria-hidden="true" />
            <h3 className="text-[12px] font-semibold uppercase tracking-[0.08em] text-[#cbd5e1]">
              Filesystem Blast Diff ({fsDiff.length})
            </h3>
          </div>
          {forbiddenCount > 0 && (
            <span className="inline-flex items-center gap-1 rounded border border-[rgba(248,113,113,0.4)] bg-[rgba(239,68,68,0.14)] px-2 py-0.5 font-mono text-[10px] font-bold text-[#fca5a5]">
              <ShieldAlert className="w-3 h-3" />
              {forbiddenCount} FORBIDDEN / PERSISTENCE WRITE
              {forbiddenCount === 1 ? "" : "S"}
            </span>
          )}
        </div>

        {fsDiff.length === 0 ? (
          <div className="rounded-xl border border-[#252c3d] bg-[#0f131b] p-5 flex items-center gap-3">
            <ShieldCheck className="w-5 h-5 text-[#10b981] shrink-0" />
            <div className="text-[12.5px] text-[#94a3b8]">
              No unexpected filesystem additions, modifications, or deletions were detected.
            </div>
          </div>
        ) : (
          <div className="rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#1f2636] bg-[#0f131b] text-[10px] font-mono uppercase tracking-[0.08em] text-[#64748b]">
                    <th className="py-2.5 px-3.5">Action</th>
                    <th className="py-2.5 px-3.5">Path</th>
                    <th className="py-2.5 px-3.5">Classification</th>
                    <th className="py-2.5 px-3.5">SHA-256</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1f2636] text-[12px] font-mono">
                  {fsDiff.map((entry, idx) => {
                    const isDanger = entry.forbidden || entry.persistence;
                    return (
                      <tr
                        key={`${entry.action}-${entry.path}-${idx}`}
                        className={
                          isDanger
                            ? "bg-[rgba(239,68,68,0.08)]"
                            : "hover:bg-[#161b27]"
                        }
                      >
                        <td className="py-2.5 px-3.5">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${actionBadgeClass(
                              entry.action,
                            )}`}
                          >
                            {entry.action}
                          </span>
                        </td>
                        <td className="py-2.5 px-3.5 text-[#f1f5f9] break-all">
                          {entry.path}
                        </td>
                        <td className="py-2.5 px-3.5">
                          {entry.persistence ? (
                            <span className="rounded border border-[rgba(248,113,113,0.45)] bg-[rgba(239,68,68,0.18)] px-1.5 py-0.5 text-[10px] font-bold text-[#fecaca]">
                              PERSISTENCE
                            </span>
                          ) : entry.forbidden ? (
                            <span className="rounded border border-[rgba(248,113,113,0.45)] bg-[rgba(239,68,68,0.18)] px-1.5 py-0.5 text-[10px] font-bold text-[#fecaca]">
                              FORBIDDEN
                            </span>
                          ) : (
                            <span className="text-[11px] text-[#64748b]">workspace</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3.5 text-[#94a3b8]">
                          {entry.sha256 ? entry.sha256.slice(0, 16) : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
