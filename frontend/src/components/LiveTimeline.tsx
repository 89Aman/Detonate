import { Activity, CheckCircle2, Clock, RotateCcw, ShieldAlert } from "lucide-react";
import type { DetonationDetail, DetonationEventRecord, Severity } from "../types";

interface Props {
  run: DetonationDetail;
  events: DetonationEventRecord[];
}

const PHASES = [
  { key: "intaking", label: "Parallel Intake" },
  { key: "triaging", label: "Diff Triage" },
  { key: "detonating", label: "Blast Chamber" },
  { key: "rewinding_and_analyzing", label: "CoW Rewind + AI" },
  { key: "awaiting_decision", label: "Decision Ready" },
];

function severityStyle(sev: Severity): string {
  switch (sev) {
    case "CRITICAL":
      return "bg-rose-500/20 text-rose-200 border-rose-500/50";
    case "HIGH":
      return "bg-orange-500/20 text-orange-200 border-orange-500/50";
    case "MEDIUM":
      return "bg-amber-500/20 text-amber-200 border-amber-500/50";
    default:
      return "bg-slate-800 text-slate-300 border-slate-700";
  }
}

export function LiveTimeline({ run, events }: Props) {
  const timings = run.timings_ms || {};
  const activeIdx = Math.max(
    0,
    PHASES.findIndex((p) => p.key === run.state),
  );
  const isFinished = ["awaiting_decision", "published", "discarded"].includes(run.state);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="text-xs font-mono text-cyan-400">
            {run.repo_owner}/{run.repo_name}#{run.pr_number} · SHA {run.head_sha?.slice(0, 10) ?? "resolving"}
          </div>
          <h2 className="text-base font-semibold text-slate-100">{run.pr_title ?? run.target_url}</h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono" aria-live="polite">
          {timings.total_ms !== undefined && (
            <span className="inline-flex items-center gap-1 rounded-lg bg-cyan-500/15 border border-cyan-500/30 px-2.5 py-1 text-cyan-200">
              <Clock className="w-3.5 h-3.5" />
              Total {(timings.total_ms / 1000).toFixed(2)}s
            </span>
          )}
          {run.rewind && (
            <span className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-1 text-emerald-200">
              <RotateCcw className="w-3.5 h-3.5" />
              Rewind {run.rewind.restore_ms}ms · Sentinel ✓
            </span>
          )}
        </div>
      </div>

      {/* Phase Stepper */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
        {PHASES.map((p, idx) => {
          const done = isFinished || idx < activeIdx;
          const current = !isFinished && idx === activeIdx;
          return (
            <div
              key={p.key}
              className={`rounded-lg border px-2.5 py-2 text-xs flex items-center gap-2 ${
                done
                  ? "border-emerald-500/40 bg-emerald-950/30 text-emerald-200"
                  : current
                  ? "border-cyan-500/60 bg-cyan-950/40 text-cyan-200 animate-pulse"
                  : "border-slate-800 bg-slate-950/60 text-slate-500"
              }`}
            >
              {done ? (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
              ) : (
                <Activity className="w-3.5 h-3.5 shrink-0" />
              )}
              <span className="truncate font-medium">{p.label}</span>
            </div>
          );
        })}
      </div>

      {/* Live Event Feed */}
      <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 max-h-56 overflow-y-auto space-y-1.5 font-mono text-xs">
        {events.length === 0 ? (
          <div className="text-slate-500">Waiting for Blast Chamber telemetry stream...</div>
        ) : (
          events.map((ev) => (
            <div key={ev.seq} className="flex items-start gap-2 leading-relaxed">
              <span className={`shrink-0 px-1.5 py-0.2 rounded border text-[10px] ${severityStyle(ev.severity)}`}>
                {ev.severity}
              </span>
              <span className="shrink-0 text-slate-500">[{ev.kind}]</span>
              <span className="text-slate-200 break-words">{ev.summary}</span>
            </div>
          ))
        )}
        {(run.state === "failed" || run.state === "timed_out") && run.error_detail && (
          <div className="flex items-start gap-2 text-rose-300 pt-1 border-t border-rose-500/30">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              {run.error_code}: {run.error_detail}
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
