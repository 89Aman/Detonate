import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Circle,
  Clock,
  ExternalLink,
  Loader2,
  ShieldAlert,
} from "lucide-react";
import type { DetonationDetail, DetonationEventRecord, RunState, Severity } from "../types";
import { safeHttpsUrl } from "./uiHelpers";

interface Props {
  run: DetonationDetail;
  events: DetonationEventRecord[];
}

const STEPS = [
  { id: "fetch", label: "Fetch PR" },
  { id: "triage", label: "Static Check" },
  { id: "sandbox", label: "Run in Sandbox" },
  { id: "verdict", label: "Rewind & Verdict" },
] as const;

function phaseToStepIndex(phase: string | null | undefined, kind?: string): number | null {
  switch (phase) {
    case "queued":
    case "intaking":
      return kind === "intake_complete" ? 1 : 0;
    case "triaging":
      return kind === "triage_complete" ? 2 : 1;
    case "detonating":
      return 2;
    case "rewind":
    case "rewinding_and_analyzing":
      return 3;
    default:
      return null;
  }
}

function computeCurrentStepIndex(state: RunState, events: DetonationEventRecord[]): number {
  let maxIdx = phaseToStepIndex(state) ?? 0;
  for (const ev of events) {
    const idx = phaseToStepIndex(ev.phase, ev.kind);
    if (idx !== null && idx > maxIdx) {
      maxIdx = idx;
    }
  }
  return maxIdx;
}

function severityLabel(sev: Severity): { text: string; label: string } {
  switch (sev) {
    case "CRITICAL":
      return {

        text: "text-[#FECACA]",
        label: "Critical",
      };
    case "HIGH":
      return {

        text: "text-[#FECACA]",
        label: "High",
      };
    case "MEDIUM":
      return {

        text: "text-[#FDE68A]",
        label: "Medium",
      };
    default:
      return {

        text: "text-[#A8B3C2]",
        label: "Info",
      };
  }
}

export function LiveTimeline({ run, events }: Props) {
  const [elapsedSec, setElapsedSec] = useState(0);

  useEffect(() => {
    const startMs = Date.parse(run.created_at);
    const origin = Number.isFinite(startMs) ? startMs : Date.now();
    const tick = () => {
      setElapsedSec(Math.max(0, Math.floor((Date.now() - origin) / 1000)));
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [run.id, run.created_at]);

  const currentIdx = useMemo(
    () => computeCurrentStepIndex(run.state, events),
    [run.state, events],
  );
  const prUrl = safeHttpsUrl(run.target_url);
  const latestEvent = events.length > 0 ? events[events.length - 1] : null;

  const { urgentEvents, regularEvents } = useMemo(() => {
    const urgent: DetonationEventRecord[] = [];
    const regular: DetonationEventRecord[] = [];
    for (const ev of events) {
      if (ev.severity === "HIGH" || ev.severity === "CRITICAL") {
        urgent.push(ev);
      } else {
        regular.push(ev);
      }
    }
    return { urgentEvents: urgent, regularEvents: regular };
  }, [events]);

  return (
    <div className="space-y-4">
      {/* Compact PR Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-[16px] font-semibold tracking-[-0.015em] text-[#f1f5f9] leading-snug">
            {run.pr_title ?? `${run.repo_owner}/${run.repo_name} #${run.pr_number}`}
          </h1>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-[#94a3b8] tabular-nums">
            {prUrl ? (
              <a
                href={prUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-[#A8B3C2] hover:text-[#10b981] hover:underline transition-colors"
              >
                <span>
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
                <span className="font-mono">{run.head_sha.slice(0, 7)}</span>
              </>
            )}
          </div>
        </div>

        <div className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[#10b981] font-mono tabular-nums">
          <Clock className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" strokeWidth={1.5} />
          <span>Running · {elapsedSec}s</span>
        </div>
      </div>

      {/* Focused Live Surface */}
      <section className="rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden">
        {/* 4-Step Plain-English Progress Rail */}
        <div className="px-5 py-4 sm:px-6 border-b border-[#252c3d]">
          <ol className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {STEPS.map((step, idx) => {
              const done = idx < currentIdx;
              const active = idx === currentIdx;
              return (
                <li aria-current={active ? "step" : undefined} key={step.id} className="flex items-center gap-2 min-w-0">
                  {done ? (
                    <CheckCircle2 className="w-4 h-4 text-[#10b981] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                  ) : active ? (
                    <Loader2 className="w-4 h-4 text-[#10b981] shrink-0 animate-spin" aria-hidden="true" strokeWidth={1.5} />
                  ) : (
                    <Circle className="w-4 h-4 text-[#323B4B] shrink-0" aria-hidden="true" strokeWidth={1.5} />
                  )}
                  <span
                    className={`text-[13px] font-medium truncate ${
                      done ? "text-[#f1f5f9]" : active ? "text-[#10b981]" : "text-[#94a3b8]"
                    }`}
                  >
                    {step.label}
                  </span>
                </li>
              );
            })}
          </ol>
        </div>

        {/* Current Activity Strip */}
        <div
          aria-live="polite"
          className="px-5 py-3 sm:px-6 border-b border-[#252c3d] bg-[#121620]/60 flex items-center gap-2.5 text-[13px]"
        >
          <Loader2 className="w-3.5 h-3.5 text-[#10b981] animate-spin shrink-0" aria-hidden="true" strokeWidth={1.5} />
          <span className="text-[#A8B3C2] truncate">
            {latestEvent ? latestEvent.summary : "Preparing isolated sandbox and fetching pull request…"}
          </span>
        </div>

        {/* Live Stream (only shown while running) */}
        <div>
          <div className="font-mono max-h-64 overflow-y-auto divide-y divide-[#252c3d] text-[12px]">
            {urgentEvents.length > 0 &&
              urgentEvents.map((ev) => (
                <div
                  key={`urgent-${ev.seq}`}
                  className="px-3.5 py-2.5 bg-[rgba(239,68,68,0.09)] flex items-start gap-2.5"
                >
                  <ShieldAlert className="w-4 h-4 text-[#F87171] shrink-0 mt-0.5" aria-hidden="true" strokeWidth={1.5} />
                  <div className="min-w-0 flex-1">
                    <span className="font-medium text-[#FECACA]">{ev.summary}</span>
                  </div>
                </div>
              ))}

            {events.length === 0 ? (
              <div className="px-3.5 py-4 text-[#94a3b8]">
                Waiting for sandbox activity stream…
              </div>
            ) : (
              regularEvents.map((ev) => {
                const severity = severityLabel(ev.severity);
                return (
                  <div key={ev.seq} className="px-3.5 py-2 flex items-start gap-2.5">
                    {ev.severity === "MEDIUM" ? (
                      <AlertTriangle className="w-3.5 h-3.5 text-[#FBBF24] shrink-0 mt-0.5" aria-hidden="true" strokeWidth={1.5} />
                    ) : (
                      <span
                        className={`shrink-0 inline-flex items-center text-[11px] font-medium ${severity.text}`}
                      >
                        {severity.label}
                      </span>
                    )}
                    <span className="text-[#A8B3C2] break-words leading-relaxed">{ev.summary}</span>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
