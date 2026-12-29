import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  CheckCircle2,
  Circle,
  Clock3,
  Loader2,
  Radio,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import {
  formatMs,
  subscribeRunEvents,
  type PipelineEvent,
  type RunDetail,
  type RunStatus,
} from "../lib/api";

interface Props {
  run: RunDetail;
  onPollRun: (runId: string) => Promise<void>;
}

interface StageDef {
  id: string;
  code: string;
  label: string;
  subtitle: string;
}

const STAGES: StageDef[] = [
  {
    id: "triage",
    code: "Stage 1",
    label: "Static Triage",
    subtitle: "Diff map, secrets, prompt guard",
  },
  {
    id: "detonation",
    code: "Stage 2",
    label: "Isolated Detonation + CoW Rewind",
    subtitle: "Zero-secret chamber & snapshot restore",
  },
  {
    id: "policy",
    code: "Stage 3A",
    label: "Deterministic Policy Gate",
    subtitle: "Immutable BLOCK rules before LLM",
  },
  {
    id: "synthesis",
    code: "Stage 3B",
    label: "Forensic Synthesis",
    subtitle: "Correlated findings & floor lock",
  },
];

function isTerminalStatus(status: RunStatus): boolean {
  return status === "completed" || status === "failed" || status === "timed_out";
}

function stageIndexFromStatus(status: RunStatus): number {
  switch (status) {
    case "queued":
    case "triaging":
      return 0;
    case "detonating":
    case "rewinding":
      return 1;
    case "evaluating_policy":
      return 2;
    case "synthesizing":
      return 3;
    case "completed":
      return 4;
    default:
      return 1;
  }
}

function stageIndexFromEvent(ev: PipelineEvent): number | null {
  const s = `${ev.stage} ${ev.kind}`.toLowerCase();
  if (s.includes("synth") || s.includes("verdict") || s.includes("complete")) return 3;
  if (s.includes("policy") || s.includes("gate")) return 2;
  if (s.includes("detonat") || s.includes("rewind") || s.includes("sandbox") || s.includes("canary") || s.includes("sinkhole")) {
    return 1;
  }
  if (s.includes("triage") || s.includes("secret") || s.includes("diff")) return 0;
  return null;
}

export function TimelinePanel({ run, onPollRun }: Props) {
  const [liveEvents, setLiveEvents] = useState<PipelineEvent[]>(run.events);
  const [streamMode, setStreamMode] = useState<"sse" | "polling" | "closed">("closed");

  useEffect(() => {
    setLiveEvents(run.events);
  }, [run.run_id, run.events]);

  useEffect(() => {
    if (isTerminalStatus(run.status)) {
      setStreamMode("closed");
      return;
    }

    let cancelled = false;
    let pollTimer: number | null = null;

    const startPolling = () => {
      if (cancelled || pollTimer !== null) return;
      setStreamMode("polling");
      pollTimer = window.setInterval(() => {
        void onPollRun(run.run_id);
      }, 1500);
    };

    setStreamMode("sse");
    const unsubscribe = subscribeRunEvents(run.run_id, {
      onEvent: (event) => {
        if (cancelled) return;
        setLiveEvents((prev) => {
          const exists = prev.some(
            (item) =>
              item.seq === event.seq &&
              item.ts === event.ts &&
              item.message === event.message,
          );
          return exists ? prev : [...prev, event];
        });
        const lowerKind = event.kind.toLowerCase();
        if (
          lowerKind.includes("complete") ||
          lowerKind.includes("verdict") ||
          lowerKind.includes("failed") ||
          lowerKind.includes("timed_out")
        ) {
          void onPollRun(run.run_id);
        }
      },
      onError: () => {
        unsubscribe();
        startPolling();
      },
    });

    // Safety poll every 4s while SSE is open so run state stays synced
    const syncTimer = window.setInterval(() => {
      if (!cancelled) {
        void onPollRun(run.run_id);
      }
    }, 4000);

    return () => {
      cancelled = true;
      unsubscribe();
      window.clearInterval(syncTimer);
      if (pollTimer !== null) window.clearInterval(pollTimer);
    };
  }, [run.run_id, run.status, onPollRun]);

  const activeStageIdx = useMemo(() => {
    if (run.status === "completed") return 4;
    let idx = stageIndexFromStatus(run.status);
    for (const ev of liveEvents) {
      const evIdx = stageIndexFromEvent(ev);
      if (evIdx !== null && evIdx > idx) idx = evIdx;
    }
    return idx;
  }, [run.status, liveEvents]);

  const triageMs = run.triage?.triage_ms ?? run.triage_ms;
  const durationMs = run.telemetry?.duration_ms ?? run.duration_ms;
  const rewindMs = run.telemetry?.rewind_ms ?? run.rewind_ms;
  const isFailed = run.status === "failed" || run.status === "timed_out";

  return (
    <section className="rounded-xl border border-[#252c3d] bg-[#121620] overflow-hidden">
      <div className="px-4 py-3 border-b border-[#1f2636] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Activity className="w-4 h-4 text-[#10b981]" aria-hidden="true" />
          <h2 className="text-[12px] font-semibold uppercase tracking-[0.08em] text-[#cbd5e1]">
            3-Stage Forensic Pipeline
          </h2>
          {!isTerminalStatus(run.status) && (
            <span className="inline-flex items-center gap-1 rounded-full border border-[rgba(56,189,248,0.3)] bg-[rgba(56,189,248,0.1)] px-2 py-0.5 text-[10px] font-mono text-[#38bdf8]">
              <Radio className="w-2.5 h-2.5 animate-pulse" />
              {streamMode === "sse" ? "SSE LIVE" : "POLLING"}
            </span>
          )}
        </div>

        {/* Per-stage latency pills */}
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-[#94a3b8] tabular-nums">
          <span className="inline-flex items-center gap-1 rounded border border-[#1f2636] bg-[#0b0e14] px-2 py-0.5">
            <Clock3 className="w-3 h-3 text-[#64748b]" />
            <span>triage:</span>
            <span className="text-[#f1f5f9]">{formatMs(triageMs)}</span>
          </span>
          <span className="inline-flex items-center gap-1 rounded border border-[#1f2636] bg-[#0b0e14] px-2 py-0.5">
            <span>detonate:</span>
            <span className="text-[#f1f5f9]">{formatMs(durationMs)}</span>
          </span>
          <span className="inline-flex items-center gap-1 rounded border border-[#1f2636] bg-[#0b0e14] px-2 py-0.5">
            <span>rewind:</span>
            <span className="text-[#10b981]">{formatMs(rewindMs)}</span>
          </span>
        </div>
      </div>

      {/* 4-Step Progress Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#1f2636]">
        {STAGES.map((stage, index) => {
          const isDone = run.status === "completed" || index < activeStageIdx;
          const isCurrent = !isTerminalStatus(run.status) && index === activeStageIdx;
          const isErrored = isFailed && index === activeStageIdx;

          return (
            <div key={stage.id} className="p-3.5 flex items-start gap-2.5">
              <div className="mt-0.5 shrink-0">
                {isErrored ? (
                  <XCircle className="w-4 h-4 text-[#f87171]" />
                ) : isDone ? (
                  <CheckCircle2 className="w-4 h-4 text-[#10b981]" />
                ) : isCurrent ? (
                  <Loader2 className="w-4 h-4 text-[#38bdf8] animate-spin" />
                ) : (
                  <Circle className="w-4 h-4 text-[#334155]" />
                )}
              </div>
              <div className="min-w-0">
                <div className="text-[10px] font-mono uppercase tracking-[0.06em] text-[#64748b]">
                  {stage.code}
                </div>
                <div
                  className={`text-[12px] font-semibold leading-snug ${
                    isErrored
                      ? "text-[#f87171]"
                      : isDone || isCurrent
                        ? "text-[#f1f5f9]"
                        : "text-[#64748b]"
                  }`}
                >
                  {stage.label}
                </div>
                <div className="text-[11px] text-[#64748b] mt-0.5">{stage.subtitle}</div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Live Event Feed (collapsible/scrollable compact forensic stream) */}
      {liveEvents.length > 0 && (
        <div className="border-t border-[#1f2636] bg-[#0b0e14] px-4 py-2.5 max-h-36 overflow-y-auto space-y-1">
          {liveEvents.slice(-8).map((ev, i) => {
            const isUrgent = ev.severity === "CRITICAL" || ev.severity === "HIGH";
            return (
              <div
                key={`${ev.seq}-${ev.ts}-${i}`}
                className="flex items-baseline gap-2 text-[11px] font-mono leading-relaxed"
              >
                <span className="text-[#475569] shrink-0">
                  {ev.ts.includes("T") ? ev.ts.slice(11, 19) : ev.ts}
                </span>
                <span className="text-[#64748b] uppercase shrink-0">[{ev.stage}]</span>
                {isUrgent && (
                  <ShieldAlert className="w-3 h-3 text-[#f87171] shrink-0 self-center" />
                )}
                <span className={isUrgent ? "text-[#fecaca]" : "text-[#cbd5e1]"}>
                  {ev.message}
                </span>
                {typeof ev.duration_ms === "number" && (
                  <span className="ml-auto text-[#64748b] shrink-0">
                    {formatMs(ev.duration_ms)}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
