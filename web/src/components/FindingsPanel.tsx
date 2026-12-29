import { useMemo, useState } from "react";
import {
  CheckCircle2,
  Code2,
  Filter,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type {
  EvidenceTag,
  ForensicFinding,
  SeverityLevel,
} from "../lib/api";

interface Props {
  findings: ForensicFinding[];
}

type TagFilter = "ALL" | EvidenceTag;

const TAG_FILTERS: { id: TagFilter; label: string }[] = [
  { id: "ALL", label: "ALL" },
  { id: "STATIC", label: "[STATIC]" },
  { id: "RUNTIME", label: "[RUNTIME]" },
  { id: "CORRELATED", label: "[CORRELATED]" },
];

function severityBadgeClass(sev: SeverityLevel): string {
  switch (sev) {
    case "CRITICAL":
      return "bg-[rgba(239,68,68,0.16)] text-[#fca5a5] border-[rgba(248,113,113,0.42)]";
    case "HIGH":
      return "bg-[rgba(239,68,68,0.12)] text-[#f87171] border-[rgba(248,113,113,0.3)]";
    case "MEDIUM":
      return "bg-[rgba(245,158,11,0.12)] text-[#fbbf24] border-[rgba(251,191,36,0.3)]";
    case "LOW":
      return "bg-[rgba(56,189,248,0.1)] text-[#7dd3fc] border-[rgba(56,189,248,0.28)]";
    default:
      return "bg-[#181d2a] text-[#94a3b8] border-[#252c3d]";
  }
}

function tagBadgeClass(tag: EvidenceTag): string {
  switch (tag) {
    case "CORRELATED":
      return "bg-[rgba(168,85,247,0.14)] text-[#d8b4fe] border-[rgba(192,132,252,0.34)]";
    case "RUNTIME":
      return "bg-[rgba(239,68,68,0.12)] text-[#fca5a5] border-[rgba(248,113,113,0.3)]";
    default:
      return "bg-[rgba(56,189,248,0.1)] text-[#7dd3fc] border-[rgba(56,189,248,0.28)]";
  }
}

export function FindingsPanel({ findings }: Props) {
  const [selectedTag, setSelectedTag] = useState<TagFilter>("ALL");

  const counts = useMemo(() => {
    const map: Record<TagFilter, number> = {
      ALL: findings.length,
      STATIC: 0,
      RUNTIME: 0,
      CORRELATED: 0,
    };
    for (const f of findings) {
      map[f.tag] += 1;
    }
    return map;
  }, [findings]);

  const filtered = useMemo(() => {
    if (selectedTag === "ALL") return findings;
    return findings.filter((f) => f.tag === selectedTag);
  }, [findings, selectedTag]);

  return (
    <div className="space-y-4">
      {/* Tag Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1.5 text-[11px] font-mono uppercase tracking-[0.06em] text-[#94a3b8]">
          <Filter className="w-3.5 h-3.5 text-[#64748b]" aria-hidden="true" />
          <span>Evidence Provenance Filter</span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5" role="tablist">
          {TAG_FILTERS.map((item) => {
            const active = selectedTag === item.id;
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setSelectedTag(item.id)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] font-medium ${
                  active
                    ? "border-[#10b981] bg-[rgba(16,185,129,0.12)] text-[#f1f5f9]"
                    : "border-[#252c3d] bg-[#0f131b] text-[#94a3b8] hover:text-[#f1f5f9] hover:border-[#334155]"
                }`}
              >
                <span>{item.label}</span>
                <span className="rounded bg-[#0b0e14] px-1 text-[10px] text-[#cbd5e1] tabular-nums">
                  {counts[item.id]}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Findings List */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-[#252c3d] bg-[#0f131b] p-8 text-center space-y-2">
          <CheckCircle2 className="w-7 h-7 text-[#10b981] mx-auto" />
          <div className="text-[13px] font-medium text-[#f1f5f9]">
            {findings.length === 0
              ? "No security or correctness findings reported."
              : `No [${selectedTag}] findings in this run.`}
          </div>
          <p className="text-[12px] text-[#64748b]">
            Style and formatting nitpicks are suppressed by policy.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((finding) => (
            <article
              key={finding.id}
              className="rounded-xl border border-[#252c3d] bg-[#121620] p-4 space-y-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase ${severityBadgeClass(
                      finding.severity,
                    )}`}
                  >
                    {finding.severity}
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${tagBadgeClass(
                      finding.tag,
                    )}`}
                  >
                    [{finding.tag}]
                  </span>
                  {finding.category && (
                    <span className="rounded border border-[#252c3d] bg-[#0b0e14] px-1.5 py-0.5 font-mono text-[10px] text-[#94a3b8]">
                      {finding.category}
                    </span>
                  )}
                </div>

                {/* Exact file:line or telemetry citation */}
                <span className="inline-flex items-center gap-1.5 rounded border border-[#252c3d] bg-[#0b0e14] px-2 py-0.5 font-mono text-[11px] text-[#cbd5e1] max-w-full break-all">
                  <Code2 className="w-3 h-3 text-[#10b981] shrink-0" />
                  <span>{finding.citation}</span>
                </span>
              </div>

              <div className="space-y-1.5">
                <h3 className="flex items-start gap-2 text-[14px] font-semibold text-[#f1f5f9]">
                  {(finding.severity === "CRITICAL" || finding.severity === "HIGH") && (
                    <ShieldAlert className="w-4 h-4 text-[#f87171] shrink-0 mt-0.5" />
                  )}
                  <span>{finding.title}</span>
                </h3>
                {finding.description && (
                  <p className="text-[13px] leading-relaxed text-[#cbd5e1]">
                    {finding.description}
                  </p>
                )}
              </div>

              {finding.remediation && (
                <div className="rounded-lg border border-[#1f2636] bg-[#0b0e14] px-3 py-2.5 flex items-start gap-2">
                  <Wrench className="w-3.5 h-3.5 text-[#10b981] shrink-0 mt-0.5" />
                  <div className="text-[12px] leading-relaxed text-[#cbd5e1]">
                    <span className="font-mono text-[10px] uppercase tracking-[0.06em] text-[#10b981] mr-2">
                      Remediation
                    </span>
                    {finding.remediation}
                  </div>
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
