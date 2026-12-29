import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Bug,
  CheckCircle2,
  FileCode2,
  Flame,
  GitCommitHorizontal,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import {
  formatMs,
  formatRelativeTime,
  type AnalyzeRunRequest,
  type DemoFixtureName,
  type RunSummary,
  type VerdictDecision,
} from "../lib/api";

interface Props {
  runs: RunSummary[];
  selectedRunId: string | null;
  loadingRuns: boolean;
  submitting: boolean;
  activeFixture: DemoFixtureName | null;
  onSelectRun: (runId: string) => void;
  onRefreshRuns: () => void;
  onReplayFixture: (fixture: DemoFixtureName) => Promise<void>;
  onSubmitAnalyze: (payload: AnalyzeRunRequest) => Promise<void>;
}

const DEMO_FIXTURES: {
  id: DemoFixtureName;
  label: string;
  subtitle: string;
  expected: VerdictDecision;
  icon: typeof Flame;
}[] = [
  {
    id: "supply_chain_exfil",
    label: "Supply-Chain Exfil",
    subtitle: "Canary theft + HTTPS sinkhole",
    expected: "BLOCK",
    icon: Flame,
  },
  {
    id: "prompt_injection",
    label: "Prompt Injection",
    subtitle: "Override attempt in PR diff",
    expected: "WARN",
    icon: AlertTriangle,
  },
  {
    id: "broken_ai_pr",
    label: "Broken AI PR",
    subtitle: "Logic defect + test failure",
    expected: "WARN",
    icon: Bug,
  },
  {
    id: "benign_pr",
    label: "Benign PR",
    subtitle: "Clean patch + passing tests",
    expected: "PASS",
    icon: CheckCircle2,
  },
];

function verdictPillClass(verdict?: VerdictDecision, status?: string): string {
  if (verdict === "BLOCK") {
    return "bg-[rgba(239,68,68,0.12)] text-[#f87171] border-[rgba(248,113,113,0.34)]";
  }
  if (verdict === "WARN") {
    return "bg-[rgba(245,158,11,0.12)] text-[#fbbf24] border-[rgba(251,191,36,0.34)]";
  }
  if (verdict === "PASS") {
    return "bg-[rgba(16,185,129,0.12)] text-[#10b981] border-[rgba(16,185,129,0.34)]";
  }
  if (status === "failed" || status === "timed_out") {
    return "bg-[rgba(239,68,68,0.12)] text-[#f87171] border-[rgba(248,113,113,0.34)]";
  }
  return "bg-[rgba(56,189,248,0.1)] text-[#38bdf8] border-[rgba(56,189,248,0.3)]";
}

function verdictBadgeText(run: RunSummary): string {
  if (run.verdict) return run.verdict;
  if (run.status === "timed_out") return "TIMEOUT";
  if (run.status === "failed") return "FAILED";
  return run.status.replace("_", " ").toUpperCase();
}

export function RunLauncher({
  runs,
  selectedRunId,
  loadingRuns,
  submitting,
  activeFixture,
  onSelectRun,
  onRefreshRuns,
  onReplayFixture,
  onSubmitAnalyze,
}: Props) {
  const [composerOpen, setComposerOpen] = useState(false);
  const [repo, setRepo] = useState("acme/payment-service");
  const [prTitle, setPrTitle] = useState("");
  const [prUrl, setPrUrl] = useState("");
  const [diff, setDiff] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    const trimmedDiff = diff.trim();
    const trimmedUrl = prUrl.trim();
    if (!trimmedDiff && !trimmedUrl) {
      setFormError("Provide a unified PR diff or a GitHub PR URL.");
      return;
    }

    try {
      await onSubmitAnalyze({
        repo: repo.trim() || "local/pr-submission",
        pr_title: prTitle.trim() || "Manual PR Forensic Submission",
        pr_url: trimmedUrl || undefined,
        diff: trimmedDiff,
      });
      setComposerOpen(false);
      setPrTitle("");
      setPrUrl("");
      setDiff("");
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "Failed to start analysis.");
    }
  }

  return (
    <aside className="flex flex-col border-b lg:border-b-0 lg:border-r border-[#1f2636] bg-[#0f131b] lg:w-[340px] xl:w-[370px] shrink-0 lg:h-[calc(100vh-56px)] lg:sticky lg:top-[56px]">
      {/* Red-Team Demo Replay Strip */}
      <div className="p-4 border-b border-[#1f2636] space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94a3b8]">
            <Terminal className="w-3.5 h-3.5 text-[#10b981]" aria-hidden="true" />
            <span>Red-Team Fixtures</span>
          </div>
          <button
            type="button"
            onClick={() => setComposerOpen((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#252c3d] bg-[#121620] hover:bg-[#181d2a] hover:border-[#334155] px-2.5 py-1 text-[11px] font-medium text-[#f1f5f9]"
          >
            {composerOpen ? (
              <>
                <X className="w-3 h-3" aria-hidden="true" />
                <span>Close</span>
              </>
            ) : (
              <>
                <FileCode2 className="w-3 h-3 text-[#10b981]" aria-hidden="true" />
                <span>Submit PR</span>
              </>
            )}
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2">
          {DEMO_FIXTURES.map((fixture) => {
            const Icon = fixture.icon;
            const isRunningThis = activeFixture === fixture.id;
            return (
              <button
                key={fixture.id}
                type="button"
                disabled={submitting}
                onClick={() => void onReplayFixture(fixture.id)}
                className="group text-left rounded-lg border border-[#252c3d] bg-[#121620] hover:bg-[#181d2a] hover:border-[#334155] disabled:opacity-50 p-2.5 space-y-1"
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[#f1f5f9] truncate">
                    {isRunningThis ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-[#38bdf8] shrink-0" />
                    ) : (
                      <Icon className="w-3.5 h-3.5 text-[#94a3b8] group-hover:text-[#f1f5f9] shrink-0" />
                    )}
                    <span className="truncate">{fixture.label}</span>
                  </span>
                </div>
                <div className="flex items-center justify-between gap-1">
                  <span className="text-[10px] text-[#64748b] truncate">
                    {fixture.subtitle}
                  </span>
                  <span
                    className={`shrink-0 rounded px-1 py-0.5 font-mono text-[9px] font-semibold border ${verdictPillClass(
                      fixture.expected,
                    )}`}
                  >
                    {fixture.expected}
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Manual PR Diff / URL Composer */}
        {composerOpen && (
          <form
            onSubmit={(e) => void handleSubmit(e)}
            className="rounded-lg border border-[#252c3d] bg-[#0b0e14] p-3 space-y-2.5"
          >
            <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[#cbd5e1]">
              Manual PR / Patch Detonation
            </div>
            <div className="space-y-2">
              <input
                type="text"
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
                placeholder="owner/repo"
                aria-label="Repository"
                className="w-full rounded-md border border-[#252c3d] bg-[#121620] px-2.5 py-1.5 text-[12px] font-mono text-[#f1f5f9] placeholder:text-[#64748b]"
              />
              <input
                type="text"
                value={prTitle}
                onChange={(e) => setPrTitle(e.target.value)}
                placeholder="PR title (optional)"
                aria-label="PR title"
                className="w-full rounded-md border border-[#252c3d] bg-[#121620] px-2.5 py-1.5 text-[12px] text-[#f1f5f9] placeholder:text-[#64748b]"
              />
              <input
                type="url"
                value={prUrl}
                onChange={(e) => setPrUrl(e.target.value)}
                placeholder="https://github.com/owner/repo/pull/42 (optional)"
                aria-label="PR URL"
                className="w-full rounded-md border border-[#252c3d] bg-[#121620] px-2.5 py-1.5 text-[12px] font-mono text-[#f1f5f9] placeholder:text-[#64748b]"
              />
              <textarea
                rows={5}
                value={diff}
                onChange={(e) => setDiff(e.target.value)}
                placeholder={"diff --git a/app.py b/app.py\n@@ -1,3 +1,5 @@\n+import os"}
                aria-label="Unified diff"
                className="w-full rounded-md border border-[#252c3d] bg-[#121620] px-2.5 py-1.5 text-[11px] font-mono text-[#f1f5f9] placeholder:text-[#64748b] resize-y"
              />
            </div>
            {formError && (
              <div className="text-[11px] text-[#f87171]">{formError}</div>
            )}
            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-1.5 rounded-md bg-[#f1f5f9] hover:bg-white disabled:opacity-50 px-3 py-1.5 text-[12px] font-semibold text-[#0b0e14]"
            >
              {submitting ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              <span>Launch Forensic Run</span>
            </button>
          </form>
        )}
      </div>

      {/* Run History List */}
      <div className="px-4 py-2.5 border-b border-[#1f2636] flex items-center justify-between">
        <span className="text-[11px] font-semibold uppercase tracking-[0.08em] text-[#94a3b8]">
          Forensic Runs ({runs.length})
        </span>
        <button
          type="button"
          onClick={onRefreshRuns}
          disabled={loadingRuns}
          title="Refresh runs"
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-[#181d2a]"
        >
          <RefreshCw className={`w-3 h-3 ${loadingRuns ? "animate-spin" : ""}`} />
          <span>Sync</span>
        </button>
      </div>

      <div className="flex-1 overflow-y-auto divide-y divide-[#1a2030]">
        {runs.length === 0 ? (
          <div className="p-6 text-center space-y-2">
            <ShieldCheck className="w-7 h-7 text-[#334155] mx-auto" />
            <p className="text-[12px] text-[#94a3b8]">No forensic runs recorded yet.</p>
            <p className="text-[11px] text-[#64748b]">
              Trigger a red-team fixture above or submit a PR diff to start.
            </p>
          </div>
        ) : (
          runs.map((run) => {
            const isSelected = run.run_id === selectedRunId;
            return (
              <button
                key={run.run_id}
                type="button"
                onClick={() => onSelectRun(run.run_id)}
                className={`w-full text-left px-4 py-3 transition-colors ${
                  isSelected
                    ? "bg-[#181d2a] border-l-2 border-l-[#10b981]"
                    : "hover:bg-[#141925] border-l-2 border-l-transparent"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-[12px] font-medium text-[#f1f5f9] truncate">
                      {run.pr_title}
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[#64748b] font-mono truncate">
                      <span className="truncate">{run.repo}</span>
                      {run.pr_number > 0 && <span>#{run.pr_number}</span>}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold border ${verdictPillClass(
                      run.verdict,
                      run.status,
                    )}`}
                  >
                    {run.policy_locked && (
                      <ShieldAlert className="w-2.5 h-2.5" aria-label="Policy locked" />
                    )}
                    {verdictBadgeText(run)}
                  </span>
                </div>

                <div className="mt-2 flex items-center justify-between gap-2 text-[10px] font-mono text-[#64748b] tabular-nums">
                  <span className="inline-flex items-center gap-1">
                    <GitCommitHorizontal className="w-3 h-3" />
                    {run.head_sha.slice(0, 7)}
                  </span>
                  <div className="flex items-center gap-2">
                    {typeof run.duration_ms === "number" && run.duration_ms > 0 && (
                      <span>{formatMs(run.duration_ms)}</span>
                    )}
                    <span>{formatRelativeTime(run.created_at)}</span>
                  </div>
                </div>
              </button>
            );
          })
        )}
      </div>
    </aside>
  );
}
