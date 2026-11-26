import { useEffect, useState } from "react";
import { CheckCircle2, ExternalLink, Send, Trash2 } from "lucide-react";
import type { DetonationDetail } from "../types";

interface Props {
  run: DetonationDetail;
  onApprove: (action: "post_comment" | "discard", markdown: string) => Promise<void>;
}

export function ApprovalPanel({ run, onApprove }: Props) {
  const [markdown, setMarkdown] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setMarkdown(run.verdict_detail?.draft_github_comment_md ?? "");
    setError("");
  }, [run.id, run.verdict_detail?.draft_github_comment_md]);

  if (run.state === "published" && run.approval?.github_comment_url) {
    return (
      <section className="rounded-xl border border-emerald-500/40 bg-emerald-950/20 p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-sm text-emerald-200">
          <CheckCircle2 className="w-5 h-5 text-emerald-400" />
          <span>Forensic audit comment published via GitHub Connector.</span>
        </div>
        <a
          href={run.approval.github_comment_url}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/20 border border-emerald-500/40 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/30"
        >
          <span>View Comment on GitHub</span>
          <ExternalLink className="w-3.5 h-3.5" />
        </a>
      </section>
    );
  }

  if (run.state === "discarded") {
    return (
      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs text-slate-400">
        Run discarded by owner. Zero writes were sent to GitHub.
      </section>
    );
  }

  if (run.state !== "awaiting_decision") {
    return null;
  }

  const handleAction = async (action: "post_comment" | "discard") => {
    setBusy(true);
    setError("");
    try {
      await onApprove(action, markdown);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="rounded-xl border border-cyan-500/30 bg-slate-900/80 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-cyan-300">
          Human-in-the-Loop GitHub Publication Gate
        </h3>
        <span className="text-[11px] font-mono text-slate-400">
          Bound to SHA {run.head_sha?.slice(0, 10)} · Zero writes until clicked
        </span>
      </div>

      <textarea
        rows={6}
        value={markdown}
        onChange={(e) => setMarkdown(e.target.value)}
        aria-label="Draft GitHub PR Comment Markdown"
        className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono text-slate-200 focus:outline-none focus:ring-2 focus:ring-cyan-500"
      />

      {error && (
        <div role="alert" className="text-xs text-rose-300 bg-rose-950/60 border border-rose-500/30 rounded-lg px-3 py-2">
          {error}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-end gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={() => handleAction("discard")}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 px-3 py-2 text-xs font-medium text-slate-300 transition focus:outline-none focus:ring-2 focus:ring-slate-500"
        >
          <Trash2 className="w-3.5 h-3.5" />
          <span>Discard</span>
        </button>
        <button
          type="button"
          disabled={busy || !markdown.trim()}
          onClick={() => handleAction("post_comment")}
          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-slate-950 transition focus:outline-none focus:ring-2 focus:ring-cyan-300"
        >
          <Send className="w-3.5 h-3.5" />
          <span>{busy ? "Publishing..." : "Approve & Post Forensic Comment"}</span>
        </button>
      </div>
    </section>
  );
}
