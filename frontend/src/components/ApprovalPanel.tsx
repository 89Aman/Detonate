import { useEffect, useState } from "react";
import { CheckCircle2, ExternalLink, Pencil, Send, X } from "lucide-react";
import type { DetonationDetail } from "../types";
import { safeHttpsUrl } from "./uiHelpers";

interface Props {
  run: DetonationDetail;
  onApprove: (action: "post_comment" | "discard", markdown: string) => Promise<void>;
}

export function ApprovalPanel({ run, onApprove }: Props) {
  const [markdown, setMarkdown] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setMarkdown(run.verdict_detail?.draft_github_comment_md ?? "");
    setEditing(false);
    setError("");
  }, [run.id, run.head_sha, run.verdict_detail?.draft_github_comment_md]);

  if (run.state === "published") {
    const commentUrl = safeHttpsUrl(run.approval?.github_comment_url);
    return (
      <div className="border-t border-[#252c3d] px-5 py-4 sm:px-6 flex flex-wrap items-center justify-between gap-3 bg-[rgba(16,185,129,0.05)]">
        <div className="flex items-center gap-2 text-[13px] font-medium text-[#A7F3D0]">
          <CheckCircle2 className="w-4 h-4 text-[#10b981] shrink-0" aria-hidden="true" strokeWidth={1.5} />
          <span>Review comment posted to GitHub</span>
        </div>
        {commentUrl && (
          <a
            href={commentUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg border border-[rgba(52,211,153,0.24)] bg-[rgba(16,185,129,0.08)] hover:bg-[rgba(16,185,129,0.14)] px-3 py-1.5 text-[13px] font-medium text-[#A7F3D0] transition-colors"
          >
            <span>View on GitHub</span>
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
          </a>
        )}
      </div>
    );
  }

  if (run.state === "discarded") {
    return (
      <div className="border-t border-[#252c3d] px-5 py-3.5 sm:px-6 text-[13px] text-[#94a3b8]">
        Dismissed — no comment posted to GitHub.
      </div>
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
      setError(
        err instanceof Error
          ? err.message
          : "Could not complete action. Check GitHub connector health and try again.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="border-t border-[#252c3d] px-5 py-3.5 sm:px-6 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy || !run.head_sha || !markdown.trim()}
            onClick={() => void handleAction("post_comment")}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#10b981] hover:bg-[#34d399] disabled:opacity-45 disabled:cursor-not-allowed px-3.5 py-2 text-[13px] font-medium text-[#0b0e14] transition-colors"
          >
            <Send className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
            <span>{busy ? "Posting…" : "Post review comment"}</span>
          </button>

          <button
            type="button"
            disabled={busy}
            aria-expanded={editing}
            onClick={() => setEditing((prev) => !prev)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#252c3d] hover:border-[#323B4B] bg-[#0b0e14] hover:bg-[#181d2a] px-3 py-2 text-[13px] font-medium text-[#f1f5f9] transition-colors"
          >
            {editing ? (
              <X className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
            ) : (
              <Pencil className="w-3.5 h-3.5" aria-hidden="true" strokeWidth={1.5} />
            )}
            <span>{editing ? "Hide editor" : "Edit comment"}</span>
          </button>

          <button
            type="button"
            disabled={busy}
            onClick={() => void handleAction("discard")}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-[13px] font-medium text-[#94a3b8] hover:text-[#f1f5f9] hover:bg-[#181d2a] transition-colors"
          >
            <span>Dismiss</span>
          </button>
        </div>

        <span className="text-[12px] text-[#94a3b8]">
          Nothing posts to GitHub until you approve.
        </span>
      </div>

      {editing && (
        <div className="space-y-2 pt-1">
          <div className="flex items-center justify-between gap-2 text-[12px] text-[#94a3b8]">
            <label htmlFor="draft-github-comment" className="font-medium text-[#A8B3C2]">
              Edit GitHub Comment
            </label>
            <span className="font-mono tabular-nums">
              Bound to commit {run.head_sha?.slice(0, 7) ?? "pending"}
            </span>
          </div>
          <textarea
            autoFocus id="draft-github-comment"
            rows={7}
            value={markdown}
            onChange={(e) => setMarkdown(e.target.value)}
            className="w-full rounded-lg border border-[#252c3d] hover:border-[#323B4B] focus:border-[#10b981] focus:outline-none bg-[#0b0e14] p-3 text-[12px] font-mono text-[#f1f5f9] leading-relaxed transition-colors"
          />
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-[rgba(248,113,113,0.28)] bg-[rgba(239,68,68,0.09)] px-3 py-2 text-[12px] text-[#FECACA]"
        >
          {error}
        </div>
      )}
    </div>
  );
}
