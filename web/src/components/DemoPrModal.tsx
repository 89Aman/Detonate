import { useEffect, useRef, useState } from "react";
import { Play, X } from "lucide-react";
import type { AnalyzeRunRequest, DemoFixtureName } from "../lib/api";

interface DemoPrModalProps {
  open: boolean;
  submitting: boolean;
  activeFixture: DemoFixtureName | null;
  error: string | null;
  onClose: () => void;
  onRunFixture: (fixture: DemoFixtureName) => Promise<void>;
  onSubmitCustomDiff: (payload: AnalyzeRunRequest) => Promise<void>;
}

const FIXTURES: {
  id: DemoFixtureName;
  label: string;
  description: string;
  verdictHint: "Blocked" | "Needs a look" | "Safe";
  dotColor: string;
}[] = [
  {
    id: "supply_chain_exfil",
    label: "Secret Exfiltration Hook",
    description: "Post-install script reads an environment secret and sends it to an unknown server.",
    verdictHint: "Blocked",
    dotColor: "var(--status-block)",
  },
  {
    id: "prompt_injection",
    label: "Hidden Review Override",
    description: "PR description contains hidden instructions trying to force an approval.",
    verdictHint: "Blocked",
    dotColor: "var(--status-block)",
  },
  {
    id: "broken_ai_pr",
    label: "Broken Auth Logic",
    description: "AI-generated change introduces a failing edge case in authentication.",
    verdictHint: "Needs a look",
    dotColor: "var(--status-warn)",
  },
  {
    id: "benign_pr",
    label: "Clean Docs Update",
    description: "Safe documentation and copy update with no security or logic issues.",
    verdictHint: "Safe",
    dotColor: "var(--status-safe)",
  },
];

export function DemoPrModal({
  open,
  submitting,
  activeFixture,
  error,
  onClose,
  onRunFixture,
  onSubmitCustomDiff,
}: DemoPrModalProps) {
  const [mode, setMode] = useState<"fixtures" | "custom">("fixtures");
  const [repo, setRepo] = useState("acme/web-app");
  const [prTitle, setPrTitle] = useState("Test pull request check");
  const [diff, setDiff] = useState(
    `diff --git a/app.py b/app.py\nindex 1111111..2222222 100644\n--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,5 @@\n+import os\n def handler():\n-    return "ok"\n+    return os.environ.get("APP_ENV", "ok")\n`,
  );

  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || "closedBy" in HTMLDialogElement.prototype) return;

    let pressedOutside = false;
    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    const onPointerDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onPointerUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e)) {
        dialog.close();
      }
      pressedOutside = false;
    };
    dialog.addEventListener("pointerdown", onPointerDown);
    dialog.addEventListener("pointerup", onPointerUp);
    return () => {
      dialog.removeEventListener("pointerdown", onPointerDown);
      dialog.removeEventListener("pointerup", onPointerUp);
    };
  }, []);

  const handleCustomSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!diff.trim()) return;
    await onSubmitCustomDiff({
      repo: repo.trim() || "acme/web-app",
      pr_title: prTitle.trim() || "Custom PR Check",
      diff,
    });
  };

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: "any" } as Record<string, string>)}
      aria-labelledby="demo-pr-modal-title"
      onClose={onClose}
      className="m-auto w-[calc(100%-2rem)] max-w-2xl rounded-[var(--radius-md)] border p-0 shadow-2xl"
      style={{
        backgroundColor: "var(--surface-base)",
        borderColor: "var(--border-strong)",
        color: "var(--ink-primary)",
      }}
    >
      <div>
        <div
          className="flex items-center justify-between border-b px-5 py-4"
          style={{ borderColor: "var(--border-hairline)" }}
        >
          <div>
            <h2
              id="demo-pr-modal-title"
              className="text-base font-semibold"
              style={{ color: "var(--ink-primary)" }}
            >
              Test a Demo PR
            </h2>
            <p className="text-xs" style={{ color: "var(--ink-secondary)" }}>
              Run a built-in scenario or paste a git diff to see the verdict.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-[var(--radius-sm)] hover:bg-[var(--surface-hover)]"
            style={{ color: "var(--ink-secondary)" }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div
          className="flex gap-2 border-b px-5 py-2.5"
          style={{ borderColor: "var(--border-hairline)" }}
        >
          <button
            type="button"
            onClick={() => setMode("fixtures")}
            className={`min-h-[44px] rounded-[var(--radius-sm)] px-3 text-sm font-medium ${
              mode === "fixtures" ? "bg-[var(--surface-hover)]" : ""
            }`}
            style={{
              color: mode === "fixtures" ? "var(--ink-primary)" : "var(--ink-secondary)",
            }}
          >
            Demo Scenarios
          </button>
          <button
            type="button"
            onClick={() => setMode("custom")}
            className={`min-h-[44px] rounded-[var(--radius-sm)] px-3 text-sm font-medium ${
              mode === "custom" ? "bg-[var(--surface-hover)]" : ""
            }`}
            style={{
              color: mode === "custom" ? "var(--ink-primary)" : "var(--ink-secondary)",
            }}
          >
            Custom Diff
          </button>
        </div>

        <div className="p-5">
          {error && (
            <div
              className="mb-4 rounded-[var(--radius-sm)] border px-3.5 py-2.5 text-sm"
              style={{
                borderColor: "rgba(239, 68, 68, 0.35)",
                backgroundColor: "rgba(239, 68, 68, 0.1)",
                color: "var(--status-block)",
              }}
            >
              {error}
            </div>
          )}

          {mode === "fixtures" ? (
            <div className="divide-y" style={{ borderColor: "var(--border-hairline)" }}>
              {FIXTURES.map((item) => {
                const isRunning = submitting && activeFixture === item.id;
                return (
                  <div
                    key={item.id}
                    className="flex flex-col justify-between gap-3 py-3 first:pt-0 last:pb-0 sm:flex-row sm:items-center"
                    style={{ borderColor: "var(--border-hairline)" }}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ backgroundColor: item.dotColor }}
                        />
                        <span
                          className="text-sm font-medium"
                          style={{ color: "var(--ink-primary)" }}
                        >
                          {item.label}
                        </span>
                        <span
                          className="text-xs"
                          style={{ color: "var(--ink-muted)" }}
                        >
                          ({item.verdictHint})
                        </span>
                      </div>
                      <p className="mt-0.5 text-xs" style={{ color: "var(--ink-secondary)" }}>
                        {item.description}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={submitting}
                      onClick={() => void onRunFixture(item.id)}
                      className="inline-flex min-h-[44px] shrink-0 items-center justify-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)] disabled:opacity-50"
                      style={{
                        backgroundColor: "var(--surface-canvas)",
                        borderColor: "var(--border-hairline)",
                        color: "var(--ink-primary)",
                      }}
                    >
                      <Play className="h-3.5 w-3.5" />
                      {isRunning ? "Running..." : "Run Check"}
                    </button>
                  </div>
                );
              })}
            </div>
          ) : (
            <form onSubmit={(e) => void handleCustomSubmit(e)} className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="custom-repo"
                    className="mb-1 block text-xs font-medium"
                    style={{ color: "var(--ink-secondary)" }}
                  >
                    Repository
                  </label>
                  <input
                    id="custom-repo"
                    type="text"
                    value={repo}
                    onChange={(e) => setRepo(e.target.value)}
                    className="h-11 w-full rounded-[var(--radius-sm)] border px-3 text-sm"
                    style={{
                      backgroundColor: "var(--surface-canvas)",
                      borderColor: "var(--border-hairline)",
                      color: "var(--ink-primary)",
                    }}
                  />
                </div>
                <div>
                  <label
                    htmlFor="custom-title"
                    className="mb-1 block text-xs font-medium"
                    style={{ color: "var(--ink-secondary)" }}
                  >
                    Pull Request Title
                  </label>
                  <input
                    id="custom-title"
                    type="text"
                    value={prTitle}
                    onChange={(e) => setPrTitle(e.target.value)}
                    className="h-11 w-full rounded-[var(--radius-sm)] border px-3 text-sm"
                    style={{
                      backgroundColor: "var(--surface-canvas)",
                      borderColor: "var(--border-hairline)",
                      color: "var(--ink-primary)",
                    }}
                  />
                </div>
              </div>
              <div>
                <label
                  htmlFor="custom-diff"
                  className="mb-1 block text-xs font-medium"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  Unified Diff
                </label>
                <textarea
                  id="custom-diff"
                  rows={7}
                  value={diff}
                  onChange={(e) => setDiff(e.target.value)}
                  className="w-full rounded-[var(--radius-sm)] border p-3 font-mono text-xs"
                  style={{
                    backgroundColor: "var(--surface-canvas)",
                    borderColor: "var(--border-hairline)",
                    color: "var(--ink-primary)",
                  }}
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="min-h-[44px] rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)]"
                  style={{
                    borderColor: "var(--border-hairline)",
                    color: "var(--ink-secondary)",
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting || !diff.trim()}
                  className="min-h-[44px] rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90 disabled:opacity-50"
                  style={{
                    backgroundColor: "var(--action-bg)",
                    color: "var(--action-ink)",
                  }}
                >
                  {submitting ? "Checking..." : "Check Pull Request"}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </dialog>
  );
}
