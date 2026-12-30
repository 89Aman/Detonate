import { useState } from "react";
import { AlertCircle, ArrowRight, CheckCircle2, ExternalLink, Github } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { createInstallation, toFriendlyError } from "../lib/api";
import { usePageMeta } from "../lib/seo";

const GITHUB_APP_SLUG =
  (import.meta.env.VITE_GITHUB_APP_SLUG as string | undefined)?.trim() || "detonatepilot";

export function OnboardingPage() {
  const navigate = useNavigate();
  const [accountLogin, setAccountLogin] = useState("");
  const [saving, setSaving] = useState(false);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);

  usePageMeta({
    title: "Connect GitHub — Detonate",
    description: "Install Detonate on your GitHub repositories.",
    noindex: true,
  });

  const installUrl = `https://github.com/apps/${encodeURIComponent(GITHUB_APP_SLUG)}/installations/new`;

  const handleConnectAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accountLogin.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await createInstallation({
        github_install_id: Math.floor(100000 + Math.random() * 900000),
        account_login: accountLogin.trim(),
        account_type: "User",
      });
      setConnected(true);
      setAccountLogin("");
    } catch (err) {
      setError(toFriendlyError(err, "Could not connect that GitHub account. Please try again."));
    } finally {
      setSaving(false);
    }
  };

  return (
    <main className="mx-auto max-w-2xl px-4 py-12 sm:px-6">
      <h1 className="text-2xl font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
        Connect your repositories
      </h1>
      <p className="mt-2 text-sm" style={{ color: "var(--ink-secondary)" }}>
        Install the Detonate GitHub App on the repositories you want checked automatically, then
        continue to your pull request dashboard.
      </p>

      <div
        className="mt-6 space-y-6 rounded-[var(--radius-md)] border p-6"
        style={{
          backgroundColor: "var(--surface-base)",
          borderColor: "var(--border-hairline)",
        }}
      >
        <div>
          <h2 className="text-base font-medium" style={{ color: "var(--ink-primary)" }}>
            Step 1: Install on GitHub
          </h2>
          <p className="mt-1 text-sm" style={{ color: "var(--ink-secondary)" }}>
            Choose which repositories Detonate can check when pull requests open or update.
          </p>
          <a
            href={installUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="mt-4 inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
            style={{
              backgroundColor: "var(--action-bg)",
              color: "var(--action-ink)",
            }}
          >
            <Github className="h-4 w-4" />
            Install Detonate on GitHub
            <ExternalLink className="h-3.5 w-3.5" />
          </a>
        </div>

        <div className="border-t pt-6" style={{ borderColor: "var(--border-hairline)" }}>
          <h2 className="text-base font-medium" style={{ color: "var(--ink-primary)" }}>
            Step 2: Link your GitHub username or organization
          </h2>
          <form onSubmit={(e) => void handleConnectAccount(e)} className="mt-3 flex flex-wrap gap-2">
            <input
              type="text"
              value={accountLogin}
              onChange={(e) => setAccountLogin(e.target.value)}
              placeholder="e.g. octocat or acme-org"
              aria-label="GitHub username or organization"
              className="h-11 min-w-[220px] flex-1 rounded-[var(--radius-sm)] border px-3 text-sm"
              style={{
                backgroundColor: "var(--surface-canvas)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            />
            <button
              type="submit"
              disabled={saving || !accountLogin.trim()}
              className="min-h-[44px] rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)] disabled:opacity-50"
              style={{
                backgroundColor: "var(--surface-canvas)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            >
              {saving ? "Connecting..." : "Link Account"}
            </button>
          </form>

          {error && (
            <div
              className="mt-3 flex items-center gap-2 rounded-[var(--radius-sm)] border px-3 py-2 text-sm"
              style={{
                backgroundColor: "rgba(239, 68, 68, 0.08)",
                borderColor: "rgba(239, 68, 68, 0.3)",
                color: "var(--ink-primary)",
              }}
            >
              <AlertCircle className="h-4 w-4 shrink-0" style={{ color: "var(--status-block)" }} />
              <span>{error}</span>
            </div>
          )}

          {connected && (
            <div
              className="mt-3 flex items-center gap-2 text-sm"
              style={{ color: "var(--status-safe)" }}
            >
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>Account linked. You can also add AI keys in Settings anytime.</span>
            </div>
          )}
        </div>

        <div
          className="flex flex-wrap items-center justify-between gap-3 border-t pt-5"
          style={{ borderColor: "var(--border-hairline)" }}
        >
          <Link
            to="/settings"
            className="text-sm underline underline-offset-4"
            style={{ color: "var(--ink-secondary)" }}
          >
            Configure Settings
          </Link>
          <button
            type="button"
            onClick={() => navigate("/app")}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
            style={{
              backgroundColor: "var(--action-bg)",
              color: "var(--action-ink)",
            }}
          >
            Continue to Pull Requests
            <ArrowRight className="h-4 w-4" />
          </button>
        </div>
      </div>
    </main>
  );
}
