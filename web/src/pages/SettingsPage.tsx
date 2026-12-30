import { useCallback, useEffect, useRef, useState } from "react";
import { Check, KeyRound, Plus, Shield } from "lucide-react";
import { usePageMeta } from "../lib/seo";
import {
  createInstallation,
  detectProviderFromKey,
  detectVaultKey,
  listInstallations,
  listRepositories,
  listVaultKeys,
  toFriendlyError,
  updateRepositoryPolicy,
  upsertVaultKey,
  type ByokProvider,
  type InstallationItem,
  type RepositoryItem,
  type VaultKeyItem,
} from "../lib/api";

const PROVIDERS: { id: ByokProvider; label: string; defaultModel: string }[] = [
  { id: "openrouter", label: "OpenRouter", defaultModel: "anthropic/claude-3.5-sonnet" },
  { id: "grok", label: "xAI Grok", defaultModel: "grok-2-latest" },
  { id: "groq", label: "Groq", defaultModel: "llama-3.3-70b-versatile" },
  { id: "gemini", label: "Google Gemini", defaultModel: "gemini-2.5-flash" },
  { id: "openai", label: "OpenAI", defaultModel: "gpt-4o-mini" },
  { id: "anthropic", label: "Anthropic", defaultModel: "claude-3-5-sonnet-latest" },
];

export function SettingsPage() {
  const [installations, setInstallations] = useState<InstallationItem[]>([]);
  const [selectedInstallId, setSelectedInstallId] = useState<string>("");
  const [repos, setRepos] = useState<RepositoryItem[]>([]);
  const [vaultKeys, setVaultKeys] = useState<VaultKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Add installation form
  const [installLogin, setInstallLogin] = useState("");
  const [addingInstall, setAddingInstall] = useState(false);

  // BYOK Vault form
  const [provider, setProvider] = useState<ByokProvider>("gemini");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [defaultModelInput, setDefaultModelInput] = useState("gemini-2.5-flash");
  const [availableModels, setAvailableModels] = useState<string[]>([]);
  const [detectingKey, setDetectingKey] = useState(false);
  const [detectedBadge, setDetectedBadge] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState(false);
  const [keySavedMsg, setKeySavedMsg] = useState<string | null>(null);
  const detectSeqRef = useRef(0);

  // Egress allowlist draft map
  const [allowlistDrafts, setAllowlistDrafts] = useState<Record<string, string>>({});

  usePageMeta({
    title: "Settings — Detonate",
    description: "Manage repository policies and encrypted BYOK LLM API keys.",
    noindex: true,
  });

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [insts, repoList] = await Promise.all([listInstallations(), listRepositories()]);
      setInstallations(insts);
      setRepos(repoList);

      const drafts: Record<string, string> = {};
      for (const r of repoList) {
        drafts[r.id] = r.egress_allowlist.join(", ");
      }
      setAllowlistDrafts(drafts);

      const activeId = insts[0]?.id || "";
      setSelectedInstallId((prev) => prev || activeId);

      if (activeId) {
        const keys = await listVaultKeys(activeId);
        setVaultKeys(keys);
      }
    } catch (err) {
      setError(toFriendlyError(err, "Could not load your settings. Please try again."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSelectInstallation = async (installId: string) => {
    setSelectedInstallId(installId);
    if (!installId) return;
    try {
      const keys = await listVaultKeys(installId);
      setVaultKeys(keys);
    } catch {
      setVaultKeys([]);
    }
  };

  const handleCreateInstallation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!installLogin.trim()) return;
    setAddingInstall(true);
    setError(null);
    try {
      const created = await createInstallation({
        github_install_id: Math.floor(100000 + Math.random() * 900000),
        account_login: installLogin.trim(),
        account_type: "User",
      });
      setInstallations((prev) => [created, ...prev]);
      setSelectedInstallId(created.id);
      setInstallLogin("");
    } catch (err) {
      setError(toFriendlyError(err, "Could not connect that account. Please try again."));
    } finally {
      setAddingInstall(false);
    }
  };

  const handleToggleRepo = async (
    repo: RepositoryItem,
    patch: { is_enabled?: boolean; strict_mode?: boolean; egress_allowlist?: string[] },
  ) => {
    // Optimistic update
    const prevRepos = repos;
    setRepos((list) => list.map((r) => (r.id === repo.id ? { ...r, ...patch } : r)));
    try {
      const updated = await updateRepositoryPolicy(repo.id, patch);
      setRepos((list) => list.map((r) => (r.id === repo.id ? updated : r)));
    } catch (err) {
      setRepos(prevRepos);
      setError(toFriendlyError(err, "Could not update repository settings. Please try again."));
    }
  };

  const handleSaveAllowlist = async (repo: RepositoryItem) => {
    const raw = allowlistDrafts[repo.id] ?? "";
    const domains = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    await handleToggleRepo(repo, { egress_allowlist: domains });
  };

  const handleApiKeyChange = (rawValue: string) => {
    setApiKeyInput(rawValue);
    setKeySavedMsg(null);
    const trimmed = rawValue.trim();
    if (!trimmed) {
      detectSeqRef.current += 1;
      setDetectingKey(false);
      setDetectedBadge(null);
      setAvailableModels([]);
      return;
    }

    const prefixProvider = detectProviderFromKey(trimmed);
    if (prefixProvider) {
      setProvider(prefixProvider);
      const found = PROVIDERS.find((p) => p.id === prefixProvider);
      if (found) {
        setDefaultModelInput(found.defaultModel);
      }
      setDetectedBadge(`Detected ${found?.label ?? prefixProvider}`);
    } else {
      setDetectedBadge(null);
    }
  };

  useEffect(() => {
    const trimmed = apiKeyInput.trim();
    if (trimmed.length < 16) {
      setDetectingKey(false);
      return;
    }

    const reqId = ++detectSeqRef.current;
    const hint = detectProviderFromKey(trimmed) ?? undefined;
    const timer = window.setTimeout(() => {
      setDetectingKey(true);
      void detectVaultKey(trimmed, hint)
        .then((res) => {
          if (detectSeqRef.current !== reqId) return;
          if (res.provider) {
            setProvider(res.provider);
            const found = PROVIDERS.find((p) => p.id === res.provider);
            if (res.available_models.length > 0) {
              setAvailableModels(res.available_models);
            }
            if (res.recommended_model) {
              setDefaultModelInput(res.recommended_model);
            } else if (found) {
              setDefaultModelInput(found.defaultModel);
            }
            setDetectedBadge(
              res.valid
                ? `Detected ${found?.label ?? res.provider} · Verified`
                : `Detected ${found?.label ?? res.provider}`,
            );
          }
        })
        .catch(() => {
          // Silently fall back to instant client-side prefix detection
        })
        .finally(() => {
          if (detectSeqRef.current === reqId) {
            setDetectingKey(false);
          }
        });
    }, 450);

    return () => window.clearTimeout(timer);
  }, [apiKeyInput]);

  const handleSaveKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedInstallId || !apiKeyInput.trim()) return;
    setSavingKey(true);
    setKeySavedMsg(null);
    setError(null);
    try {
      const saved = await upsertVaultKey(selectedInstallId, {
        provider,
        api_key: apiKeyInput.trim(),
        default_model: defaultModelInput.trim() || undefined,
        verify: true,
      });
      setVaultKeys((prev) => {
        const filtered = prev.filter((k) => k.provider !== saved.provider);
        return [...filtered, saved];
      });
      setApiKeyInput("");
      setDetectedBadge(null);
      setAvailableModels([]);
      setKeySavedMsg(`Saved ${saved.provider} key ending in ${saved.key_last4}.`);
    } catch (err) {
      setError(toFriendlyError(err, "Could not save your key. Please check it and try again."));
    } finally {
      setSavingKey(false);
    }
  };

  return (
    <main className="mx-auto max-w-5xl space-y-10 px-4 py-8 sm:px-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
          Settings
        </h1>
        <p className="mt-1 text-sm" style={{ color: "var(--ink-secondary)" }}>
          Manage which repositories are checked automatically and your AI provider keys.
        </p>
      </div>

      {error && (
        <div
          className="rounded-[var(--radius-md)] border px-4 py-3 text-sm"
          style={{
            backgroundColor: "rgba(239, 68, 68, 0.08)",
            borderColor: "rgba(239, 68, 68, 0.3)",
            color: "var(--ink-primary)",
          }}
        >
          {error}
        </div>
      )}

      {/* Section 1: Repositories */}
      <section>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4" style={{ color: "var(--ink-secondary)" }} />
            <h2 className="text-base font-semibold" style={{ color: "var(--ink-primary)" }}>
              Repositories
            </h2>
          </div>

          <form onSubmit={(e) => void handleCreateInstallation(e)} className="flex items-center gap-2">
            <input
              type="text"
              value={installLogin}
              onChange={(e) => setInstallLogin(e.target.value)}
              placeholder="GitHub username or org"
              aria-label="GitHub username or organization"
              className="h-11 rounded-[var(--radius-sm)] border px-3 text-sm"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            />
            <button
              type="submit"
              disabled={addingInstall || !installLogin.trim()}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3.5 text-sm font-medium hover:bg-[var(--surface-hover)] disabled:opacity-50"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            >
              <Plus className="h-4 w-4" />
              Connect Account
            </button>
          </form>
        </div>

        <div
          className="mt-4 overflow-hidden rounded-[var(--radius-md)] border"
          style={{
            backgroundColor: "var(--surface-base)",
            borderColor: "var(--border-hairline)",
          }}
        >
          {loading ? (
            <div className="skeleton-pulse space-y-2 p-4">
              <div className="h-12 rounded" style={{ backgroundColor: "var(--surface-hover)" }} />
              <div className="h-12 rounded" style={{ backgroundColor: "var(--surface-hover)" }} />
            </div>
          ) : repos.length === 0 ? (
            <div className="px-5 py-8 text-center text-sm" style={{ color: "var(--ink-secondary)" }}>
              No repositories connected yet. Connect a GitHub account above or install the GitHub App
              to manage repository policies.
            </div>
          ) : (
            <ul className="divide-y" style={{ borderColor: "var(--border-hairline)" }}>
              {repos.map((repo) => (
                <li
                  key={repo.id}
                  className="space-y-3 p-4 sm:p-5"
                  style={{ borderColor: "var(--border-hairline)" }}
                >
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div>
                      <div className="text-sm font-semibold" style={{ color: "var(--ink-primary)" }}>
                        {repo.full_name}
                      </div>
                      <div className="text-xs" style={{ color: "var(--ink-secondary)" }}>
                        {repo.strict_mode
                          ? "Strict mode: Always runs sandbox check on every PR"
                          : "Standard mode: Fast check for docs, full sandbox check for code"}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          void handleToggleRepo(repo, { strict_mode: !repo.strict_mode })
                        }
                        className="min-h-[44px] rounded-[var(--radius-sm)] border px-3 text-xs font-medium hover:bg-[var(--surface-hover)]"
                        style={{
                          backgroundColor: "var(--surface-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: "var(--ink-primary)",
                        }}
                      >
                        Mode: {repo.strict_mode ? "Strict" : "Standard"}
                      </button>

                      <button
                        type="button"
                        role="switch"
                        aria-checked={repo.is_enabled}
                        onClick={() =>
                          void handleToggleRepo(repo, { is_enabled: !repo.is_enabled })
                        }
                        className="min-h-[44px] rounded-[var(--radius-sm)] border px-3.5 text-xs font-semibold"
                        style={{
                          backgroundColor: repo.is_enabled
                            ? "var(--action-bg)"
                            : "var(--surface-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: repo.is_enabled ? "var(--action-ink)" : "var(--ink-secondary)",
                        }}
                      >
                        {repo.is_enabled ? "Auto-check On" : "Auto-check Off"}
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                    <label
                      htmlFor={`allowlist-${repo.id}`}
                      className="shrink-0 text-xs"
                      style={{ color: "var(--ink-muted)" }}
                    >
                      Allowed outbound domains:
                    </label>
                    <div className="flex flex-1 gap-2">
                      <input
                        id={`allowlist-${repo.id}`}
                        type="text"
                        value={allowlistDrafts[repo.id] ?? ""}
                        onChange={(e) =>
                          setAllowlistDrafts((prev) => ({ ...prev, [repo.id]: e.target.value }))
                        }
                        placeholder="pypi.org, registry.npmjs.org"
                        className="h-11 flex-1 rounded-[var(--radius-sm)] border px-3 font-mono text-xs"
                        style={{
                          backgroundColor: "var(--surface-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: "var(--ink-primary)",
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => void handleSaveAllowlist(repo)}
                        className="min-h-[44px] rounded-[var(--radius-sm)] border px-3 text-xs font-medium hover:bg-[var(--surface-hover)]"
                        style={{
                          backgroundColor: "var(--surface-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: "var(--ink-primary)",
                        }}
                      >
                        Save
                      </button>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      {/* Section 2: API Keys (Write-only BYOK) */}
      <section>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4" style={{ color: "var(--ink-secondary)" }} />
            <h2 className="text-base font-semibold" style={{ color: "var(--ink-primary)" }}>
              API Keys
            </h2>
          </div>

          {installations.length > 0 && (
            <select
              aria-label="Select installation"
              value={selectedInstallId}
              onChange={(e) => void handleSelectInstallation(e.target.value)}
              className="h-11 rounded-[var(--radius-sm)] border px-3 text-sm"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            >
              {installations.map((inst) => (
                <option key={inst.id} value={inst.id}>
                  {inst.account_login}
                </option>
              ))}
            </select>
          )}
        </div>

        <p className="mt-1 text-xs" style={{ color: "var(--ink-secondary)" }}>
          Your keys are encrypted and never shown again after saving (only the last 4 characters are
          visible).
        </p>

        <div
          className="mt-4 rounded-[var(--radius-md)] border p-5"
          style={{
            backgroundColor: "var(--surface-base)",
            borderColor: "var(--border-hairline)",
          }}
        >
          {vaultKeys.length > 0 && (
            <div className="mb-5 divide-y border-b pb-4" style={{ borderColor: "var(--border-hairline)" }}>
              {vaultKeys.map((k) => (
                <div
                  key={k.provider}
                  className="flex items-center justify-between py-2.5 text-sm"
                  style={{ borderColor: "var(--border-hairline)" }}
                >
                  <div className="flex items-center gap-3">
                    <span className="font-medium capitalize" style={{ color: "var(--ink-primary)" }}>
                      {k.provider}
                    </span>
                    <span className="tabular text-xs" style={{ color: "var(--ink-secondary)" }}>
                      ••••{k.key_last4}
                    </span>
                    {k.default_model && (
                      <span className="font-mono text-xs" style={{ color: "var(--ink-muted)" }}>
                        {k.default_model}
                      </span>
                    )}
                  </div>
                  <span
                    className="text-xs font-medium"
                    style={{ color: k.is_valid ? "var(--status-safe)" : "var(--status-warn)" }}
                  >
                    {k.is_valid ? "Verified" : "Unverified"}
                  </span>
                </div>
              ))}
            </div>
          )}

          <form onSubmit={(e) => void handleSaveKey(e)} className="grid gap-3 sm:grid-cols-4">
            <div>
              <label
                htmlFor="byok-provider"
                className="mb-1 block text-xs font-medium"
                style={{ color: "var(--ink-secondary)" }}
              >
                Provider
              </label>
              <select
                id="byok-provider"
                value={provider}
                onChange={(e) => {
                  const next = e.target.value as ByokProvider;
                  setProvider(next);
                  const found = PROVIDERS.find((p) => p.id === next);
                  if (found) setDefaultModelInput(found.defaultModel);
                }}
                className="h-11 w-full rounded-[var(--radius-sm)] border px-3 text-sm"
                style={{
                  backgroundColor: "var(--surface-canvas)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-primary)",
                }}
              >
                {PROVIDERS.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="byok-key"
                className="mb-1 block text-xs font-medium"
                style={{ color: "var(--ink-secondary)" }}
              >
                API Key
              </label>
              <input
                id="byok-key"
                type="password"
                value={apiKeyInput}
                onChange={(e) => handleApiKeyChange(e.target.value)}
                placeholder="Paste any API key (auto-detects)..."
                autoComplete="off"
                className="h-11 w-full rounded-[var(--radius-sm)] border px-3 font-mono text-xs"
                style={{
                  backgroundColor: "var(--surface-canvas)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-primary)",
                }}
              />
              {(detectingKey || detectedBadge) && (
                <p className="mt-1 text-[11px]" style={{ color: "var(--ink-secondary)" }}>
                  {detectingKey ? "Detecting provider & models..." : detectedBadge}
                </p>
              )}
            </div>

            <div>
              <label
                htmlFor="byok-model"
                className="mb-1 block text-xs font-medium"
                style={{ color: "var(--ink-secondary)" }}
              >
                Model{availableModels.length > 0 ? ` (${availableModels.length} available)` : ""}
              </label>
              <input
                id="byok-model"
                type="text"
                list="byok-model-options"
                value={defaultModelInput}
                onChange={(e) => setDefaultModelInput(e.target.value)}
                className="h-11 w-full rounded-[var(--radius-sm)] border px-3 font-mono text-xs"
                style={{
                  backgroundColor: "var(--surface-canvas)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-primary)",
                }}
              />
              <datalist id="byok-model-options">
                {availableModels.map((modelId) => (
                  <option key={modelId} value={modelId} />
                ))}
              </datalist>
            </div>

            <div className="flex items-end">
              <button
                type="submit"
                disabled={savingKey || !selectedInstallId || !apiKeyInput.trim()}
                className="min-h-[44px] w-full rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90 disabled:opacity-50"
                style={{
                  backgroundColor: "var(--action-bg)",
                  color: "var(--action-ink)",
                }}
              >
                {savingKey ? "Saving..." : "Save & Verify"}
              </button>
            </div>
          </form>

          {!selectedInstallId && (
            <p className="mt-3 text-xs" style={{ color: "var(--ink-muted)" }}>
              Connect a GitHub account in the Repositories section above to save an API key.
            </p>
          )}

          {keySavedMsg && (
            <p
              className="mt-3 inline-flex items-center gap-1.5 text-xs font-medium"
              style={{ color: "var(--status-safe)" }}
            >
              <Check className="h-3.5 w-3.5" />
              {keySavedMsg}
            </p>
          )}
        </div>
      </section>
    </main>
  );
}
