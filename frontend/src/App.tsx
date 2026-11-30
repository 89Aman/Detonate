import React, { useCallback, useEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import { DetonateLogo } from "./components/DetonateLogo";
import { api, ApiError, subscribeEvents } from "./lib/api";
import type {
  DetonationDetail,
  DetonationEventRecord,
  DetonationSummary,
  HealthStatus,
  InboxItem,
} from "./types";
import { ForensicTabs } from "./components/ForensicTabs";
import { InboxAndLauncher } from "./components/InboxAndLauncher";
import { LiveTimeline } from "./components/LiveTimeline";
import { OwnerLogin } from "./components/OwnerLogin";
import { SecurityBanner } from "./components/SecurityBanner";
import { VerdictHero } from "./components/VerdictHero";
import { isRunActive, type EvidenceTabId } from "./components/uiHelpers";

export default function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [inbox, setInbox] = useState<InboxItem[]>([]);
  const [recentRuns, setRecentRuns] = useState<DetonationSummary[]>([]);
  const [activeRun, setActiveRun] = useState<DetonationDetail | null>(null);
  const [events, setEvents] = useState<DetonationEventRecord[]>([]);
  const [launching, setLaunching] = useState(false);
  const [refreshingInbox, setRefreshingInbox] = useState(false);
  const [activeEvidenceTab, setActiveEvidenceTab] = useState<EvidenceTabId>("findings");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [readyUrl, setReadyUrl] = useState("");
  const [readyError, setReadyError] = useState("");

  const drawerRef = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (!mobileNavOpen) return;
    const drawer = drawerRef.current;
    drawer?.showModal();
    const desktop = window.matchMedia("(min-width: 1024px)");
    const closeOnDesktop = () => {
      if (desktop.matches) setMobileNavOpen(false);
    };
    desktop.addEventListener("change", closeOnDesktop);
    return () => {
      desktop.removeEventListener("change", closeOnDesktop);
      drawer?.close();
    };
  }, [mobileNavOpen]);

  const unsubRef = useRef<(() => void) | null>(null);
  const [evidenceJump, setEvidenceJump] = useState({ sequence: 0, output: false });
  const evidenceSectionRef = useRef<HTMLDivElement | null>(null);

  const loadRun = useCallback(async (id: string) => {
    const detail = await api.getDetonation(id);
    setActiveRun(detail);
    setEvents(detail.events ?? []);
    return detail;
  }, []);

  const refreshDashboard = useCallback(async (forceInbox = false) => {
    if (forceInbox) setRefreshingInbox(true);
    try {
      const [h, runs, inb] = await Promise.all([
        api.getHealth(),
        api.listDetonations(),
        api.getInbox(forceInbox).catch(() => [] as InboxItem[]),
      ]);
      setHealth(h);
      setRecentRuns(runs);
      setInbox(inb);
      return runs;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuthed(false);
      }
      return [];
    } finally {
      if (forceInbox) setRefreshingInbox(false);
    }
  }, []);

  const attachStream = useCallback(
    (id: string) => {
      unsubRef.current?.();
      unsubRef.current = subscribeEvents(
        id,
        (ev) => {
          setEvents((prev) => (prev.some((x) => x.seq === ev.seq) ? prev : [...prev, ev]));
        },
        () => {
          void loadRun(id);
          void refreshDashboard(false);
        },
      );
    },
    [loadRun, refreshDashboard],
  );

  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        await api.checkMe();
        if (!mounted) return;
        setAuthed(true);
        const runs = await refreshDashboard(false);
        const params = new URLSearchParams(window.location.search);
        const initialId = params.get("run") || runs[0]?.id;
        if (initialId) {
          const detail = await loadRun(initialId);
          if (isRunActive(detail.state)) {
            attachStream(initialId);
          }
        }
      } catch {
        if (mounted) setAuthed(false);
      }
    })();
    return () => {
      mounted = false;
      unsubRef.current?.();
    };
  }, [attachStream, loadRun, refreshDashboard]);

  const handleLogin = async (token: string) => {
    await api.login(token);
    setAuthed(true);
    const runs = await refreshDashboard(true);
    if (runs[0]?.id) {
      const detail = await loadRun(runs[0].id);
      if (isRunActive(detail.state)) {
        attachStream(runs[0].id);
      }
    }
  };

  const handleLogout = async () => {
    unsubRef.current?.();
    await api.logout();
    setAuthed(false);
  };

  const handleLaunch = async (url: string, allowFallback: boolean) => {
    setLaunching(true);
    try {
      const created = await api.startDetonation(url, allowFallback);
      setEvents([]);
      setActiveEvidenceTab("findings");
      setMobileNavOpen(false);
      await loadRun(created.id);
      attachStream(created.id);
      void refreshDashboard(false);
    } finally {
      setLaunching(false);
    }
  };

  const handleSelectRun = async (id: string) => {
    setActiveEvidenceTab("findings");
    setMobileNavOpen(false);
    const detail = await loadRun(id);
    if (isRunActive(detail.state)) {
      attachStream(id);
    } else {
      unsubRef.current?.();
    }
  };

  const handleApprove = async (action: "post_comment" | "discard", markdown: string) => {
    if (!activeRun || !activeRun.head_sha) return;
    const idemKey = `ui-${activeRun.id}-${action}-${crypto.randomUUID()}`;
    await api.approveDetonation(
      activeRun.id,
      {
        action,
        expected_head_sha: activeRun.head_sha,
        comment_markdown: action === "post_comment" ? markdown : undefined,
      },
      idemKey,
    );
    await loadRun(activeRun.id);
    void refreshDashboard(false);
  };

  const handleJumpToEvidence = (tab: EvidenceTabId) => {
    setEvidenceJump(prev => ({ sequence: prev.sequence + 1, output: tab === "logs" }));
    setActiveEvidenceTab(tab);
    evidenceSectionRef.current?.scrollIntoView({ block: "nearest" });
  };

  const handleReadySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!readyUrl.trim()) return;
    setReadyError("");
    try {
      await handleLaunch(readyUrl.trim(), false);
      setReadyUrl("");
    } catch (err) {
      setReadyError(
        err instanceof Error ? err.message : "Could not start scan. Check the PR URL and try again.",
      );
    }
  };

  if (authed === null) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#0b0e14] text-[#94a3b8] text-[13px]">
        Loading pull request queue…
      </div>
    );
  }

  if (!authed) {
    return <OwnerLogin onLogin={handleLogin} />;
  }

  const running = activeRun ? isRunActive(activeRun.state) : false;

  return (
    <div className="min-h-screen bg-[#0b0e14] text-[#f1f5f9] flex flex-col">
      <SecurityBanner
        health={health}
        onLogout={handleLogout}
        mobileNavOpen={mobileNavOpen}
        onToggleMobileNav={() => setMobileNavOpen((prev) => !prev)}
      />

      {/* Mobile Rail Drawer (<1024px) */}
      {mobileNavOpen && (
        <dialog
          ref={drawerRef}
          aria-label="Pull request sidebar"
          className="pr-drawer"
          onCancel={() => setMobileNavOpen(false)}
          onClick={(event) => {
            if (event.target === event.currentTarget) setMobileNavOpen(false);
          }}
        >
          <div className="relative z-10 w-[288px] max-w-[85vw] h-full flex flex-col bg-[#0f131b]">
            <div className="h-12 px-3.5 border-b border-[#252c3d] flex items-center justify-between">
              <span className="text-[14px] font-semibold text-[#f1f5f9]">Pull requests</span>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close pull request sidebar"
                className="w-8 h-8 inline-flex items-center justify-center rounded-lg text-[#A8B3C2] hover:text-[#f1f5f9] hover:bg-[#181d2a]"
              >
                <X className="w-4 h-4" aria-hidden="true" strokeWidth={1.5} />
              </button>
            </div>
            <div className="flex-1 min-h-0">
              <InboxAndLauncher
                inbox={inbox}
                recentRuns={recentRuns}
                activeId={activeRun?.id ?? null}
                launching={launching}
                refreshingInbox={refreshingInbox}
                onRefreshInbox={() => void refreshDashboard(true)}
                onLaunch={handleLaunch}
                onSelectRun={handleSelectRun}
              />
            </div>
          </div>
        </dialog>
      )}

      {/* Main Two-Pane Shell */}
      <div className="flex-1 w-full grid lg:grid-cols-[288px_1fr] min-h-[calc(100vh-48px)]">
        <div className="hidden lg:block min-h-0">
          <InboxAndLauncher
            inbox={inbox}
            recentRuns={recentRuns}
            activeId={activeRun?.id ?? null}
            launching={launching}
            refreshingInbox={refreshingInbox}
            onRefreshInbox={() => void refreshDashboard(true)}
            onLaunch={handleLaunch}
            onSelectRun={handleSelectRun}
          />
        </div>

        <main className="workspace min-w-0">
          {!activeRun ? (
            <div className="min-h-[65vh] flex flex-col items-center justify-center text-center px-4">
              <DetonateLogo className="w-9 h-9 text-[#f1f5f9] mb-4" />
              <h1 className="text-[22px] font-semibold tracking-[-0.02em] text-[#f1f5f9] leading-tight">
                Inspect a pull request
              </h1>
              <p className="mt-2 text-[14px] text-[#A8B3C2] leading-[1.55] max-w-[52ch]">
                Runs the PR in an isolated sandbox, checks for data theft or tampering, then rewinds
                the VM.
              </p>

              <form onSubmit={handleReadySubmit} className="mt-6 w-full max-w-lg space-y-2.5">
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="url"
                    value={readyUrl}
                    onChange={(e) => setReadyUrl(e.target.value)}
                    placeholder="https://github.com/owner/repo/pull/123"
                    aria-label="GitHub pull request URL"
                    required
                    className="min-w-0 flex-1 rounded-lg border border-[#252c3d] hover:border-[#323B4B] focus:border-[#10b981] focus:outline-none bg-[#0b0e14] px-3 py-2 text-[13px] font-mono text-[#f1f5f9] transition-colors"
                  />
                  <button
                    type="submit"
                    disabled={launching || !readyUrl.trim()}
                    className="shrink-0 rounded-lg bg-[#f1f5f9] hover:bg-white disabled:opacity-45 disabled:cursor-not-allowed text-[#0b0e14] font-medium px-4 py-2 text-[14px] transition-colors"
                  >
                    {launching ? "Starting…" : "Scan PR"}
                  </button>
                </div>
                {readyError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-[rgba(248,113,113,0.28)] bg-[rgba(239,68,68,0.09)] px-3 py-2 text-[12px] text-[#FECACA] text-left"
                  >
                    {readyError}
                  </div>
                )}
              </form>

              <p className="mt-4 text-[12px] text-[#94a3b8]">
                Or choose a pull request from your inbox.
              </p>
            </div>
          ) : running ? (
            <LiveTimeline run={activeRun} events={events} />
          ) : (
            <div className="space-y-5">
              <VerdictHero
                run={activeRun}
                launching={launching}
                onRerun={() => void handleLaunch(activeRun.target_url, activeRun.allow_pypi_fallback)}
                onSelectEvidenceTab={handleJumpToEvidence}
                onApprove={handleApprove}
              />

              <div ref={evidenceSectionRef}>
                <ForensicTabs key={activeRun.id + evidenceJump.sequence} initialOutput={evidenceJump.output}
                  run={activeRun}
                  events={events}
                  activeTab={activeEvidenceTab}
                  onTabChange={setActiveEvidenceTab}
                />
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
