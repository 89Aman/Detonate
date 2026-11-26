import { useCallback, useEffect, useRef, useState } from "react";
import { Shield } from "lucide-react";
import { api, ApiError, subscribeEvents } from "./lib/api";
import type {
  DetonationDetail,
  DetonationEventRecord,
  DetonationSummary,
  HealthStatus,
  InboxItem,
} from "./types";
import { ApprovalPanel } from "./components/ApprovalPanel";
import { ForensicTabs } from "./components/ForensicTabs";
import { InboxAndLauncher } from "./components/InboxAndLauncher";
import { LiveTimeline } from "./components/LiveTimeline";
import { OwnerLogin } from "./components/OwnerLogin";
import { SecurityBanner } from "./components/SecurityBanner";

export default function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [inbox, setInbox] = useState<InboxItem[]>([]);
  const [recentRuns, setRecentRuns] = useState<DetonationSummary[]>([]);
  const [activeRun, setActiveRun] = useState<DetonationDetail | null>(null);
  const [events, setEvents] = useState<DetonationEventRecord[]>([]);
  const [launching, setLaunching] = useState(false);
  const unsubRef = useRef<(() => void) | null>(null);

  const loadRun = useCallback(async (id: string) => {
    const detail = await api.getDetonation(id);
    setActiveRun(detail);
    setEvents(detail.events ?? []);
    return detail;
  }, []);

  const refreshDashboard = useCallback(
    async (forceInbox = false) => {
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
      }
    },
    [],
  );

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
          if (!["awaiting_decision", "published", "discarded", "failed", "timed_out"].includes(detail.state)) {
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
      await loadRun(runs[0].id);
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
      await loadRun(created.id);
      attachStream(created.id);
      void refreshDashboard(false);
    } finally {
      setLaunching(false);
    }
  };

  const handleSelectRun = async (id: string) => {
    const detail = await loadRun(id);
    if (!["awaiting_decision", "published", "discarded", "failed", "timed_out"].includes(detail.state)) {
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

  if (authed === null) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090d16] text-slate-400 text-sm">
        Connecting to Detonate Control...
      </div>
    );
  }

  if (!authed) {
    return <OwnerLogin onLogin={handleLogin} />;
  }

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex flex-col">
      <SecurityBanner health={health} onLogout={handleLogout} />

      <main className="flex-1 max-w-7xl w-full mx-auto p-4 lg:p-6 grid lg:grid-cols-[340px_1fr] gap-5 items-start">
        <InboxAndLauncher
          inbox={inbox}
          recentRuns={recentRuns}
          activeId={activeRun?.id ?? null}
          launching={launching}
          onRefreshInbox={() => void refreshDashboard(true)}
          onLaunch={handleLaunch}
          onSelectRun={handleSelectRun}
        />

        <div className="space-y-4 min-w-0">
          {activeRun ? (
            <>
              <LiveTimeline run={activeRun} events={events} />
              <ForensicTabs run={activeRun} />
              <ApprovalPanel run={activeRun} onApprove={handleApprove} />
            </>
          ) : (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-10 text-center space-y-3">
              <Shield className="w-10 h-10 text-cyan-400 mx-auto" />
              <h2 className="text-lg font-semibold text-slate-100">Blast Chamber Ready</h2>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Pick a pull request from your GitHub PR Review Inbox or paste any public Python PR URL on the left to
                detonate inside isolated `chamber-detonate`.
              </p>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
