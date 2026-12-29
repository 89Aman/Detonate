import { useCallback, useEffect, useState } from "react";
import { Route, Routes, useNavigate } from "react-router-dom";
import { DemoPrModal } from "./components/DemoPrModal";
import { Footer } from "./components/Footer";
import { Navbar } from "./components/Navbar";
import {
  analyzeRun,
  listRuns,
  normalizeRunSummary,
  replayDemoFixture,
  toFriendlyError,
  type AnalyzeRunRequest,
  type DemoFixtureName,
  type RunSummary,
} from "./lib/api";
import { onAuthChange, subscribeToPrRuns, type AuthUser } from "./lib/firebase";
import { LegalPage } from "./pages/LegalPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { PullRequestsPage } from "./pages/PullRequestsPage";
import { RunVerdictPage } from "./pages/RunVerdictPage";
import { SettingsPage } from "./pages/SettingsPage";

export function App() {
  const navigate = useNavigate();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [loadingRuns, setLoadingRuns] = useState(true);
  const [runsError, setRunsError] = useState<string | null>(null);

  const [demoModalOpen, setDemoModalOpen] = useState(false);
  const [submittingDemo, setSubmittingDemo] = useState(false);
  const [activeFixture, setActiveFixture] = useState<DemoFixtureName | null>(null);
  const [demoError, setDemoError] = useState<string | null>(null);

  useEffect(() => {
    return onAuthChange((nextUser) => {
      setUser(nextUser);
    });
  }, []);

  const fetchRunsRest = useCallback(async () => {
    try {
      const items = await listRuns();
      setRuns(items);
      setRunsError(null);
    } catch (err) {
      setRunsError(toFriendlyError(err, "Could not load pull requests. Check your connection and try again."));
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  useEffect(() => {
    setLoadingRuns(true);
    const uid = user && !user.isDemo ? user.uid : null;
    return subscribeToPrRuns(uid, {
      onDocs: (docs) => {
        setRuns(docs.map(normalizeRunSummary));
        setRunsError(null);
        setLoadingRuns(false);
      },
      onFallback: fetchRunsRest,
    });
  }, [user, fetchRunsRest]);

  const handleRunFixture = useCallback(
    async (fixture: DemoFixtureName) => {
      setSubmittingDemo(true);
      setActiveFixture(fixture);
      setDemoError(null);
      try {
        const created = await replayDemoFixture(fixture);
        setRuns((prev) => {
          const rest = prev.filter((r) => r.run_id !== created.run_id);
          return [created, ...rest];
        });
        setDemoModalOpen(false);
        navigate(`/runs/${encodeURIComponent(created.run_id)}`);
      } catch (err) {
        setDemoError(toFriendlyError(err, "Could not run the demo check. Please try again."));
      } finally {
        setSubmittingDemo(false);
        setActiveFixture(null);
      }
    },
    [navigate],
  );

  const handleSubmitCustomDiff = useCallback(
    async (payload: AnalyzeRunRequest) => {
      setSubmittingDemo(true);
      setActiveFixture(null);
      setDemoError(null);
      try {
        const created = await analyzeRun(payload);
        setRuns((prev) => {
          const rest = prev.filter((r) => r.run_id !== created.run_id);
          return [created, ...rest];
        });
        setDemoModalOpen(false);
        navigate(`/runs/${encodeURIComponent(created.run_id)}`);
      } catch (err) {
        setDemoError(toFriendlyError(err, "Could not check this pull request. Please try again."));
      } finally {
        setSubmittingDemo(false);
      }
    },
    [navigate],
  );

  return (
    <div
      className="min-h-screen"
      style={{
        backgroundColor: "var(--surface-canvas)",
        color: "var(--ink-primary)",
      }}
    >
      <Navbar
        user={user}
        onOpenDemoModal={() => {
          setDemoError(null);
          setDemoModalOpen(true);
        }}
      />

      <Routes>
        <Route
          path="/"
          element={
            <PullRequestsPage
              runs={runs}
              loading={loadingRuns}
              error={runsError}
              onRetry={() => {
                setLoadingRuns(true);
                void fetchRunsRest();
              }}
              onOpenDemoModal={() => {
                setDemoError(null);
                setDemoModalOpen(true);
              }}
            />
          }
        />
        <Route path="/runs/:id" element={<RunVerdictPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/privacy" element={<LegalPage kind="privacy" />} />
        <Route path="/terms" element={<LegalPage kind="terms" />} />
        <Route path="/acceptable-use" element={<LegalPage kind="acceptable-use" />} />
        <Route path="/security" element={<LegalPage kind="security" />} />
        <Route path="*" element={<NotFoundPage />} />
      </Routes>

      <Footer />

      <DemoPrModal
        open={demoModalOpen}
        submitting={submittingDemo}
        activeFixture={activeFixture}
        error={demoError}
        onClose={() => setDemoModalOpen(false)}
        onRunFixture={handleRunFixture}
        onSubmitCustomDiff={handleSubmitCustomDiff}
      />
    </div>
  );
}
