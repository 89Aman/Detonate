import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { DemoPrModal } from "./components/DemoPrModal";
import { ErrorBoundary } from "./components/ErrorBoundary";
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
import { ErrorPage } from "./pages/ErrorPage";
import { LandingPage } from "./pages/LandingPage";
import { LegalPage } from "./pages/LegalPage";
import { LoginPage } from "./pages/LoginPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { PullRequestsPage } from "./pages/PullRequestsPage";
import { RunVerdictPage } from "./pages/RunVerdictPage";
import { SettingsPage } from "./pages/SettingsPage";

function RequireAuth({
  user,
  authReady,
  children,
}: {
  user: AuthUser | null;
  authReady: boolean;
  children: ReactNode;
}) {
  const location = useLocation();
  if (!authReady) {
    return null;
  }
  if (!user) {
    const next = encodeURIComponent(`${location.pathname}${location.search}`);
    return <Navigate to={`/login?next=${next}`} replace />;
  }
  return <>{children}</>;
}

export function App() {
  const navigate = useNavigate();
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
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
      setAuthReady(true);
    });
  }, []);

  const fetchRunsRest = useCallback(async () => {
    try {
      const items = await listRuns();
      setRuns(items);
      setRunsError(null);
    } catch (err) {
      setRunsError(
        toFriendlyError(err, "Could not load pull requests. Check your connection and try again."),
      );
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  useEffect(() => {
    if (!authReady) return;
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
  }, [authReady, user, fetchRunsRest]);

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
    <ErrorBoundary>
      <div
        className="flex min-h-screen flex-col"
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

        <div className="flex-1 pb-12">
          <Routes>
          <Route path="/" element={<LandingPage user={user} />} />
          <Route path="/login" element={<LoginPage user={user} />} />
          <Route
            path="/onboarding"
            element={
              <RequireAuth user={user} authReady={authReady}>
                <OnboardingPage />
              </RequireAuth>
            }
          />
          <Route
            path="/app"
            element={
              <RequireAuth user={user} authReady={authReady}>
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
              </RequireAuth>
            }
          />
          <Route
            path="/runs/:id"
            element={
              <RequireAuth user={user} authReady={authReady}>
                <RunVerdictPage />
              </RequireAuth>
            }
          />
          <Route
            path="/settings"
            element={
              <RequireAuth user={user} authReady={authReady}>
                <SettingsPage />
              </RequireAuth>
            }
          />
          <Route path="/privacy" element={<LegalPage kind="privacy" />} />
          <Route path="/terms" element={<LegalPage kind="terms" />} />
          <Route path="/acceptable-use" element={<LegalPage kind="acceptable-use" />} />
          <Route path="/security" element={<LegalPage kind="security" />} />
          <Route path="/error" element={<ErrorPage />} />
          <Route path="*" element={<NotFoundPage />} />
          </Routes>
        </div>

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
    </ErrorBoundary>
  );
}
