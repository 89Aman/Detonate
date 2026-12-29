import { useEffect, useState } from "react";
import { AlertCircle, ArrowRight, Github } from "lucide-react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  friendlyAuthError,
  isFirebaseConfigured,
  isSafeRedirectPath,
  signInWithGithub,
  signInWithGoogle,
  type AuthUser,
} from "../lib/firebase";
import { usePageMeta } from "../lib/seo";

interface LoginPageProps {
  user: AuthUser | null;
}

export function LoginPage({ user }: LoginPageProps) {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const nextPath = isSafeRedirectPath(params.get("next"));

  const [signingIn, setSigningIn] = useState(false);
  const [error, setError] = useState<string | null>(null);

  usePageMeta({
    title: "Sign In — Detonate",
    description: "Sign in with GitHub or Google to open the Detonate dashboard.",
    noindex: true,
  });

  useEffect(() => {
    if (user && !user.isDemo) {
      navigate(nextPath, { replace: true });
    }
  }, [user, nextPath, navigate]);

  const handleGithub = async () => {
    setSigningIn(true);
    setError(null);
    try {
      const signedIn = await signInWithGithub();
      if (signedIn) {
        navigate(nextPath, { replace: true });
      }
    } catch (err) {
      setError(friendlyAuthError(err));
    } finally {
      setSigningIn(false);
    }
  };

  const handleGoogle = async () => {
    setSigningIn(true);
    setError(null);
    try {
      const signedIn = await signInWithGoogle();
      if (signedIn) {
        navigate(nextPath, { replace: true });
      }
    } catch (err) {
      setError(friendlyAuthError(err));
    } finally {
      setSigningIn(false);
    }
  };

  return (
    <main className="mx-auto flex max-w-md flex-col justify-center px-4 py-16 sm:px-6">
      <div
        className="rounded-[var(--radius-md)] border p-6 sm:p-8"
        style={{
          backgroundColor: "var(--surface-base)",
          borderColor: "var(--border-hairline)",
        }}
      >
        <div className="flex items-center gap-3">
          <img
            src="/logo.png"
            alt="Detonate"
            width={32}
            height={32}
            decoding="async"
            className="h-8 w-8 rounded-[var(--radius-sm)] border object-cover"
            style={{ borderColor: "var(--border-hairline)" }}
          />
          <h1 className="text-xl font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
            Sign in to Detonate
          </h1>
        </div>

        <p className="mt-2 text-sm" style={{ color: "var(--ink-secondary)" }}>
          Connect your account to review pull requests, install the GitHub App, and manage
          repository checks.
        </p>

        {error && (
          <div
            className="mt-4 flex items-start gap-2.5 rounded-[var(--radius-sm)] border px-3.5 py-2.5 text-sm"
            style={{
              backgroundColor: "rgba(239, 68, 68, 0.08)",
              borderColor: "rgba(239, 68, 68, 0.3)",
              color: "var(--ink-primary)",
            }}
          >
            <AlertCircle
              className="mt-0.5 h-4 w-4 shrink-0"
              style={{ color: "var(--status-block)" }}
            />
            <span>{error}</span>
          </div>
        )}

        <div className="mt-6 space-y-3">
          {isFirebaseConfigured ? (
            <>
              <button
                type="button"
                disabled={signingIn}
                onClick={() => void handleGithub()}
                className="flex min-h-[44px] w-full items-center justify-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90 disabled:opacity-60"
                style={{
                  backgroundColor: "var(--action-bg)",
                  color: "var(--action-ink)",
                }}
              >
                <Github className="h-4 w-4" />
                {signingIn ? "Signing in..." : "Continue with GitHub"}
              </button>
              <button
                type="button"
                disabled={signingIn}
                onClick={() => void handleGoogle()}
                className="flex min-h-[44px] w-full items-center justify-center gap-2 rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)] disabled:opacity-60"
                style={{
                  backgroundColor: "var(--surface-canvas)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-primary)",
                }}
              >
                Continue with Google
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => navigate(nextPath, { replace: true })}
              className="flex min-h-[44px] w-full items-center justify-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
              style={{
                backgroundColor: "var(--action-bg)",
                color: "var(--action-ink)",
              }}
            >
              Open Live Demo App
              <ArrowRight className="h-4 w-4" />
            </button>
          )}
        </div>

        <p className="mt-6 text-xs" style={{ color: "var(--ink-muted)" }}>
          By continuing, you agree to our{" "}
          <Link to="/terms" className="underline underline-offset-4">
            Terms
          </Link>{" "}
          and{" "}
          <Link to="/privacy" className="underline underline-offset-4">
            Privacy Policy
          </Link>
          .
        </p>
      </div>
    </main>
  );
}
