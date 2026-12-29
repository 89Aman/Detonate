import { useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { ArrowRight, ChevronDown, Github, LogOut, Terminal } from "lucide-react";
import {
  isFirebaseConfigured,
  signInWithGithub,
  signInWithGoogle,
  signOutUser,
  type AuthUser,
} from "../lib/firebase";

interface NavbarProps {
  user: AuthUser | null;
  onOpenDemoModal?: () => void;
}

export function Navbar({ user, onOpenDemoModal }: NavbarProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);
  const [signingIn, setSigningIn] = useState(false);

  const isAppArea =
    location.pathname.startsWith("/app") ||
    location.pathname.startsWith("/runs") ||
    location.pathname.startsWith("/settings") ||
    location.pathname.startsWith("/onboarding");

  const handleGithubSignIn = async () => {
    setSigningIn(true);
    try {
      const signedIn = await signInWithGithub();
      if (signedIn && !isAppArea) {
        navigate("/app");
      }
    } catch {
      navigate("/error?reason=auth");
    } finally {
      setSigningIn(false);
      setMenuOpen(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setSigningIn(true);
    try {
      const signedIn = await signInWithGoogle();
      if (signedIn && !isAppArea) {
        navigate("/app");
      }
    } catch {
      navigate("/error?reason=auth");
    } finally {
      setSigningIn(false);
      setMenuOpen(false);
    }
  };

  const handleSignOut = async () => {
    await signOutUser();
    setMenuOpen(false);
    if (isAppArea) {
      navigate("/");
    }
  };

  return (
    <header
      className="sticky top-0 z-30 border-b"
      style={{
        backgroundColor: "var(--surface-canvas)",
        borderColor: "var(--border-hairline)",
      }}
    >
      <div className="mx-auto flex h-16 max-w-5xl items-center justify-between gap-4 px-4 sm:px-6">
        <div className="flex items-center gap-6">
          <NavLink
            to="/"
            className="flex min-h-[44px] items-center gap-2.5 text-sm font-semibold tracking-tight"
            style={{ color: "var(--ink-primary)" }}
          >
            <img
              src="/logo.png"
              alt="Detonate"
              width={28}
              height={28}
              decoding="async"
              className="h-7 w-7 rounded-[var(--radius-sm)] border object-cover"
              style={{ borderColor: "var(--border-hairline)" }}
            />
            <span className="whitespace-nowrap">Detonate</span>
          </NavLink>

          <nav className="flex items-center gap-1" aria-label="Primary">
            {isAppArea ? (
              <>
                <NavLink
                  to="/app"
                  end
                  className={({ isActive }) =>
                    `flex min-h-[44px] items-center rounded-[var(--radius-sm)] px-3 text-sm font-medium ${
                      isActive ? "bg-[var(--surface-hover)]" : "hover:bg-[var(--surface-base)]"
                    }`
                  }
                  style={({ isActive }) => ({
                    color: isActive ? "var(--ink-primary)" : "var(--ink-secondary)",
                  })}
                >
                  Pull Requests
                </NavLink>
                <NavLink
                  to="/settings"
                  className={({ isActive }) =>
                    `flex min-h-[44px] items-center rounded-[var(--radius-sm)] px-3 text-sm font-medium ${
                      isActive ? "bg-[var(--surface-hover)]" : "hover:bg-[var(--surface-base)]"
                    }`
                  }
                  style={({ isActive }) => ({
                    color: isActive ? "var(--ink-primary)" : "var(--ink-secondary)",
                  })}
                >
                  Settings
                </NavLink>
              </>
            ) : (
              <>
                <a
                  href="/#how-it-works"
                  className="flex min-h-[44px] items-center rounded-[var(--radius-sm)] px-3 text-sm font-medium hover:bg-[var(--surface-base)]"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  How it works
                </a>
                <a
                  href="https://github.com/89Aman/Detonate"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hidden min-h-[44px] items-center rounded-[var(--radius-sm)] px-3 text-sm font-medium hover:bg-[var(--surface-base)] sm:flex"
                  style={{ color: "var(--ink-secondary)" }}
                >
                  GitHub
                </a>
              </>
            )}
          </nav>
        </div>

        <div className="flex items-center gap-2">
          {!isAppArea && (
            <Link
              to={user && !user.isDemo ? "/app" : "/login?next=%2Fapp"}
              className="inline-flex min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] px-3.5 text-sm font-semibold hover:opacity-90"
              style={{
                backgroundColor: "var(--action-bg)",
                color: "var(--action-ink)",
              }}
            >
              {user && !user.isDemo ? "Open App" : "Try App"}
              <ArrowRight className="h-4 w-4" />
            </Link>
          )}
          {isAppArea && onOpenDemoModal && (
            <button
              type="button"
              onClick={onOpenDemoModal}
              className="hidden min-h-[44px] items-center gap-1.5 rounded-[var(--radius-sm)] border px-3 text-sm font-medium sm:inline-flex hover:bg-[var(--surface-hover)]"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            >
              <Terminal className="h-4 w-4" style={{ color: "var(--ink-secondary)" }} />
              Test a Demo PR
            </button>
          )}

          {isAppArea && !isFirebaseConfigured ? (
            <span
              className="inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] border px-3 text-xs font-medium"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-secondary)",
              }}
              title="Running in Local Demo Mode (no Firebase API key configured)"
            >
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: "var(--status-safe)" }}
              />
              Local Demo
            </span>
          ) : user && !user.isDemo ? (
            <div className="relative">
              <button
                type="button"
                onClick={() => setMenuOpen((prev) => !prev)}
                className="flex min-h-[44px] min-w-[44px] items-center gap-2 rounded-[var(--radius-sm)] border px-2.5 text-sm font-medium hover:bg-[var(--surface-hover)]"
                style={{
                  backgroundColor: "var(--surface-base)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-primary)",
                }}
              >
                {user.photoURL ? (
                  <img
                    src={user.photoURL}
                    alt={user.displayName}
                    className="h-6 w-6 rounded-full object-cover"
                  />
                ) : (
                  <span
                    className="flex h-6 w-6 items-center justify-center rounded-full text-xs font-semibold"
                    style={{
                      backgroundColor: "var(--surface-hover)",
                      color: "var(--ink-primary)",
                    }}
                  >
                    {user.displayName.slice(0, 1).toUpperCase()}
                  </span>
                )}
                <span className="hidden max-w-[120px] truncate sm:inline">
                  {user.displayName}
                </span>
                <ChevronDown className="h-3.5 w-3.5" style={{ color: "var(--ink-muted)" }} />
              </button>

              {menuOpen && (
                <div
                  className="absolute right-0 mt-1.5 w-52 rounded-[var(--radius-md)] border p-1 shadow-xl"
                  style={{
                    backgroundColor: "var(--surface-base)",
                    borderColor: "var(--border-strong)",
                  }}
                >
                  <div
                    className="border-b px-3 py-2 text-xs"
                    style={{
                      borderColor: "var(--border-hairline)",
                      color: "var(--ink-secondary)",
                    }}
                  >
                    <div className="truncate font-medium" style={{ color: "var(--ink-primary)" }}>
                      {user.displayName}
                    </div>
                    {user.email && <div className="truncate">{user.email}</div>}
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleSignOut()}
                    className="mt-1 flex min-h-[44px] w-full items-center gap-2 rounded-[var(--radius-sm)] px-3 text-left text-sm hover:bg-[var(--surface-hover)]"
                    style={{ color: "var(--ink-primary)" }}
                  >
                    <LogOut className="h-4 w-4" style={{ color: "var(--ink-secondary)" }} />
                    Sign out
                  </button>
                </div>
              )}
            </div>
          ) : isAppArea ? (
            <div className="relative">
              <button
                type="button"
                disabled={signingIn}
                onClick={() => void handleGithubSignIn()}
                className="flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-3.5 text-sm font-semibold hover:opacity-90 disabled:opacity-60"
                style={{
                  backgroundColor: "var(--action-bg)",
                  color: "var(--action-ink)",
                }}
              >
                <Github className="h-4 w-4" />
                <span>{signingIn ? "Signing in..." : "Sign in with GitHub"}</span>
              </button>
              <button
                type="button"
                onClick={() => setMenuOpen((prev) => !prev)}
                aria-label="More sign-in options"
                className="ml-1 inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-[var(--radius-sm)] border hover:bg-[var(--surface-hover)]"
                style={{
                  backgroundColor: "var(--surface-base)",
                  borderColor: "var(--border-hairline)",
                  color: "var(--ink-secondary)",
                }}
              >
                <ChevronDown className="h-4 w-4" />
              </button>
              {menuOpen && (
                <div
                  className="absolute right-0 mt-1.5 w-48 rounded-[var(--radius-md)] border p-1 shadow-xl"
                  style={{
                    backgroundColor: "var(--surface-base)",
                    borderColor: "var(--border-strong)",
                  }}
                >
                  <button
                    type="button"
                    disabled={signingIn}
                    onClick={() => void handleGoogleSignIn()}
                    className="flex min-h-[44px] w-full items-center gap-2 rounded-[var(--radius-sm)] px-3 text-left text-sm hover:bg-[var(--surface-hover)]"
                    style={{ color: "var(--ink-primary)" }}
                  >
                    Sign in with Google
                  </button>
                </div>
              )}
            </div>
          ) : null}
        </div>
      </div>
    </header>
  );
}
