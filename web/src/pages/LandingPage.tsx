import { ArrowRight, CheckCircle2, Github, Lock, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { PrPipeline3D } from "../components/PrPipeline3D";
import type { AuthUser } from "../lib/firebase";
import { usePageMeta } from "../lib/seo";

interface LandingPageProps {
  user: AuthUser | null;
}

export function LandingPage({ user }: LandingPageProps) {
  usePageMeta({
    title: "Detonate — Know if a pull request is safe before you merge",
    description:
      "Every pull request is reviewed for bugs and tested in a safe isolated box so your team merges with confidence.",
    canonicalPath: "/",
  });

  const tryAppTo = user && !user.isDemo ? "/app" : "/login?next=%2Fapp";

  return (
    <main className="mx-auto max-w-5xl px-4 py-12 sm:px-6 sm:py-16">
      {/* Hero */}
      <section className="max-w-3xl">
        <h1
          className="text-3xl font-semibold tracking-tight sm:text-5xl"
          style={{ color: "var(--ink-primary)", letterSpacing: "-0.025em", lineHeight: 1.12 }}
        >
          Know if a pull request is safe before you merge.
        </h1>
        <p
          className="mt-4 max-w-2xl text-base leading-relaxed sm:text-lg"
          style={{ color: "var(--ink-secondary)" }}
        >
          Detonate checks every pull request for hidden bugs and tests risky changes inside an
          isolated box—so you get one clear answer and the exact line to fix.
        </p>

        <div className="mt-7 flex flex-wrap items-center gap-3">
          <Link
            to={tryAppTo}
            className="inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-5 text-sm font-semibold hover:opacity-90"
            style={{
              backgroundColor: "var(--action-bg)",
              color: "var(--action-ink)",
            }}
          >
            Try App
            <ArrowRight className="h-4 w-4" />
          </Link>
          <a
            href="https://github.com/89Aman/Detonate"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)]"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
              color: "var(--ink-primary)",
            }}
          >
            <Github className="h-4 w-4" />
            View on GitHub
          </a>
        </div>
      </section>

      {/* Interactive 3D WebGL Pipeline */}
      <div id="how-it-works" className="mt-12">
        <PrPipeline3D />
      </div>

      {/* 3-Step Plain-English Workflow */}
      <section className="mt-14">
        <h2
          className="text-xl font-semibold tracking-tight"
          style={{ color: "var(--ink-primary)" }}
        >
          Built for teams who ship fast
        </h2>
        <div
          className="mt-5 grid divide-y rounded-[var(--radius-md)] border md:grid-cols-3 md:divide-x md:divide-y-0"
          style={{
            backgroundColor: "var(--surface-base)",
            borderColor: "var(--border-hairline)",
          }}
        >
          <div className="p-6" style={{ borderColor: "var(--border-hairline)" }}>
            <Github className="h-5 w-5" style={{ color: "var(--ink-primary)" }} />
            <h3 className="mt-3 text-base font-medium" style={{ color: "var(--ink-primary)" }}>
              Connect GitHub in seconds
            </h3>
            <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              Sign in with GitHub and pick the repositories you want protected. No workflow files
              to maintain.
            </p>
          </div>

          <div className="p-6" style={{ borderColor: "var(--border-hairline)" }}>
            <Lock className="h-5 w-5" style={{ color: "var(--ink-primary)" }} />
            <h3 className="mt-3 text-base font-medium" style={{ color: "var(--ink-primary)" }}>
              Safe isolated checks
            </h3>
            <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              Untrusted code runs with decoy values only. Your real repository keys and accounts
              never touch the test box.
            </p>
          </div>

          <div className="p-6" style={{ borderColor: "var(--border-hairline)" }}>
            <CheckCircle2 className="h-5 w-5" style={{ color: "var(--status-safe)" }} />
            <h3 className="mt-3 text-base font-medium" style={{ color: "var(--ink-primary)" }}>
              One clear merge verdict
            </h3>
            <p className="mt-1.5 text-sm leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
              Every pull request gets one clean status—Safe, Needs a look, or Blocked—with the
              exact fix ready to copy.
            </p>
          </div>
        </div>
      </section>

      {/* Bottom CTA */}
      <section
        className="mt-14 flex flex-col items-start justify-between gap-4 rounded-[var(--radius-md)] border p-6 sm:flex-row sm:items-center"
        style={{
          backgroundColor: "var(--surface-base)",
          borderColor: "var(--border-hairline)",
        }}
      >
        <div className="flex items-start gap-3">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0" style={{ color: "var(--status-safe)" }} />
          <div>
            <h2 className="text-base font-semibold" style={{ color: "var(--ink-primary)" }}>
              Ready to protect your repositories?
            </h2>
            <p className="mt-0.5 text-sm" style={{ color: "var(--ink-secondary)" }}>
              Sign in with GitHub to install the app and test your first pull request.
            </p>
          </div>
        </div>
        <Link
          to={tryAppTo}
          className="inline-flex min-h-[44px] shrink-0 items-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
          style={{
            backgroundColor: "var(--action-bg)",
            color: "var(--action-ink)",
          }}
        >
          Try App
          <ArrowRight className="h-4 w-4" />
        </Link>
      </section>
    </main>
  );
}
