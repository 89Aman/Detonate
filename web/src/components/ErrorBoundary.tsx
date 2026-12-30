import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertCircle, RefreshCw } from "lucide-react";
import { Sentry } from "../lib/sentry";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    Sentry.captureException(error, {
      extra: { componentStack: info.componentStack },
    });
  }

  render() {
    if (this.state.hasError) {
      return (
        <main
          className="flex min-h-screen flex-col items-center justify-center px-4 text-center"
          style={{
            backgroundColor: "var(--surface-canvas)",
            color: "var(--ink-primary)",
          }}
        >
          <div
            className="mb-4 flex h-12 w-12 items-center justify-center rounded-full border"
            style={{
              backgroundColor: "var(--surface-base)",
              borderColor: "var(--border-hairline)",
            }}
          >
            <AlertCircle className="h-5 w-5" style={{ color: "var(--status-block)" }} />
          </div>
          <h1 className="text-lg font-semibold">Something went wrong</h1>
          <p className="mt-2 max-w-md text-sm" style={{ color: "var(--ink-secondary)" }}>
            We hit an unexpected issue while loading this page. Your data is safe.
          </p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex min-h-[44px] items-center gap-2 rounded-[var(--radius-sm)] px-4 text-sm font-semibold hover:opacity-90"
              style={{
                backgroundColor: "var(--action-bg)",
                color: "var(--action-ink)",
              }}
            >
              <RefreshCw className="h-4 w-4" />
              Try Again
            </button>
            <a
              href="/"
              className="inline-flex min-h-[44px] items-center rounded-[var(--radius-sm)] border px-4 text-sm font-medium hover:bg-[var(--surface-hover)]"
              style={{
                backgroundColor: "var(--surface-base)",
                borderColor: "var(--border-hairline)",
                color: "var(--ink-primary)",
              }}
            >
              Back to Home
            </a>
          </div>
        </main>
      );
    }

    return this.props.children;
  }
}
