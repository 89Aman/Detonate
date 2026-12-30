import * as Sentry from "@sentry/react";

let sentryInitialized = false;

export function initSentry(): void {
  if (sentryInitialized) {
    return;
  }
  const dsn = (import.meta.env.VITE_SENTRY_DSN as string | undefined)?.trim();
  if (!dsn) {
    return;
  }

  const isDev = import.meta.env.DEV;
  const environment =
    (import.meta.env.VITE_SENTRY_ENVIRONMENT as string | undefined)?.trim() ||
    import.meta.env.MODE;
  const release = (import.meta.env.VITE_SENTRY_RELEASE as string | undefined)?.trim() || undefined;

  Sentry.init({
    dsn,
    environment,
    release,
    integrations: [
      Sentry.browserTracingIntegration(),
      Sentry.replayIntegration({
        maskAllText: true,
        blockAllMedia: true,
      }),
    ],
    tracesSampleRate: isDev ? 1.0 : 0.1,
    tracePropagationTargets: [
      "localhost",
      /^https:\/\/detonate-api-.*\.run\.app\/api/,
    ],
    replaysSessionSampleRate: 0.1,
    replaysOnErrorSampleRate: 1.0,
  });

  Sentry.setTag("service", "frontend");
  sentryInitialized = true;
}

export { Sentry };
