import type { DetonationDetail, RiskLevel, RunState, VerdictKind } from "../types";

export type EvidenceTabId = "findings" | "sinkhole" | "fs" | "syscalls" | "logs";

export const ACTIVE_RUN_STATES: ReadonlySet<RunState> = new Set([
  "queued",
  "intaking",
  "triaging",
  "detonating",
  "rewinding_and_analyzing",
]);

export function isRunActive(state: RunState): boolean {
  return ACTIVE_RUN_STATES.has(state);
}

export function safeHttpsUrl(raw?: string | null): string | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("https://")) return null;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function verdictHeading(verdict: VerdictKind | null | undefined): string {
  switch (verdict) {
    case "NO_MALICIOUS_BEHAVIOR_OBSERVED":
      return "No threats observed";
    case "SUSPICIOUS_BEHAVIOR_DETECTED":
      return "Suspicious activity detected";
    case "MALICIOUS_BEHAVIOR_CONFIRMED":
      return "Malicious behavior confirmed";
    case "INCONCLUSIVE":
      return "Inconclusive — review carefully";
    default:
      return "Scan complete";
  }
}

export function verdictShortLabel(verdict: VerdictKind | null | undefined, state?: RunState): string {
  if (state && isRunActive(state)) return "Running";
  if (state === "timed_out") return "Timed out";
  if (state === "failed") return "Failed";
  switch (verdict) {
    case "NO_MALICIOUS_BEHAVIOR_OBSERVED":
      return "Safe";
    case "SUSPICIOUS_BEHAVIOR_DETECTED":
      return "Suspicious";
    case "MALICIOUS_BEHAVIOR_CONFIRMED":
      return "Malicious";
    case "INCONCLUSIVE":
      return "Inconclusive";
    default:
      return "Pending";
  }
}

export function riskLabel(level: RiskLevel | null | undefined): string {
  switch (level) {
    case "LOW":
      return "Low risk";
    case "MEDIUM":
      return "Medium risk";
    case "HIGH":
      return "High risk";
    case "CRITICAL":
      return "Critical risk";
    default:
      return "Unknown risk";
  }
}

export function verdictTone(
  verdict: VerdictKind | null | undefined,
  state?: RunState,
): "safe" | "warn" | "danger" | "running" {
  if (state && isRunActive(state)) return "running";
  if (state === "failed" || state === "timed_out") return "danger";
  switch (verdict) {
    case "NO_MALICIOUS_BEHAVIOR_OBSERVED":
      return "safe";
    case "SUSPICIOUS_BEHAVIOR_DETECTED":
    case "INCONCLUSIVE":
      return "warn";
    case "MALICIOUS_BEHAVIOR_CONFIRMED":
      return "danger";
    default:
      return "warn";
  }
}

export function formatDurationSeconds(ms?: number | null): string | null {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return null;
  return `${(ms / 1000).toFixed(1)}s`;
}

export interface ThreatAndTestSummary {
  threatCount: number;
  highCritAlertCount: number;
  lowMedAlertCount: number;
  testLabel: string;
  testsFailed: boolean;
  targetTab: EvidenceTabId;
}

function asNumber(val: unknown): number | null {
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

export function computeThreatAndTestSummary(run: DetonationDetail): ThreatAndTestSummary {
  const report = run.report;
  const verdict = run.verdict_detail;

  const sinkholeCount = report?.sinkhole_intercepts.length ?? 0;
  const deletedCount = report?.fs_blast_diff.deleted.length ?? 0;
  const persistenceCount = report?.fs_blast_diff.persistence_hits.length ?? 0;

  const syscalls = report?.syscall_alerts ?? [];
  const pyAlerts = report?.python_audit_alerts ?? [];
  const allAlerts = [...syscalls, ...pyAlerts];

  const highCritAlertCount = allAlerts.filter(
    (a) => a.severity === "HIGH" || a.severity === "CRITICAL",
  ).length;
  const lowMedAlertCount = allAlerts.length - highCritAlertCount;

  const promptInjectionCount = verdict?.prompt_injection_detected ? 1 : 0;
  const canaryLeakCount = report?.canary_leaked_in_stdout ? 1 : 0;

  const threatCount =
    sinkholeCount +
    deletedCount +
    persistenceCount +
    highCritAlertCount +
    promptInjectionCount +
    canaryLeakCount;

  const tests = (report?.tests ?? {}) as Record<string, unknown>;
  const timedOut = tests.timed_out === true;
  const exitCode = asNumber(tests.exit_code);
  const passed = asNumber(tests.passed) ?? 0;
  const failed = asNumber(tests.failed) ?? 0;
  const errors = asNumber(tests.errors) ?? 0;

  let testLabel = "Tests skipped";
  let testsFailed = false;

  if (timedOut) {
    testLabel = "Tests timed out";
    testsFailed = true;
  } else if (exitCode === 0) {
    testLabel = passed > 0 ? `${passed} tests passed` : "Tests passed";
  } else if (failed + errors > 0) {
    testLabel = `Tests failed (${failed + errors})`;
    testsFailed = true;
  } else if (exitCode !== null && exitCode !== 0) {
    testLabel = "Tests failed";
    testsFailed = true;
  }

  let targetTab: EvidenceTabId = "findings";
  if (threatCount > 0) {
    if (sinkholeCount > 0) targetTab = "sinkhole";
    else if (deletedCount + persistenceCount > 0) targetTab = "fs";
    else if (highCritAlertCount > 0) targetTab = "syscalls";
    else targetTab = "findings";
  } else if (testsFailed) {
    targetTab = "logs";
  }

  return {
    threatCount,
    highCritAlertCount,
    lowMedAlertCount,
    testLabel,
    testsFailed,
    targetTab,
  };
}
