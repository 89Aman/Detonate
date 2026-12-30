import { getCurrentIdToken } from "./firebase";

export type VerdictDecision = "BLOCK" | "WARN" | "PASS";
export type EvidenceTag = "STATIC" | "RUNTIME" | "CORRELATED";
export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type DemoFixtureName =
  | "supply_chain_exfil"
  | "prompt_injection"
  | "broken_ai_pr"
  | "benign_pr";

export type RunStatus =
  | "queued"
  | "triaging"
  | "detonating"
  | "rewinding"
  | "evaluating_policy"
  | "synthesizing"
  | "completed"
  | "failed"
  | "timed_out";

export type ByokProvider = "gemini" | "openrouter" | "openai" | "anthropic" | "groq" | "grok";

export interface VaultDetectResult {
  detected: boolean;
  provider: ByokProvider | null;
  valid: boolean;
  recommended_model: string;
  available_models: string[];
  detail: string;
}

export interface HealthStatus {
  status: string;
  execution_backend: string;
  chamber_quarantined: boolean;
  llm_configured?: boolean;
  version?: string;
}

export interface CanaryEvent {
  canary_name: string;
  source: string;
  encoding: string;
  destination: string;
  redacted_match: string;
}

export interface SinkholeRequest {
  ts: string;
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  tls_mode: string;
  approved: boolean;
  matched_canary: boolean;
  canary_names: string[];
  body_preview: string;
}

export interface FsDiffEntry {
  path: string;
  action: "added" | "modified" | "deleted";
  forbidden: boolean;
  persistence: boolean;
  sha256: string;
}

export interface TestSummary {
  passed: number;
  failed: number;
  errors: number;
  skipped: number;
  summary_text: string;
}

export interface DetonationTelemetry {
  exit_code: number;
  duration_ms: number;
  rewind_ms: number;
  commands_executed: string[];
  canary_events: CanaryEvent[];
  sinkhole_requests: SinkholeRequest[];
  fs_diff: FsDiffEntry[];
  test_summary: TestSummary;
  isolation_verified: boolean;
  rewind_verified: boolean;
  sentinel_sha256: string;
  timed_out: boolean;
  backend: string;
  stdout_tail: string;
  stderr_tail: string;
}

export interface TriageSummary {
  detonation_required: boolean;
  triage_ms: number;
  size_tier: string;
  triage_tier?: number;
  static_risk_score: number;
  risk_signals: string[];
  targeted_commands: string[];
  watch_targets: string[];
  prompt_injection_patterns: string[];
  secret_findings_count: number;
}

export interface PolicyDecision {
  verdict: VerdictDecision;
  policy_locked: boolean;
  floor_risk_score: number;
  triggered_rules: string[];
  rationale: string[];
}

export interface ForensicFinding {
  id: string;
  tag: EvidenceTag;
  severity: SeverityLevel;
  title: string;
  description: string;
  citation: string;
  remediation: string;
  category?: string;
}

export interface ForensicVerdict {
  verdict: VerdictDecision;
  risk_score: number;
  policy_locked: boolean;
  policy_override_applied: boolean;
  summary: string;
  findings: ForensicFinding[];
  scope_disclaimer: string;
  llm_mode: string;
  prompt_injection_detected: boolean;
  prompt_injection_evidence: string[];
}

export interface PipelineEvent {
  seq: number;
  ts: string;
  stage: string;
  kind: string;
  severity: SeverityLevel;
  message: string;
  duration_ms?: number;
}

export interface RunSummary {
  run_id: string;
  repo: string;
  pr_number: number;
  pr_title: string;
  pr_author?: string;
  pr_url?: string;
  head_sha: string;
  status: RunStatus;
  verdict?: VerdictDecision;
  summary_headline?: string;
  risk_score?: number;
  policy_locked: boolean;
  sandbox_ran?: boolean;
  fixture_name?: string;
  created_at: string;
  updated_at?: string;
  triage_ms?: number;
  duration_ms?: number;
  rewind_ms?: number;
}

export interface RunDetail extends RunSummary {
  triage?: TriageSummary;
  telemetry?: DetonationTelemetry;
  policy_decision?: PolicyDecision;
  forensic_verdict?: ForensicVerdict;
  events: PipelineEvent[];
  error_detail?: string;
}

export interface AnalyzeRunRequest {
  repo: string;
  pr_number?: number;
  pr_title: string;
  pr_url?: string;
  pr_body?: string;
  head_sha?: string;
  diff: string;
}

export interface InstallationItem {
  id: string;
  github_install_id: number;
  account_login: string;
  account_type: string;
  is_active: boolean;
  created_at: string;
}

export interface VaultKeyItem {
  id?: string;
  installation_id: string;
  provider: ByokProvider;
  key_last4: string;
  default_model: string;
  is_valid: boolean;
  updated_at: string;
}

export interface RepositoryItem {
  id: string;
  installation_id: string;
  github_repo_id: number;
  full_name: string;
  is_enabled: boolean;
  strict_mode: boolean;
  egress_allowlist: string[];
  created_at?: string;
}

const API_BASE = ((import.meta.env.VITE_API_BASE_URL as string | undefined) || "").replace(/\/+$/, "");

function apiUrl(path: string): string {
  return `${API_BASE}${path}`;
}

const DEFAULT_SCOPE_DISCLAIMER =
  "Checks verify static code patterns, decoy secret access, outbound network requests, and temporary file changes during bounded execution.";

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : {};
}

function asString(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function asNumber(v: unknown, fallback = 0): number {
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}

function asBool(v: unknown, fallback = false): boolean {
  return typeof v === "boolean" ? v : fallback;
}

function asStringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((item): item is string => typeof item === "string") : [];
}

export function normalizeVerdict(v: unknown): VerdictDecision | undefined {
  const upper = asString(v).toUpperCase();
  if (upper === "BLOCK" || upper === "BLOCKED") return "BLOCK";
  if (upper === "WARN" || upper === "WARNING" || upper === "NEEDS_LOOK") return "WARN";
  if (upper === "PASS" || upper === "SAFE") return "PASS";
  return undefined;
}

function normalizeTag(v: unknown): EvidenceTag {
  const upper = asString(v).replace(/^\[|\]$/g, "").toUpperCase();
  if (upper === "RUNTIME" || upper === "SANDBOX") return "RUNTIME";
  if (upper === "CORRELATED" || upper === "CONFIRMED_BOTH") return "CORRELATED";
  return "STATIC";
}

function normalizeSeverity(v: unknown): SeverityLevel {
  const upper = asString(v).toUpperCase();
  if (upper === "CRITICAL") return "CRITICAL";
  if (upper === "HIGH") return "HIGH";
  if (upper === "MEDIUM" || upper === "WARNING") return "MEDIUM";
  if (upper === "LOW" || upper === "NOTE") return "LOW";
  if (upper === "INFO") return "INFO";
  return "MEDIUM";
}

function normalizeStatus(v: unknown): RunStatus {
  const lower = asString(v, "queued").toLowerCase();
  const known: RunStatus[] = [
    "queued",
    "triaging",
    "detonating",
    "rewinding",
    "evaluating_policy",
    "synthesizing",
    "completed",
    "failed",
    "timed_out",
  ];
  if (known.includes(lower as RunStatus)) return lower as RunStatus;
  if (lower === "done" || lower === "finished" || lower === "complete") return "completed";
  if (lower === "running" || lower === "in_progress") return "detonating";
  return "queued";
}

function isPersistencePath(path: string): boolean {
  const lower = path.toLowerCase();
  return (
    lower.endsWith(".pth") ||
    lower.includes("sitecustomize.py") ||
    lower.includes(".bashrc") ||
    lower.includes(".profile") ||
    lower.includes(".zshrc") ||
    lower.includes(".git/hooks") ||
    lower.includes(".ssh/") ||
    lower.startsWith("/etc/")
  );
}

function normalizeFsDiff(raw: unknown): FsDiffEntry[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => {
      const r = asRecord(item);
      const path = asString(r.path);
      const actionRaw = asString(r.action, "modified").toLowerCase();
      const action: FsDiffEntry["action"] =
        actionRaw === "added" || actionRaw === "created"
          ? "added"
          : actionRaw === "deleted" || actionRaw === "removed"
            ? "deleted"
            : "modified";
      const persistence = asBool(r.persistence) || isPersistencePath(path);
      const forbidden = asBool(r.forbidden) || asBool(r.is_forbidden) || persistence;
      return {
        path,
        action,
        forbidden,
        persistence,
        sha256: asString(r.sha256 || r.after_sha256 || r.hash),
      };
    });
  }

  const obj = asRecord(raw);
  const forbiddenSet = new Set(asStringArray(obj.forbidden_writes));
  const entries: FsDiffEntry[] = [];
  const seen = new Set<string>();

  const pushPaths = (paths: string[], action: FsDiffEntry["action"]) => {
    for (const p of paths) {
      const key = `${action}:${p}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const persistence = isPersistencePath(p);
      entries.push({
        path: p,
        action,
        forbidden: forbiddenSet.has(p) || persistence,
        persistence,
        sha256: "",
      });
    }
  };

  pushPaths(asStringArray(obj.added), "added");
  pushPaths(asStringArray(obj.modified), "modified");
  pushPaths(asStringArray(obj.deleted), "deleted");

  for (const p of forbiddenSet) {
    const alreadyPresent = entries.some((e) => e.path === p);
    if (!alreadyPresent) {
      entries.push({
        path: p,
        action: "modified",
        forbidden: true,
        persistence: isPersistencePath(p),
        sha256: "",
      });
    }
  }

  return entries;
}

function normalizeTelemetry(raw: unknown): DetonationTelemetry | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const r = asRecord(raw);

  const canaryRaw = Array.isArray(r.canary_events) ? r.canary_events : [];
  const canary_events: CanaryEvent[] = canaryRaw.map((item) => {
    const c = asRecord(item);
    return {
      canary_name: asString(c.canary_name || c.name, "DECOY_SECRET"),
      source: asString(c.source || c.channel, "runtime"),
      encoding: asString(c.encoding, "plaintext"),
      destination: asString(c.destination || c.host || c.path),
      redacted_match: asString(c.redacted_match || c.excerpt || c.match_preview),
    };
  });

  const sinkholeRaw = Array.isArray(r.sinkhole_requests) ? r.sinkhole_requests : [];
  const sinkhole_requests: SinkholeRequest[] = sinkholeRaw.map((item) => {
    const s = asRecord(item);
    const canaryNames = asStringArray(s.canary_names || s.matched_canaries);
    const matchedCanary = asBool(s.matched_canary) || canaryNames.length > 0;
    return {
      ts: asString(s.ts || s.timestamp),
      method: asString(s.method, "GET"),
      scheme: asString(s.scheme, s.port === 443 ? "https" : "http"),
      host: asString(s.host, "unknown"),
      port: asNumber(s.port, 443),
      path: asString(s.path, "/"),
      tls_mode: asString(s.tls_mode || s.telemetry_mode, "plaintext_http"),
      approved: asBool(s.approved, false),
      matched_canary: matchedCanary,
      canary_names: canaryNames,
      body_preview: asString(s.body_preview || s.body_excerpt),
    };
  });

  const tsRaw = asRecord(r.test_summary);
  const test_summary: TestSummary = {
    passed: asNumber(tsRaw.passed),
    failed: asNumber(tsRaw.failed),
    errors: asNumber(tsRaw.errors),
    skipped: asNumber(tsRaw.skipped),
    summary_text: asString(tsRaw.summary_text),
  };

  return {
    exit_code: asNumber(r.exit_code),
    duration_ms: asNumber(r.duration_ms),
    rewind_ms: asNumber(r.rewind_ms),
    commands_executed: asStringArray(r.commands_executed),
    canary_events,
    sinkhole_requests,
    fs_diff: normalizeFsDiff(r.fs_diff),
    test_summary,
    isolation_verified: asBool(r.isolation_verified ?? r.gateway_isolation_verified),
    rewind_verified: asBool(r.rewind_verified),
    sentinel_sha256: asString(r.sentinel_sha256),
    timed_out: asBool(r.timed_out),
    backend: asString(r.backend, "local"),
    stdout_tail: asString(r.stdout_tail),
    stderr_tail: asString(r.stderr_tail),
  };
}

function normalizeFinding(raw: unknown, idx: number): ForensicFinding {
  const f = asRecord(raw);
  const file = asString(f.file || f.file_path);
  const line = f.line ?? f.line_start;
  const lineStr = line !== undefined && line !== null ? String(line) : "";
  const fallbackCitation = file ? (lineStr ? `${file}:${lineStr}` : file) : "sandbox";
  return {
    id: asString(f.id, `finding-${idx + 1}`),
    tag: normalizeTag(f.tag || f.evidence_tag || f.provenance || f.source),
    severity: normalizeSeverity(f.severity),
    title: asString(f.title, "Issue detected"),
    description: asString(f.description || f.explanation || f.detail || f.summary),
    citation: asString(f.citation || f.location || f.evidence, fallbackCitation),
    remediation: asString(f.remediation || f.suggested_patch || f.suggested_fix || f.fix || f.recommendation),
    category: asString(f.category) || undefined,
  };
}

export function normalizeEvent(raw: unknown, fallbackSeq = 0): PipelineEvent {
  const e = asRecord(raw);
  return {
    seq: asNumber(e.seq ?? e.id, fallbackSeq),
    ts: asString(e.ts || e.timestamp || e.created_at, new Date().toISOString()),
    stage: asString(e.stage || e.phase, "pipeline"),
    kind: asString(e.kind || e.event || e.type, "status"),
    severity: normalizeSeverity(e.severity || "INFO"),
    message: asString(e.message || e.detail, "Pipeline event"),
    duration_ms: typeof e.duration_ms === "number" ? e.duration_ms : undefined,
  };
}

export function normalizeRunSummary(raw: unknown): RunSummary {
  const r = asRecord(raw);
  const verdictObj = asRecord(r.forensic_verdict || r.verdict_detail);
  const policyObj = asRecord(r.policy_decision);
  const telemetryObj = asRecord(r.telemetry);
  const triageObj = asRecord(r.triage || r.triage_artifact);

  const policyLocked =
    asBool(r.policy_locked) ||
    asBool(verdictObj.policy_locked) ||
    asBool(policyObj.policy_locked) ||
    asBool(policyObj.is_immutable_block);

  const verdict =
    normalizeVerdict(r.verdict) ??
    normalizeVerdict(verdictObj.verdict) ??
    normalizeVerdict(policyObj.verdict);

  const summaryHeadline =
    asString(r.summary_headline) ||
    asString(verdictObj.summary) ||
    (verdict === "PASS"
      ? "Ready to merge"
      : verdict === "WARN"
        ? "Potential issue needs review"
        : verdict === "BLOCK"
          ? "Blocked by security policy"
          : undefined);

  return {
    run_id: asString(r.run_id || r.id),
    repo: asString(r.repo || r.repo_full_name, "local/pr-submission"),
    pr_number: asNumber(r.pr_number, 0),
    pr_title: asString(r.pr_title || r.title, "Pull Request Check"),
    pr_author: asString(r.pr_author) || undefined,
    pr_url: asString(r.pr_url || r.target_url) || undefined,
    head_sha: asString(r.head_sha, "0000000"),
    status: normalizeStatus(r.status || r.state),
    verdict,
    summary_headline: summaryHeadline || undefined,
    risk_score:
      typeof r.risk_score === "number"
        ? r.risk_score
        : typeof verdictObj.risk_score === "number"
          ? verdictObj.risk_score
          : typeof policyObj.floor_risk_score === "number"
            ? policyObj.floor_risk_score
            : undefined,
    policy_locked: policyLocked,
    sandbox_ran: typeof r.sandbox_ran === "boolean" ? r.sandbox_ran : Boolean(r.telemetry),
    fixture_name: asString(r.fixture_name) || undefined,
    created_at: asString(r.created_at, new Date().toISOString()),
    updated_at: asString(r.updated_at) || undefined,
    triage_ms:
      typeof r.triage_ms === "number"
        ? r.triage_ms
        : typeof triageObj.triage_ms === "number"
          ? triageObj.triage_ms
          : undefined,
    duration_ms:
      typeof r.duration_ms === "number"
        ? r.duration_ms
        : typeof telemetryObj.duration_ms === "number"
          ? telemetryObj.duration_ms
          : undefined,
    rewind_ms:
      typeof r.rewind_ms === "number"
        ? r.rewind_ms
        : typeof telemetryObj.rewind_ms === "number"
          ? telemetryObj.rewind_ms
          : undefined,
  };
}

export function normalizeRunDetail(raw: unknown): RunDetail {
  const base = normalizeRunSummary(raw);
  const r = asRecord(raw);

  const triageRaw = r.triage || r.triage_artifact || r.triage_plan;
  let triage: TriageSummary | undefined;
  if (triageRaw && typeof triageRaw === "object") {
    const t = asRecord(triageRaw);
    const plan = asRecord(t.plan || t);
    triage = {
      detonation_required: asBool(plan.detonation_required, true),
      triage_ms: asNumber(t.triage_ms ?? base.triage_ms),
      size_tier: asString(t.size_tier, "M"),
      triage_tier: typeof plan.triage_tier === "number" ? plan.triage_tier : undefined,
      static_risk_score: asNumber(t.static_risk_score),
      risk_signals: asStringArray(plan.risk_signals || t.risk_signals),
      targeted_commands: asStringArray(plan.targeted_commands || t.targeted_commands),
      watch_targets: asStringArray(plan.watch_targets || t.watch_targets),
      prompt_injection_patterns: asStringArray(t.prompt_injection_patterns),
      secret_findings_count: Array.isArray(t.secret_findings)
        ? t.secret_findings.length
        : asNumber(t.secret_findings_count),
    };
  }

  const telemetry = normalizeTelemetry(r.telemetry || r.detonation_telemetry);

  const policyRaw = r.policy_decision;
  let policy_decision: PolicyDecision | undefined;
  if (policyRaw && typeof policyRaw === "object") {
    const p = asRecord(policyRaw);
    policy_decision = {
      verdict: normalizeVerdict(p.verdict) ?? "PASS",
      policy_locked: asBool(p.policy_locked ?? p.is_immutable_block),
      floor_risk_score: asNumber(p.floor_risk_score),
      triggered_rules: asStringArray(p.triggered_rules),
      rationale: asStringArray(p.rationale),
    };
  }

  const verdictRaw = r.forensic_verdict || r.verdict_detail;
  let forensic_verdict: ForensicVerdict | undefined;
  if (verdictRaw && typeof verdictRaw === "object") {
    const v = asRecord(verdictRaw);
    const findingsRaw = Array.isArray(v.findings) ? v.findings : [];
    const policyLocked =
      asBool(v.policy_locked) ||
      asBool(policy_decision?.policy_locked) ||
      base.policy_locked;
    forensic_verdict = {
      verdict: normalizeVerdict(v.verdict) ?? base.verdict ?? "WARN",
      risk_score: asNumber(v.risk_score, base.risk_score ?? 0),
      policy_locked: policyLocked,
      policy_override_applied: asBool(v.policy_override_applied ?? v.floor_override_applied),
      summary: asString(v.summary || v.executive_summary, "Pull request check completed."),
      findings: findingsRaw.map((f, i) => normalizeFinding(f, i)),
      scope_disclaimer: asString(v.scope_disclaimer, DEFAULT_SCOPE_DISCLAIMER),
      llm_mode: asString(v.llm_mode, "deterministic_fallback"),
      prompt_injection_detected:
        asBool(v.prompt_injection_detected) ||
        (triage?.prompt_injection_patterns.length ?? 0) > 0,
      prompt_injection_evidence: asStringArray(
        v.prompt_injection_evidence || triage?.prompt_injection_patterns,
      ),
    };
  }

  const eventsRaw = Array.isArray(r.events) ? r.events : [];
  const events = eventsRaw.map((ev, idx) => normalizeEvent(ev, idx + 1));

  return {
    ...base,
    triage,
    telemetry,
    policy_decision,
    forensic_verdict,
    events,
    error_detail: asString(r.error_detail || r.error) || undefined,
  };
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function friendlyHttpMessage(status: number): string {
  if (status === 401) return "Please sign in again to continue.";
  if (status === 403) return "You do not have permission to perform this action.";
  if (status === 404) return "We could not find what you requested.";
  if (status === 429) return "Too many requests right now. Please wait a moment and try again.";
  if (status >= 500) return "Something went wrong on our side. Please try again.";
  return "Unable to complete your request. Please try again.";
}

export function toFriendlyError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    return err.message;
  }
  return fallback;
}

async function fetchJson(path: string, init?: RequestInit): Promise<unknown> {
  const token = await getCurrentIdToken();
  const response = await fetch(apiUrl(path), {
    ...init,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
      ...(init?.headers ?? {}),
    },
  });

  if (!response.ok) {
    throw new ApiError(response.status, friendlyHttpMessage(response.status));
  }

  return response.json();
}

export async function getHealth(): Promise<HealthStatus> {
  const raw = asRecord(await fetchJson("/api/v1/health"));
  return {
    status: asString(raw.status, "ok"),
    execution_backend: asString(raw.execution_backend || raw.backend, "local"),
    chamber_quarantined: asBool(raw.chamber_quarantined),
    llm_configured: typeof raw.llm_configured === "boolean" ? raw.llm_configured : undefined,
    version: asString(raw.version) || undefined,
  };
}

export async function listRuns(): Promise<RunSummary[]> {
  const raw = await fetchJson("/api/v1/runs");
  const arr = Array.isArray(raw)
    ? raw
    : Array.isArray(asRecord(raw).runs)
      ? (asRecord(raw).runs as unknown[])
      : Array.isArray(asRecord(raw).items)
        ? (asRecord(raw).items as unknown[])
        : [];
  return arr.map(normalizeRunSummary);
}

export async function getRun(runId: string): Promise<RunDetail> {
  const raw = await fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}`);
  return normalizeRunDetail(raw);
}

export async function analyzeRun(payload: AnalyzeRunRequest): Promise<RunDetail> {
  const raw = await fetchJson("/api/v1/runs/analyze", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  return normalizeRunDetail(raw);
}

export async function replayDemoFixture(fixtureName: DemoFixtureName): Promise<RunDetail> {
  const raw = await fetchJson(`/api/v1/demo/replay/${encodeURIComponent(fixtureName)}`, {
    method: "POST",
  });
  return normalizeRunDetail(raw);
}

export async function reDetonateRun(runId: string): Promise<RunDetail> {
  const raw = await fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/re-detonate`, {
    method: "POST",
  });
  return normalizeRunDetail(raw);
}

export async function exportForensicBundle(runId: string): Promise<unknown> {
  return fetchJson(`/api/v1/runs/${encodeURIComponent(runId)}/bundle`);
}

export async function listInstallations(): Promise<InstallationItem[]> {
  const raw = await fetchJson("/api/v1/installations");
  const arr = Array.isArray(raw)
    ? raw
    : Array.isArray(asRecord(raw).installations)
      ? (asRecord(raw).installations as unknown[])
      : [];
  return arr.map((item) => {
    const r = asRecord(item);
    const id = asString(r.id) || asString(r.installation_id);
    return {
      id,
      github_install_id: asNumber(r.github_install_id, Number(id) || 0),
      account_login: asString(r.account_login, "default"),
      account_type: asString(r.account_type, "User"),
      is_active: asBool(r.is_active, true),
      created_at: asString(r.created_at, new Date().toISOString()),
    };
  });
}

export async function createInstallation(payload: {
  github_install_id: number;
  account_login: string;
  account_type?: "User" | "Organization";
}): Promise<InstallationItem> {
  const requestBody = {
    installation_id: String(payload.github_install_id),
    account_login: payload.account_login.trim(),
  };
  const raw = asRecord(
    await fetchJson("/api/v1/installations", {
      method: "POST",
      body: JSON.stringify(requestBody),
    }),
  );
  const id = asString(raw.id) || asString(raw.installation_id);
  return {
    id,
    github_install_id: asNumber(raw.github_install_id, payload.github_install_id),
    account_login: asString(raw.account_login, payload.account_login),
    account_type: asString(raw.account_type, payload.account_type ?? "User"),
    is_active: asBool(raw.is_active, true),
    created_at: asString(raw.created_at, new Date().toISOString()),
  };
}

export async function listVaultKeys(installationId: string): Promise<VaultKeyItem[]> {
  const raw = await fetchJson(`/api/v1/installations/${encodeURIComponent(installationId)}/vault`);
  const arr = Array.isArray(raw)
    ? raw
    : Array.isArray(asRecord(raw).keys)
      ? (asRecord(raw).keys as unknown[])
      : [];
  return arr.map((item) => {
    const r = asRecord(item);
    const provider = asString(r.provider, "gemini") as ByokProvider;
    return {
      id: asString(r.id) || undefined,
      installation_id: asString(r.installation_id, installationId),
      provider,
      key_last4: asString(r.key_last4, "****"),
      default_model: asString(r.default_model),
      is_valid: asBool(r.is_valid, true),
      updated_at: asString(r.updated_at, new Date().toISOString()),
    };
  });
}

export function detectProviderFromKey(rawKey: string): ByokProvider | null {
  const cleaned = rawKey.trim();
  if (!cleaned) return null;
  if (cleaned.startsWith("sk-or-")) return "openrouter";
  if (cleaned.startsWith("xai-")) return "grok";
  if (cleaned.startsWith("gsk_")) return "groq";
  if (cleaned.startsWith("AIza")) return "gemini";
  if (cleaned.startsWith("sk-ant-")) return "anthropic";
  if (cleaned.startsWith("sk-proj-") || cleaned.startsWith("sk-")) return "openai";
  return null;
}

export async function detectVaultKey(
  apiKey: string,
  providerHint?: ByokProvider,
): Promise<VaultDetectResult> {
  const raw = asRecord(
    await fetchJson("/api/v1/vault/detect", {
      method: "POST",
      body: JSON.stringify({
        api_key: apiKey,
        ...(providerHint ? { provider_hint: providerHint } : {}),
      }),
    }),
  );
  const providerRaw = asString(raw.provider);
  const provider =
    providerRaw === "gemini" ||
    providerRaw === "openrouter" ||
    providerRaw === "openai" ||
    providerRaw === "anthropic" ||
    providerRaw === "groq" ||
    providerRaw === "grok"
      ? providerRaw
      : null;
  return {
    detected: asBool(raw.detected, provider !== null),
    provider,
    valid: asBool(raw.valid, false),
    recommended_model: asString(raw.recommended_model),
    available_models: asStringArray(raw.available_models),
    detail: asString(raw.detail),
  };
}

export async function upsertVaultKey(
  installationId: string,
  payload: {
    provider: ByokProvider;
    api_key: string;
    default_model?: string;
    verify?: boolean;
  },
): Promise<VaultKeyItem> {
  const requestBody = {
    provider: payload.provider,
    api_key: payload.api_key,
    validate_key: Boolean(payload.verify),
  };
  const raw = asRecord(
    await fetchJson(`/api/v1/installations/${encodeURIComponent(installationId)}/vault`, {
      method: "PUT",
      body: JSON.stringify(requestBody),
    }),
  );
  return {
    id: asString(raw.id) || undefined,
    installation_id: asString(raw.installation_id, installationId),
    provider: (asString(raw.provider, payload.provider) as ByokProvider),
    key_last4: asString(raw.key_last4, payload.api_key.slice(-4)),
    default_model: asString(raw.default_model, payload.default_model ?? ""),
    is_valid: asBool(raw.is_valid, true),
    updated_at: asString(raw.updated_at, new Date().toISOString()),
  };
}

export async function listRepositories(): Promise<RepositoryItem[]> {
  const raw = await fetchJson("/api/v1/repos");
  const arr = Array.isArray(raw)
    ? raw
    : Array.isArray(asRecord(raw).repositories)
      ? (asRecord(raw).repositories as unknown[])
      : Array.isArray(asRecord(raw).repos)
        ? (asRecord(raw).repos as unknown[])
        : [];
  return arr.map((item) => {
    const r = asRecord(item);
    return {
      id: asString(r.id) || asString(r.repo_id),
      installation_id: asString(r.installation_id),
      github_repo_id: asNumber(r.github_repo_id),
      full_name: asString(r.full_name, "unknown/repo"),
      is_enabled: asBool(r.is_enabled, true),
      strict_mode: asBool(r.strict_mode, false),
      egress_allowlist: asStringArray(r.egress_allowlist),
      created_at: asString(r.created_at) || undefined,
    };
  });
}

export async function updateRepositoryPolicy(
  repoId: string,
  payload: {
    is_enabled?: boolean;
    strict_mode?: boolean;
    egress_allowlist?: string[];
  },
): Promise<RepositoryItem> {
  const raw = asRecord(
    await fetchJson(`/api/v1/repos/${encodeURIComponent(repoId)}/policy`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  );
  return {
    id: asString(raw.id) || asString(raw.repo_id) || repoId,
    installation_id: asString(raw.installation_id),
    github_repo_id: asNumber(raw.github_repo_id),
    full_name: asString(raw.full_name, "unknown/repo"),
    is_enabled: asBool(raw.is_enabled, payload.is_enabled ?? true),
    strict_mode: asBool(raw.strict_mode, payload.strict_mode ?? false),
    egress_allowlist: asStringArray(raw.egress_allowlist ?? payload.egress_allowlist),
    created_at: asString(raw.created_at) || undefined,
  };
}

export function subscribeRunEvents(
  runId: string,
  handlers: {
    onEvent: (event: PipelineEvent) => void;
    onError: () => void;
  },
): () => void {
  const url = apiUrl(`/api/v1/runs/${encodeURIComponent(runId)}/events`);
  const source = new EventSource(url);
  let seqCounter = 0;

  const handlePayload = (rawData: string) => {
    try {
      const parsed: unknown = JSON.parse(rawData);
      seqCounter += 1;
      handlers.onEvent(normalizeEvent(parsed, seqCounter));
    } catch {
      // ignore heartbeat / non-JSON SSE comments
    }
  };

  source.onmessage = (evt) => handlePayload(evt.data);
  source.addEventListener("pipeline", (evt) => {
    if (evt instanceof MessageEvent && typeof evt.data === "string") {
      handlePayload(evt.data);
    }
  });
  source.addEventListener("event", (evt) => {
    if (evt instanceof MessageEvent && typeof evt.data === "string") {
      handlePayload(evt.data);
    }
  });
  source.onerror = () => {
    handlers.onError();
  };

  return () => {
    source.close();
  };
}

export function formatMs(ms?: number): string {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function formatRelativeTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  const diffSec = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export function safeExternalUrl(url?: string): string | null {
  if (!url) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}
