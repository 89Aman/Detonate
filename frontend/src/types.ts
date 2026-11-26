export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type RunState =
  | "queued"
  | "intaking"
  | "triaging"
  | "detonating"
  | "rewinding_and_analyzing"
  | "awaiting_decision"
  | "published"
  | "discarded"
  | "failed"
  | "timed_out";

export type VerdictKind =
  | "NO_MALICIOUS_BEHAVIOR_OBSERVED"
  | "SUSPICIOUS_BEHAVIOR_DETECTED"
  | "MALICIOUS_BEHAVIOR_CONFIRMED"
  | "INCONCLUSIVE";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | "UNKNOWN";

export interface HealthStatus {
  ok: boolean;
  ctrl_sprite: string;
  chamber_sprite: string;
  pristine_base_checkpoint_id: string;
  chamber_quarantined: boolean;
  github_connector_ok: boolean;
  openrouter_connector_ok: boolean;
  github_user: string | null;
  detail: string;
}

export interface InboxItem {
  repo_owner: string;
  repo_name: string;
  pr_number: number;
  title: string;
  author: string;
  html_url: string;
  updated_at: string;
  source: "review_requested" | "owned_repo";
  last_detonation_id: string | null;
  last_verdict: VerdictKind | null;
  last_risk_level: RiskLevel | null;
}

export interface DetonationEventRecord {
  seq: number;
  ts: string;
  phase: string;
  severity: Severity;
  kind: string;
  summary: string;
  payload: Record<string, unknown>;
}

export interface SinkholeIntercept {
  ts: string;
  method: string;
  scheme: "http" | "https";
  host: string;
  port: number;
  path: string;
  telemetry_mode: "plaintext_http" | "decrypted_mitm" | "sni_only";
  headers_redacted: Record<string, string>;
  body_excerpt: string;
  matched_canaries: string[];
  note: string | null;
}

export interface SyscallAlert {
  kind: "suspicious_execve" | "raw_socket_connect" | "destructive_unlink";
  severity: Severity;
  detail: string;
}

export interface PythonAuditAlert {
  ts: string | null;
  kind: "sensitive_file_read" | "subprocess_spawn" | "workspace_delete" | "socket_connect";
  severity: Severity;
  path: string | null;
  source: string | null;
  detail: string;
}

export interface FsBlastDiff {
  added: string[];
  modified: { path: string; before_sha256: string; after_sha256: string }[];
  deleted: string[];
  persistence_hits: string[];
}

export interface GatewayIsolationProof {
  provider: "github";
  status_code: number | null;
  isolated: boolean;
  detail: string;
}

export interface ForensicReport {
  schema_version: string;
  mode: "offline_locked" | "pypi_fallback_then_locked";
  timings_ms: Record<string, number>;
  install: Record<string, unknown>;
  tests: Record<string, unknown>;
  gateway_isolation_proof: GatewayIsolationProof;
  sinkhole_intercepts: SinkholeIntercept[];
  syscall_alerts: SyscallAlert[];
  python_audit_alerts: PythonAuditAlert[];
  fs_blast_diff: FsBlastDiff;
  canary_leaked_in_stdout: boolean;
  logs: { install_tail?: string; exec_tail?: string; truncated?: boolean };
}

export interface RewindProof {
  checkpoint_id: string;
  restore_ms: number;
  sentinel_verified: boolean;
  expected_sentinel_sha256: string;
  observed_sentinel_sha256: string | null;
  deleted_files_restored: boolean;
  persistence_removed: boolean;
}

export interface ForensicVerdict {
  verdict: VerdictKind;
  risk_level: RiskLevel;
  risk_score: number;
  scope_disclaimer: string;
  executive_summary: string;
  attack_chain: string[];
  prompt_injection_detected: boolean;
  prompt_injection_evidence: string[];
  recommended_action: string;
  draft_github_comment_md: string;
  floor_override_applied: boolean;
  llm_model: string;
  llm_ms: number;
}

export interface TriageResult {
  plan: {
    steps: string[];
    targeted_test_files: string[];
    import_modules: string[];
    watch_files: string[];
  };
  static_flags: { severity: Severity; kind: string; file: string; detail: string }[];
  prompt_injection_patterns: string[];
  compact_diff_excerpt: string;
  diff_truncated: boolean;
  triage_ms: number;
}

export interface ApprovalRecord {
  idempotency_key: string;
  action: "post_comment" | "discard";
  expected_head_sha: string;
  github_comment_id: number | null;
  github_comment_url: string | null;
  created_at: string;
}

export interface DetonationSummary {
  id: string;
  target_url: string;
  repo_owner: string;
  repo_name: string;
  pr_number: number;
  pr_title: string | null;
  pr_author: string | null;
  head_sha: string | null;
  state: RunState;
  verdict: VerdictKind | null;
  risk_level: RiskLevel | null;
  risk_score: number | null;
  timings_ms: Record<string, number> | null;
  created_at: string;
  completed_at: string | null;
}

export interface DetonationDetail extends DetonationSummary {
  owner: string;
  base_sha: string | null;
  allow_pypi_fallback: boolean;
  triage: TriageResult | null;
  report: ForensicReport | null;
  rewind: RewindProof | null;
  verdict_detail: ForensicVerdict | null;
  approval: ApprovalRecord | null;
  error_code: string | null;
  error_detail: string | null;
  events: DetonationEventRecord[];
}
