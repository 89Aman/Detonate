import type {
  DetonationDetail,
  DetonationEventRecord,
  DetonationSummary,
  HealthStatus,
  InboxItem,
} from "../types";

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    ...init,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (!resp.ok) {
    let code = `HTTP_${resp.status}`;
    let detail = resp.statusText;
    try {
      const body = await resp.json();
      code = body.code || code;
      detail = typeof body.detail === "string" ? body.detail : Array.isArray(body.detail) ? body.detail.map((item: { msg: string }) => item.msg).join(". ") : detail;
    } catch {
      // ignore
    }
    throw new ApiError(resp.status, code, detail);
  }
  return (await resp.json()) as T;
}

export const api = {
  checkMe: () => requestJson<{ authenticated: boolean }>("/api/v1/auth/me"),
  login: (token: string) =>
    requestJson<{ authenticated: boolean }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  logout: () =>
    requestJson<{ authenticated: boolean }>("/api/v1/auth/logout", {
      method: "POST",
    }),
  getHealth: () => requestJson<HealthStatus>("/api/v1/health"),
  getInbox: (refresh = false) =>
    requestJson<InboxItem[]>(`/api/v1/inbox?refresh=${refresh ? "true" : "false"}`),
  listDetonations: () => requestJson<DetonationSummary[]>("/api/v1/detonations?limit=20"),
  getDetonation: (id: string) => requestJson<DetonationDetail>(`/api/v1/detonations/${id}`),
  startDetonation: (target_url: string, allow_pypi_fallback: boolean) =>
    requestJson<{ id: string; state: string; events_url: string }>("/api/v1/detonations", {
      method: "POST",
      body: JSON.stringify({ target_url, allow_pypi_fallback }),
    }),
  approveDetonation: (
    id: string,
    payload: { action: "post_comment" | "discard"; expected_head_sha: string; comment_markdown?: string },
    idempotencyKey: string,
  ) =>
    requestJson<{ state: string; comment_url: string | null; replayed: boolean }>(
      `/api/v1/detonations/${id}/approve`,
      {
        method: "POST",
        headers: { "Idempotency-Key": idempotencyKey },
        body: JSON.stringify(payload),
      },
    ),
};

export function subscribeEvents(
  detonationId: string,
  onEvent: (ev: DetonationEventRecord) => void,
  onDone: () => void,
): () => void {
  const es = new EventSource(`/api/v1/detonations/${detonationId}/events`, {
    withCredentials: true,
  });

  let finished = false;
  let errorCount = 0;

  const closeCleanly = () => {
    if (finished) return;
    finished = true;
    es.close();
    onDone();
  };

  const handleMessage = (rawEvent: MessageEvent) => {
    if (finished) return;
    errorCount = 0;
    try {
      const parsed = JSON.parse(rawEvent.data) as DetonationEventRecord;
      onEvent(parsed);
      if (
        parsed.kind === "verdict_ready" ||
        parsed.kind === "pipeline_error" ||
        parsed.kind === "wall_timeout"
      ) {
        closeCleanly();
      }
    } catch {
      // ignore malformed keepalive
    }
  };

  const eventTypes = [
    "intake_complete",
    "triage_complete",
    "extract_ok",
    "archive_rejected",
    "install_ok",
    "offline_cache_miss",
    "pypi_fallback_start",
    "sinkhole_canary_leak",
    "sinkhole_egress_attempt",
    "suspicious_execve",
    "raw_socket_connect",
    "destructive_unlink",
    "sensitive_file_read",
    "workspace_delete",
    "subprocess_spawn",
    "socket_connect",
    "gateway_proof",
    "fs_blast",
    "stage_timeout",
    "rewind_verified",
    "chamber_quarantined",
    "verdict_ready",
    "pipeline_error",
    "wall_timeout",
  ];
  for (const t of eventTypes) {
    es.addEventListener(t, handleMessage as EventListener);
  }
  es.addEventListener("stream_end", () => closeCleanly());
  es.onmessage = handleMessage;
  es.onerror = () => {
    if (finished) return;
    errorCount += 1;
    if (errorCount >= 2 || es.readyState === EventSource.CLOSED) {
      closeCleanly();
    }
  };

  return () => {
    finished = true;
    es.close();
  };
}
