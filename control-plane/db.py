"""Async SQLite WAL persistence layer with serialized write lock."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    base_sha TEXT NOT NULL DEFAULT '',
    pr_title TEXT NOT NULL DEFAULT '',
    pr_author TEXT NOT NULL DEFAULT '',
    author_association TEXT NOT NULL DEFAULT 'NONE',
    is_fork INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN (
        'queued', 'triaging', 'detonating', 'analyzing',
        'completed', 'failed', 'timed_out'
    )),
    verdict TEXT CHECK (verdict IS NULL OR verdict IN ('PASS', 'WARN', 'BLOCK')),
    policy_locked INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),
    correlation_id TEXT NOT NULL DEFAULT '',
    triage_json TEXT,
    telemetry_json TEXT,
    policy_json TEXT,
    verdict_json TEXT,
    timings_json TEXT,
    error_code TEXT,
    error_detail TEXT,
    github_check_run_id INTEGER,
    github_comment_id INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS run_events (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    stage TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    event_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    delivery_id TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (repo, pr_number, head_sha)
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS installations (
    id TEXT PRIMARY KEY,
    owner_uid TEXT NOT NULL,
    account_login TEXT NOT NULL DEFAULT '',
    member_uids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS byok_vault_keys (
    installation_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    wrapped_dek_b64 TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    encrypted_key_b64 TEXT NOT NULL,
    last4 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (installation_id, provider)
);

CREATE TABLE IF NOT EXISTS repositories (
    id TEXT PRIMARY KEY,
    installation_id TEXT NOT NULL,
    owner_uid TEXT NOT NULL,
    full_name TEXT NOT NULL,
    github_repo_id TEXT NOT NULL DEFAULT '0',
    member_uids_json TEXT NOT NULL DEFAULT '[]',
    is_enabled INTEGER NOT NULL DEFAULT 1,
    strict_mode INTEGER NOT NULL DEFAULT 0,
    egress_allowlist_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pr_findings (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    agent TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    line_start INTEGER,
    line_end INTEGER,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.8,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    suggested_patch TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'STATIC',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sandbox_logs (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    log_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_repo_pr ON runs(repo, pr_number, head_sha);
CREATE INDEX IF NOT EXISTS idx_installations_owner ON installations(owner_uid);
CREATE INDEX IF NOT EXISTS idx_repos_owner ON repositories(owner_uid);
CREATE INDEX IF NOT EXISTS idx_pr_findings_run ON pr_findings(run_id);
CREATE INDEX IF NOT EXISTS idx_sandbox_logs_run ON sandbox_logs(run_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_idempotency_delivery
    ON idempotency_keys(delivery_id) WHERE delivery_id IS NOT NULL;
"""

_UPDATABLE_RUN_COLUMNS = frozenset(
    {
        "base_sha",
        "pr_title",
        "pr_author",
        "author_association",
        "is_fork",
        "state",
        "verdict",
        "policy_locked",
        "risk_score",
        "correlation_id",
        "triage_json",
        "telemetry_json",
        "policy_json",
        "verdict_json",
        "timings_json",
        "error_code",
        "error_detail",
        "github_check_run_id",
        "github_comment_id",
        "completed_at",
    }
)


def utc_now() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


class Database:
    """Async SQLite WAL store with serialized write lock for all mutations."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()

    async def connect(self) -> None:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(SCHEMA_SQL)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database not connected; call connect() first.")
        return self._conn

    # ------------------------------------------------------------------
    # System State (including chamber_quarantined)
    # ------------------------------------------------------------------

    async def get_system_flag(self, key: str, default: str = "") -> str:
        cur = await self.conn.execute("SELECT value FROM system_state WHERE key = ?", (key,))
        row = await cur.fetchone()
        return str(row["value"]) if row else default

    async def set_system_flag(self, key: str, value: str) -> None:
        now = utc_now()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, now),
            )
            await self.conn.commit()

    async def is_chamber_quarantined(self) -> bool:
        val = await self.get_system_flag("chamber_quarantined", "false")
        return val.strip().lower() in {"1", "true", "yes"}

    async def set_chamber_quarantined(self, quarantined: bool, reason: str = "") -> None:
        now = utc_now()
        flag_val = "true" if quarantined else "false"
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                ("chamber_quarantined", flag_val, now),
            )
            await self.conn.execute(
                """
                INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                ("chamber_quarantine_reason", reason, now),
            )
            await self.conn.commit()

    # ------------------------------------------------------------------
    # Runs CRUD
    # ------------------------------------------------------------------

    async def create_run(
        self,
        *,
        run_id: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        base_sha: str = "",
        pr_title: str = "",
        pr_author: str = "",
        author_association: str = "NONE",
        is_fork: bool = False,
        correlation_id: str = "",
    ) -> None:
        now = utc_now()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO runs (
                    id, repo, pr_number, head_sha, base_sha, pr_title, pr_author,
                    author_association, is_fork, state, correlation_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?)
                """,
                (
                    run_id,
                    repo,
                    pr_number,
                    head_sha,
                    base_sha,
                    pr_title,
                    pr_author,
                    author_association,
                    1 if is_fork else 0,
                    correlation_id,
                    now,
                    now,
                ),
            )
            await self.conn.commit()

    async def update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        invalid = set(fields) - _UPDATABLE_RUN_COLUMNS
        if invalid:
            raise ValueError(f"Attempted to update non-allowlisted column(s): {sorted(invalid)}")

        cols: list[str] = []
        vals: list[Any] = []
        for col, val in fields.items():
            cols.append(f"{col} = ?")
            if isinstance(val, (dict, list)):
                vals.append(json.dumps(val))
            elif isinstance(val, bool) and col in {"is_fork", "policy_locked"}:
                vals.append(1 if val else 0)
            else:
                vals.append(val)

        cols.append("updated_at = ?")
        vals.append(utc_now())
        vals.append(run_id)

        sql = f"UPDATE runs SET {', '.join(cols)} WHERE id = ?"
        async with self._write_lock:
            await self.conn.execute(sql, vals)
            await self.conn.commit()

    async def get_run(self, run_id: str) -> dict[str, Any] | None:
        cur = await self.conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,))
        row = await cur.fetchone()
        if not row:
            return None
        data = dict(row)
        data["is_fork"] = bool(data["is_fork"])
        data["policy_locked"] = bool(data["policy_locked"])
        data["triage"] = json.loads(data["triage_json"]) if data["triage_json"] else None
        data["telemetry"] = json.loads(data["telemetry_json"]) if data["telemetry_json"] else None
        data["policy"] = json.loads(data["policy_json"]) if data["policy_json"] else None
        data["verdict_detail"] = json.loads(data["verdict_json"]) if data["verdict_json"] else None
        data["timings_ms"] = json.loads(data["timings_json"]) if data["timings_json"] else None
        data["events"] = await self.list_events(run_id)
        return data

    async def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT id, repo, pr_number, head_sha, pr_title, pr_author, state,
                   verdict, policy_locked, risk_score, timings_json, created_at, completed_at
            FROM runs
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = await cur.fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["policy_locked"] = bool(item["policy_locked"])
            timings_raw = item.pop("timings_json", None)
            item["timings_ms"] = json.loads(timings_raw) if timings_raw else None
            out.append(item)
        return out

    # ------------------------------------------------------------------
    # Run Events (Timeline / SSE)
    # ------------------------------------------------------------------

    async def append_event(
        self,
        run_id: str,
        *,
        stage: str,
        severity: str,
        event_type: str,
        summary: str,
        payload: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        ts_val = ts or utc_now()
        payload_dict = payload or {}
        async with self._write_lock:
            cur = await self.conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM run_events WHERE run_id = ?",
                (run_id,),
            )
            row = await cur.fetchone()
            next_seq = int(row["max_seq"]) + 1 if row else 1
            await self.conn.execute(
                """
                INSERT INTO run_events (run_id, seq, ts, stage, severity, event_type, summary, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, next_seq, ts_val, stage, severity, event_type, summary, json.dumps(payload_dict)),
            )
            await self.conn.commit()
        return {
            "seq": next_seq,
            "ts": ts_val,
            "stage": stage,
            "severity": severity,
            "event_type": event_type,
            "summary": summary,
            "payload": payload_dict,
        }

    async def list_events(self, run_id: str, after_seq: int = 0) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT seq, ts, stage, severity, event_type, summary, payload_json
            FROM run_events
            WHERE run_id = ? AND seq > ?
            ORDER BY seq ASC
            """,
            (run_id, after_seq),
        )
        rows = await cur.fetchall()
        return [
            {
                "seq": int(r["seq"]),
                "ts": r["ts"],
                "stage": r["stage"],
                "severity": r["severity"],
                "event_type": r["event_type"],
                "summary": r["summary"],
                "payload": json.loads(r["payload_json"]) if r["payload_json"] else {},
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Commit-SHA Idempotency Keys
    # ------------------------------------------------------------------

    async def get_idempotency_record(
        self, repo: str, pr_number: int, head_sha: str
    ) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            """
            SELECT repo, pr_number, head_sha, run_id, delivery_id, status, created_at, updated_at
            FROM idempotency_keys
            WHERE repo = ? AND pr_number = ? AND head_sha = ?
            """,
            (repo, pr_number, head_sha),
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    async def get_idempotency_by_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            """
            SELECT repo, pr_number, head_sha, run_id, delivery_id, status, created_at, updated_at
            FROM idempotency_keys
            WHERE delivery_id = ?
            """,
            (delivery_id,),
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    async def record_idempotency_key(
        self,
        *,
        repo: str,
        pr_number: int,
        head_sha: str,
        run_id: str,
        delivery_id: str | None = None,
        status: str = "active",
    ) -> None:
        now = utc_now()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO idempotency_keys (
                    repo, pr_number, head_sha, run_id, delivery_id, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(repo, pr_number, head_sha) DO UPDATE SET
                    run_id = excluded.run_id,
                    delivery_id = COALESCE(excluded.delivery_id, idempotency_keys.delivery_id),
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (repo, pr_number, head_sha, run_id, delivery_id, status, now, now),
            )
            await self.conn.commit()

    async def update_idempotency_status(
        self, repo: str, pr_number: int, head_sha: str, status: str
    ) -> None:
        now = utc_now()
        async with self._write_lock:
            await self.conn.execute(
                """
                UPDATE idempotency_keys
                SET status = ?, updated_at = ?
                WHERE repo = ? AND pr_number = ? AND head_sha = ?
                """,
                (status, now, repo, pr_number, head_sha),
            )
            await self.conn.commit()

    # ------------------------------------------------------------------
    # Installations, Repositories, BYOK Vault, Findings & Sandbox Logs
    # ------------------------------------------------------------------

    async def upsert_installation(
        self,
        *,
        installation_id: str,
        owner_uid: str,
        account_login: str = "",
        member_uids: list[str] | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        members = member_uids if member_uids is not None else [owner_uid]
        members_json = json.dumps(members)
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO installations (
                    id, owner_uid, account_login, member_uids_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    owner_uid = excluded.owner_uid,
                    account_login = CASE WHEN excluded.account_login != '' THEN excluded.account_login ELSE installations.account_login END,
                    member_uids_json = excluded.member_uids_json,
                    updated_at = excluded.updated_at
                """,
                (installation_id, owner_uid, account_login, members_json, now, now),
            )
            await self.conn.commit()
        result = await self.get_installation(installation_id)
        return result or {
            "id": installation_id,
            "owner_uid": owner_uid,
            "account_login": account_login,
            "member_uids": members,
            "created_at": now,
            "updated_at": now,
        }

    async def list_installations_for_user(self, uid: str) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            "SELECT * FROM installations ORDER BY created_at DESC",
        )
        rows = await cur.fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            members = json.loads(item.pop("member_uids_json", "[]"))
            item["member_uids"] = members
            if item["owner_uid"] == uid or uid in members:
                out.append(item)
        return out

    async def get_installation(self, installation_id: str) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            "SELECT * FROM installations WHERE id = ?",
            (installation_id,),
        )
        row = await cur.fetchone()
        if not row:
            return None
        item = dict(row)
        item["member_uids"] = json.loads(item.pop("member_uids_json", "[]"))
        return item

    async def upsert_repository(
        self,
        *,
        repo_id: str,
        installation_id: str,
        full_name: str,
        owner_uid: str,
        github_repo_id: int | str = 0,
        member_uids: list[str] | None = None,
        is_enabled: bool = True,
        strict_mode: bool = False,
        egress_allowlist: list[str] | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        members = member_uids if member_uids is not None else [owner_uid]
        members_json = json.dumps(members)
        allowlist_json = json.dumps(egress_allowlist or [])
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO repositories (
                    id, installation_id, owner_uid, full_name, github_repo_id, member_uids_json,
                    is_enabled, strict_mode, egress_allowlist_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    installation_id = excluded.installation_id,
                    owner_uid = excluded.owner_uid,
                    full_name = excluded.full_name,
                    github_repo_id = excluded.github_repo_id,
                    member_uids_json = excluded.member_uids_json,
                    is_enabled = excluded.is_enabled,
                    strict_mode = excluded.strict_mode,
                    egress_allowlist_json = excluded.egress_allowlist_json,
                    updated_at = excluded.updated_at
                """,
                (
                    repo_id,
                    installation_id,
                    owner_uid,
                    full_name,
                    str(github_repo_id),
                    members_json,
                    1 if is_enabled else 0,
                    1 if strict_mode else 0,
                    allowlist_json,
                    now,
                    now,
                ),
            )
            await self.conn.commit()
        cur = await self.conn.execute("SELECT * FROM repositories WHERE id = ?", (repo_id,))
        row = await cur.fetchone()
        if not row:
            return {
                "id": repo_id,
                "installation_id": installation_id,
                "owner_uid": owner_uid,
                "full_name": full_name,
                "github_repo_id": github_repo_id,
                "member_uids": members,
                "is_enabled": is_enabled,
                "strict_mode": strict_mode,
                "egress_allowlist": egress_allowlist or [],
                "created_at": now,
                "updated_at": now,
            }
        data = dict(row)
        data["is_enabled"] = bool(data["is_enabled"])
        data["strict_mode"] = bool(data["strict_mode"])
        data["member_uids"] = json.loads(data.pop("member_uids_json", "[]"))
        data["egress_allowlist"] = json.loads(data.pop("egress_allowlist_json", "[]"))
        return data

    async def list_repositories_for_user(self, uid: str) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            "SELECT * FROM repositories ORDER BY full_name ASC",
        )
        rows = await cur.fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            members = json.loads(item.pop("member_uids_json", "[]"))
            item["member_uids"] = members
            if item["owner_uid"] == uid or uid in members:
                item["is_enabled"] = bool(item["is_enabled"])
                item["strict_mode"] = bool(item["strict_mode"])
                item["egress_allowlist"] = json.loads(item.pop("egress_allowlist_json", "[]"))
                out.append(item)
        return out

    async def update_repository_policy(
        self,
        repo_id: str,
        *,
        is_enabled: bool | None = None,
        strict_mode: bool | None = None,
        egress_allowlist: list[str] | None = None,
    ) -> dict[str, Any] | None:
        cur = await self.conn.execute("SELECT * FROM repositories WHERE id = ?", (repo_id,))
        existing = await cur.fetchone()
        if not existing:
            return None

        updates: list[str] = []
        vals: list[Any] = []
        if is_enabled is not None:
            updates.append("is_enabled = ?")
            vals.append(1 if is_enabled else 0)
        if strict_mode is not None:
            updates.append("strict_mode = ?")
            vals.append(1 if strict_mode else 0)
        if egress_allowlist is not None:
            updates.append("egress_allowlist_json = ?")
            vals.append(json.dumps(egress_allowlist))
        updates.append("updated_at = ?")
        vals.append(utc_now())
        vals.append(repo_id)

        async with self._write_lock:
            await self.conn.execute(
                f"UPDATE repositories SET {', '.join(updates)} WHERE id = ?",
                vals,
            )
            await self.conn.commit()

        cur = await self.conn.execute("SELECT * FROM repositories WHERE id = ?", (repo_id,))
        row = await cur.fetchone()
        if not row:
            return None
        data = dict(row)
        data["is_enabled"] = bool(data["is_enabled"])
        data["strict_mode"] = bool(data["strict_mode"])
        data["member_uids"] = json.loads(data.pop("member_uids_json", "[]"))
        data["egress_allowlist"] = json.loads(data.pop("egress_allowlist_json", "[]"))
        return data

    async def upsert_vault_key(
        self,
        *,
        installation_id: str,
        provider: str,
        wrapped_dek_b64: str,
        encrypted_key_b64: str,
        nonce_b64: str,
        last4: str,
        key_version: int = 1,
    ) -> dict[str, Any]:
        now = utc_now()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO byok_vault_keys (
                    installation_id, provider, wrapped_dek_b64, nonce_b64, encrypted_key_b64,
                    last4, status, key_version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                ON CONFLICT(installation_id, provider) DO UPDATE SET
                    wrapped_dek_b64 = excluded.wrapped_dek_b64,
                    nonce_b64 = excluded.nonce_b64,
                    encrypted_key_b64 = excluded.encrypted_key_b64,
                    last4 = excluded.last4,
                    status = 'active',
                    key_version = byok_vault_keys.key_version + 1,
                    updated_at = excluded.updated_at
                """,
                (installation_id, provider, wrapped_dek_b64, nonce_b64, encrypted_key_b64, last4, key_version, now, now),
            )
            await self.conn.commit()
        record = await self.get_vault_key(installation_id, provider)
        return record or {
            "installation_id": installation_id,
            "provider": provider,
            "last4": last4,
            "status": "active",
            "key_version": key_version,
            "created_at": now,
            "updated_at": now,
        }

    async def list_vault_keys(self, installation_id: str) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT installation_id, provider, last4, status, key_version, created_at, updated_at
            FROM byok_vault_keys
            WHERE installation_id = ?
            ORDER BY provider ASC
            """,
            (installation_id,),
        )
        rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def get_vault_key(self, installation_id: str, provider: str) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            """
            SELECT installation_id, provider, wrapped_dek_b64, nonce_b64, encrypted_key_b64,
                   last4, status, key_version, created_at, updated_at
            FROM byok_vault_keys
            WHERE installation_id = ? AND provider = ?
            """,
            (installation_id, provider),
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    async def save_pr_findings(self, run_id: str, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return
        now = utc_now()
        async with self._write_lock:
            for idx, item in enumerate(findings):
                fid = str(item.get("id") or f"{run_id}_finding_{idx}")
                await self.conn.execute(
                    """
                    INSERT OR REPLACE INTO pr_findings (
                        id, run_id, agent, file_path, line_start, line_end,
                        severity, confidence, category, title, explanation, suggested_patch, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fid,
                        run_id,
                        str(item.get("agent", "")),
                        str(item.get("file_path") or ""),
                        item.get("line_start"),
                        item.get("line_end"),
                        str(item.get("severity", "MEDIUM")),
                        float(item.get("confidence", 0.8)),
                        str(item.get("category", "general")),
                        str(item.get("title", "")),
                        str(item.get("explanation") or item.get("evidence") or ""),
                        str(item.get("suggested_patch") or item.get("remediation") or ""),
                        str(item.get("source", "STATIC")),
                        now,
                    ),
                )
            await self.conn.commit()

    async def save_sandbox_logs(self, run_id: str, logs: list[dict[str, Any]]) -> None:
        if not logs:
            return
        now = utc_now()
        async with self._write_lock:
            for idx, entry in enumerate(logs):
                lid = str(entry.get("id") or f"{run_id}_log_{idx}")
                log_type = str(entry.get("log_type") or "telemetry")
                await self.conn.execute(
                    """
                    INSERT OR REPLACE INTO sandbox_logs (id, run_id, log_type, payload_json, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (lid, run_id, log_type, json.dumps(entry), now),
                )
            await self.conn.commit()

    async def upload_forensic_bundle(
        self, installation_id: str, run_id: str, bundle_bytes: bytes
    ) -> str | None:
        """Upload forensic bundle to object storage (no-op returning None in SQLite mode)."""
        _ = (installation_id, run_id, bundle_bytes)
        return None
