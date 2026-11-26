"""Async SQLite WAL persistence layer for Detonate."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite

SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS detonations (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    target_url TEXT NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    pr_title TEXT,
    pr_author TEXT,
    head_sha TEXT,
    base_sha TEXT,
    allow_pypi_fallback INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN (
        'queued', 'intaking', 'triaging', 'detonating',
        'rewinding_and_analyzing', 'awaiting_decision',
        'published', 'discarded', 'failed', 'timed_out'
    )),
    verdict TEXT CHECK (verdict IS NULL OR verdict IN (
        'NO_MALICIOUS_BEHAVIOR_OBSERVED',
        'SUSPICIOUS_BEHAVIOR_DETECTED',
        'MALICIOUS_BEHAVIOR_CONFIRMED',
        'INCONCLUSIVE'
    )),
    risk_level TEXT CHECK (risk_level IS NULL OR risk_level IN (
        'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'
    )),
    risk_score INTEGER CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),
    timings_json TEXT,
    triage_json TEXT,
    report_json TEXT,
    rewind_json TEXT,
    verdict_json TEXT,
    error_code TEXT,
    error_detail TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS detonation_events (
    detonation_id TEXT NOT NULL REFERENCES detonations(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    ts TEXT NOT NULL,
    phase TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload_json TEXT,
    PRIMARY KEY (detonation_id, seq)
);

CREATE TABLE IF NOT EXISTS approvals (
    detonation_id TEXT PRIMARY KEY REFERENCES detonations(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL CHECK (action IN ('post_comment', 'discard')),
    expected_head_sha TEXT NOT NULL,
    comment_body_sha256 TEXT,
    github_comment_id INTEGER,
    github_comment_url TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_detonations_created ON detonations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_detonations_pr ON detonations(repo_owner, repo_name, pr_number);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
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
            raise RuntimeError("Database not connected")
        return self._conn

    async def get_system_flag(self, key: str, default: str = "") -> str:
        cur = await self.conn.execute("SELECT value FROM system_state WHERE key = ?", (key,))
        row = await cur.fetchone()
        return str(row["value"]) if row else default

    async def set_system_flag(self, key: str, value: str) -> None:
        now = utc_now()
        await self.conn.execute(
            """
            INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (key, value, now),
        )
        await self.conn.commit()

    async def create_detonation(
        self,
        *,
        detonation_id: str,
        owner: str,
        target_url: str,
        repo_owner: str,
        repo_name: str,
        pr_number: int,
        allow_pypi_fallback: bool,
    ) -> None:
        now = utc_now()
        await self.conn.execute(
            """
            INSERT INTO detonations (
                id, owner, target_url, repo_owner, repo_name, pr_number,
                allow_pypi_fallback, state, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)
            """,
            (
                detonation_id,
                owner,
                target_url,
                repo_owner,
                repo_name,
                pr_number,
                1 if allow_pypi_fallback else 0,
                now,
                now,
            ),
        )
        await self.conn.commit()

    async def update_detonation(self, detonation_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = utc_now()
        cols = []
        vals = []
        for k, v in fields.items():
            cols.append(f"{k} = ?")
            if isinstance(v, (dict, list)):
                vals.append(json.dumps(v))
            else:
                vals.append(v)
        vals.append(detonation_id)
        sql = f"UPDATE detonations SET {', '.join(cols)} WHERE id = ?"
        await self.conn.execute(sql, vals)
        await self.conn.commit()

    async def append_event(
        self,
        detonation_id: str,
        *,
        phase: str,
        severity: str,
        kind: str,
        summary: str,
        payload: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        ts_val = ts or utc_now()
        payload_dict = payload or {}
        async with self._write_lock:
            cur = await self.conn.execute(
                "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM detonation_events WHERE detonation_id = ?",
                (detonation_id,),
            )
            row = await cur.fetchone()
            next_seq = int(row["max_seq"]) + 1
            await self.conn.execute(
                """
                INSERT INTO detonation_events (detonation_id, seq, ts, phase, severity, kind, summary, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (detonation_id, next_seq, ts_val, phase, severity, kind, summary, json.dumps(payload_dict)),
            )
            await self.conn.commit()
        return {
            "seq": next_seq,
            "ts": ts_val,
            "phase": phase,
            "severity": severity,
            "kind": kind,
            "summary": summary,
            "payload": payload_dict,
        }

    async def list_events(self, detonation_id: str, after_seq: int = 0) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT seq, ts, phase, severity, kind, summary, payload_json
            FROM detonation_events
            WHERE detonation_id = ? AND seq > ?
            ORDER BY seq ASC
            """,
            (detonation_id, after_seq),
        )
        rows = await cur.fetchall()
        out = []
        for r in rows:
            out.append({
                "seq": int(r["seq"]),
                "ts": r["ts"],
                "phase": r["phase"],
                "severity": r["severity"],
                "kind": r["kind"],
                "summary": r["summary"],
                "payload": json.loads(r["payload_json"]) if r["payload_json"] else {},
            })
        return out

    async def get_detonation(self, detonation_id: str) -> dict[str, Any] | None:
        cur = await self.conn.execute("SELECT * FROM detonations WHERE id = ?", (detonation_id,))
        row = await cur.fetchone()
        if not row:
            return None
        data = dict(row)
        data["allow_pypi_fallback"] = bool(data["allow_pypi_fallback"])
        data["timings_ms"] = json.loads(data["timings_json"]) if data["timings_json"] else None
        data["triage"] = json.loads(data["triage_json"]) if data["triage_json"] else None
        data["report"] = json.loads(data["report_json"]) if data["report_json"] else None
        data["rewind"] = json.loads(data["rewind_json"]) if data["rewind_json"] else None
        data["verdict_detail"] = json.loads(data["verdict_json"]) if data["verdict_json"] else None

        app_cur = await self.conn.execute("SELECT * FROM approvals WHERE detonation_id = ?", (detonation_id,))
        app_row = await app_cur.fetchone()
        data["approval"] = dict(app_row) if app_row else None
        data["events"] = await self.list_events(detonation_id)
        return data

    async def list_detonations(self, limit: int = 20) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT id, target_url, repo_owner, repo_name, pr_number, pr_title, pr_author,
                   head_sha, state, verdict, risk_level, risk_score, timings_json, created_at, completed_at
            FROM detonations
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = await cur.fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["timings_ms"] = json.loads(d.pop("timings_json")) if d.get("timings_json") else None
            out.append(d)
        return out

    async def latest_by_prs(self, keys: list[tuple[str, str, int]]) -> dict[tuple[str, str, int], dict[str, Any]]:
        if not keys:
            return {}
        cur = await self.conn.execute(
            """
            SELECT id, repo_owner, repo_name, pr_number, verdict, risk_level
            FROM detonations
            ORDER BY created_at DESC
            LIMIT 100
            """
        )
        rows = await cur.fetchall()
        wanted = set(keys)
        result: dict[tuple[str, str, int], dict[str, Any]] = {}
        for r in rows:
            k = (r["repo_owner"], r["repo_name"], int(r["pr_number"]))
            if k in wanted and k not in result:
                result[k] = dict(r)
        return result

    async def get_approval_by_idempotency(self, idempotency_key: str) -> dict[str, Any] | None:
        cur = await self.conn.execute("SELECT * FROM approvals WHERE idempotency_key = ?", (idempotency_key,))
        row = await cur.fetchone()
        return dict(row) if row else None

    async def record_approval(
        self,
        *,
        detonation_id: str,
        idempotency_key: str,
        action: str,
        expected_head_sha: str,
        comment_body_sha256: str | None,
        github_comment_id: int | None,
        github_comment_url: str | None,
        new_state: str,
    ) -> dict[str, Any]:
        now = utc_now()
        await self.conn.execute(
            """
            INSERT INTO approvals (
                detonation_id, idempotency_key, action, expected_head_sha,
                comment_body_sha256, github_comment_id, github_comment_url, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                detonation_id,
                idempotency_key,
                action,
                expected_head_sha,
                comment_body_sha256,
                github_comment_id,
                github_comment_url,
                now,
            ),
        )
        await self.conn.execute(
            "UPDATE detonations SET state = ?, updated_at = ? WHERE id = ?",
            (new_state, now, detonation_id),
        )
        await self.conn.commit()
        return {
            "detonation_id": detonation_id,
            "idempotency_key": idempotency_key,
            "action": action,
            "expected_head_sha": expected_head_sha,
            "comment_body_sha256": comment_body_sha256,
            "github_comment_id": github_comment_id,
            "github_comment_url": github_comment_url,
            "created_at": now,
        }
