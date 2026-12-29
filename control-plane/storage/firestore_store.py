"""Cloud Firestore & Firebase Storage persistence implementation."""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

try:
    import firebase_admin
    from firebase_admin import credentials as fb_credentials
    from firebase_admin import firestore as fb_firestore
    from firebase_admin import storage as fb_storage
except ImportError:  # pragma: no cover - optional dependency in local SQLite mode
    firebase_admin = None  # type: ignore[assignment]
    fb_credentials = None  # type: ignore[assignment]
    fb_firestore = None  # type: ignore[assignment]
    fb_storage = None  # type: ignore[assignment]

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
        "triage_tier",
        "summary_headline",
        "forensic_bundle_url",
        "installation_id",
        "repository_id",
        "owner_uid",
        "member_uids",
    }
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _maybe_load_json(val: Any) -> Any:
    if isinstance(val, str):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            return val
    return val


def _idempotency_doc_id(repo: str, pr_number: int, head_sha: str) -> str:
    raw = f"{repo}:{pr_number}:{head_sha}".encode()
    return hashlib.sha256(raw).hexdigest()


def _merge_members(owner_uid: str, member_uids: list[str] | None) -> list[str]:
    seen: list[str] = []
    for uid in [owner_uid, *(member_uids or [])]:
        cleaned = uid.strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    return seen


class FirestoreStore:
    """Async wrapper over synchronous firebase_admin Firestore & Storage SDKs."""

    def __init__(
        self,
        *,
        project_id: str = "",
        storage_bucket: str = "",
        credentials_path: str = "",
    ) -> None:
        self.project_id = project_id
        self.storage_bucket = storage_bucket
        self.credentials_path = credentials_path
        self._db: Any = None
        self._bucket: Any = None

    async def connect(self) -> None:
        if firebase_admin is None or fb_firestore is None:
            raise RuntimeError(
                "firebase-admin is not installed. Install firebase-admin>=6.6.0 to use FirestoreStore."
            )

        def _init() -> tuple[Any, Any]:
            if not firebase_admin._apps:
                options: dict[str, Any] = {}
                if self.project_id:
                    options["projectId"] = self.project_id
                if self.storage_bucket:
                    options["storageBucket"] = self.storage_bucket
                cred = fb_credentials.Certificate(self.credentials_path) if self.credentials_path else None
                firebase_admin.initialize_app(credential=cred, options=options or None)
            db_client = fb_firestore.client()
            bucket = fb_storage.bucket(self.storage_bucket) if (fb_storage and self.storage_bucket) else None
            return db_client, bucket

        self._db, self._bucket = await asyncio.to_thread(_init)

    async def close(self) -> None:
        self._db = None
        self._bucket = None

    @property
    def db(self) -> Any:
        if self._db is None:
            raise RuntimeError("FirestoreStore not connected; call connect() first.")
        return self._db

    # ------------------------------------------------------------------
    # System State
    # ------------------------------------------------------------------

    async def is_chamber_quarantined(self) -> bool:
        def _get() -> bool:
            snap = self.db.collection("system_state").document("chamber_quarantined").get()
            if not snap.exists:
                return False
            data = snap.to_dict() or {}
            val = str(data.get("value", "false")).strip().lower()
            return val in {"1", "true", "yes"}

        return await asyncio.to_thread(_get)

    async def set_chamber_quarantined(self, quarantined: bool, reason: str = "") -> None:
        now = _utc_now()
        flag_val = "true" if quarantined else "false"

        def _set() -> None:
            batch = self.db.batch()
            ref_flag = self.db.collection("system_state").document("chamber_quarantined")
            ref_reason = self.db.collection("system_state").document("chamber_quarantine_reason")
            batch.set(ref_flag, {"key": "chamber_quarantined", "value": flag_val, "updated_at": now})
            batch.set(ref_reason, {"key": "chamber_quarantine_reason", "value": reason, "updated_at": now})
            batch.commit()

        await asyncio.to_thread(_set)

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
        installation_id: str = "",
        repository_id: str = "",
        owner_uid: str = "",
        member_uids: list[str] | None = None,
    ) -> None:
        now = _utc_now()
        doc: dict[str, Any] = {
            "id": run_id,
            "repo": repo,
            "pr_number": pr_number,
            "head_sha": head_sha,
            "base_sha": base_sha,
            "pr_title": pr_title,
            "pr_author": pr_author,
            "author_association": author_association,
            "is_fork": bool(is_fork),
            "state": "queued",
            "verdict": None,
            "policy_locked": False,
            "risk_score": None,
            "correlation_id": correlation_id,
            "installation_id": installation_id,
            "repository_id": repository_id,
            "owner_uid": owner_uid,
            "member_uids": _merge_members(owner_uid, member_uids),
            "triage_json": None,
            "telemetry_json": None,
            "policy_json": None,
            "verdict_json": None,
            "timings_json": None,
            "error_code": None,
            "error_detail": None,
            "github_check_run_id": None,
            "github_comment_id": None,
            "created_at": now,
            "updated_at": now,
            "completed_at": None,
        }

        def _create() -> None:
            self.db.collection("pr_runs").document(run_id).set(doc)

        await asyncio.to_thread(_create)

    async def update_run(self, run_id: str, **fields: Any) -> None:
        if not fields:
            return
        invalid = set(fields) - _UPDATABLE_RUN_COLUMNS
        if invalid:
            raise ValueError(f"Attempted to update non-allowlisted column(s): {sorted(invalid)}")

        payload: dict[str, Any] = {}
        for key, val in fields.items():
            if isinstance(val, (dict, list)) and key.endswith("_json"):
                payload[key] = json.dumps(val)
            elif key in {"is_fork", "policy_locked"}:
                payload[key] = bool(val)
            else:
                payload[key] = val
        payload["updated_at"] = _utc_now()

        def _update() -> None:
            self.db.collection("pr_runs").document(run_id).update(payload)

        await asyncio.to_thread(_update)

    async def get_run(self, run_id: str) -> dict[str, Any] | None:
        def _get() -> dict[str, Any] | None:
            snap = self.db.collection("pr_runs").document(run_id).get()
            if not snap.exists:
                return None
            return snap.to_dict()

        data = await asyncio.to_thread(_get)
        if data is None:
            return None

        data["is_fork"] = bool(data.get("is_fork", False))
        data["policy_locked"] = bool(data.get("policy_locked", False))
        data["triage"] = _maybe_load_json(data.get("triage_json"))
        data["telemetry"] = _maybe_load_json(data.get("telemetry_json"))
        data["policy"] = _maybe_load_json(data.get("policy_json"))
        data["verdict_detail"] = _maybe_load_json(data.get("verdict_json"))
        data["timings_ms"] = _maybe_load_json(data.get("timings_json"))
        data["events"] = await self.list_events(run_id)
        return data

    async def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        def _list() -> list[dict[str, Any]]:
            query = (
                self.db.collection("pr_runs")
                .order_by("created_at", direction=fb_firestore.Query.DESCENDING)
                .limit(limit)
            )
            return [doc.to_dict() for doc in query.stream()]

        rows = await asyncio.to_thread(_list)
        out: list[dict[str, Any]] = []
        for row in rows:
            timings_raw = row.pop("timings_json", None)
            row["policy_locked"] = bool(row.get("policy_locked", False))
            row["timings_ms"] = _maybe_load_json(timings_raw)
            out.append(row)
        return out

    # ------------------------------------------------------------------
    # Run Events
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
        ts_val = ts or _utc_now()
        payload_dict = payload or {}

        def _append() -> dict[str, Any]:
            events_col = self.db.collection("pr_runs").document(run_id).collection("events")
            latest = list(
                events_col.order_by("seq", direction=fb_firestore.Query.DESCENDING).limit(1).stream()
            )
            next_seq = int(latest[0].to_dict().get("seq", 0)) + 1 if latest else 1
            event_doc = {
                "seq": next_seq,
                "ts": ts_val,
                "stage": stage,
                "severity": severity,
                "event_type": event_type,
                "summary": summary,
                "payload": payload_dict,
            }
            events_col.document(f"{next_seq:08d}").set(event_doc)
            return event_doc

        return await asyncio.to_thread(_append)

    async def list_events(self, run_id: str, after_seq: int = 0) -> list[dict[str, Any]]:
        def _list() -> list[dict[str, Any]]:
            events_col = self.db.collection("pr_runs").document(run_id).collection("events")
            query = events_col.where("seq", ">", after_seq).order_by("seq")
            return [doc.to_dict() for doc in query.stream()]

        return await asyncio.to_thread(_list)

    # ------------------------------------------------------------------
    # Idempotency Keys
    # ------------------------------------------------------------------

    async def get_idempotency_record(
        self, repo: str, pr_number: int, head_sha: str
    ) -> dict[str, Any] | None:
        doc_id = _idempotency_doc_id(repo, pr_number, head_sha)

        def _get() -> dict[str, Any] | None:
            snap = self.db.collection("idempotency_keys").document(doc_id).get()
            return snap.to_dict() if snap.exists else None

        return await asyncio.to_thread(_get)

    async def get_idempotency_by_delivery(self, delivery_id: str) -> dict[str, Any] | None:
        def _get() -> dict[str, Any] | None:
            docs = list(
                self.db.collection("idempotency_keys")
                .where("delivery_id", "==", delivery_id)
                .limit(1)
                .stream()
            )
            return docs[0].to_dict() if docs else None

        return await asyncio.to_thread(_get)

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
        doc_id = _idempotency_doc_id(repo, pr_number, head_sha)
        now = _utc_now()

        def _upsert() -> None:
            ref = self.db.collection("idempotency_keys").document(doc_id)
            snap = ref.get()
            existing = snap.to_dict() if snap.exists else {}
            ref.set(
                {
                    "repo": repo,
                    "pr_number": pr_number,
                    "head_sha": head_sha,
                    "run_id": run_id,
                    "delivery_id": delivery_id if delivery_id is not None else existing.get("delivery_id"),
                    "status": status,
                    "created_at": existing.get("created_at", now),
                    "updated_at": now,
                }
            )

        await asyncio.to_thread(_upsert)

    async def update_idempotency_status(
        self, repo: str, pr_number: int, head_sha: str, status: str
    ) -> None:
        doc_id = _idempotency_doc_id(repo, pr_number, head_sha)
        now = _utc_now()

        def _update() -> None:
            self.db.collection("idempotency_keys").document(doc_id).update(
                {"status": status, "updated_at": now}
            )

        await asyncio.to_thread(_update)

    # ------------------------------------------------------------------
    # Multi-tenant Installations & Repositories
    # ------------------------------------------------------------------

    async def upsert_installation(
        self,
        *,
        installation_id: str,
        owner_uid: str,
        account_login: str = "",
        member_uids: list[str] | None = None,
    ) -> dict[str, Any]:
        now = _utc_now()
        members = _merge_members(owner_uid, member_uids)

        def _upsert() -> dict[str, Any]:
            ref = self.db.collection("installations").document(installation_id)
            snap = ref.get()
            existing = snap.to_dict() if snap.exists else {}
            doc = {
                "installation_id": installation_id,
                "owner_uid": owner_uid,
                "account_login": account_login or existing.get("account_login", ""),
                "member_uids": members,
                "created_at": existing.get("created_at", now),
                "updated_at": now,
            }
            ref.set(doc)
            return doc

        return await asyncio.to_thread(_upsert)

    async def list_installations_for_user(self, uid: str) -> list[dict[str, Any]]:
        def _list() -> list[dict[str, Any]]:
            docs = self.db.collection("installations").where("member_uids", "array_contains", uid).stream()
            return [doc.to_dict() for doc in docs]

        return await asyncio.to_thread(_list)

    async def get_installation(self, installation_id: str) -> dict[str, Any] | None:
        def _get() -> dict[str, Any] | None:
            snap = self.db.collection("installations").document(installation_id).get()
            return snap.to_dict() if snap.exists else None

        return await asyncio.to_thread(_get)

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
        now = _utc_now()
        members = _merge_members(owner_uid, member_uids)
        allowlist = list(egress_allowlist or [])

        def _upsert() -> dict[str, Any]:
            ref = self.db.collection("repositories").document(repo_id)
            snap = ref.get()
            existing = snap.to_dict() if snap.exists else {}
            doc = {
                "repo_id": repo_id,
                "installation_id": installation_id,
                "full_name": full_name,
                "owner_uid": owner_uid,
                "github_repo_id": github_repo_id,
                "member_uids": members,
                "is_enabled": bool(is_enabled),
                "strict_mode": bool(strict_mode),
                "egress_allowlist": allowlist,
                "created_at": existing.get("created_at", now),
                "updated_at": now,
            }
            ref.set(doc)
            return doc

        return await asyncio.to_thread(_upsert)

    async def list_repositories_for_user(self, uid: str) -> list[dict[str, Any]]:
        def _list() -> list[dict[str, Any]]:
            docs = self.db.collection("repositories").where("member_uids", "array_contains", uid).stream()
            return [doc.to_dict() for doc in docs]

        return await asyncio.to_thread(_list)

    async def update_repository_policy(
        self,
        repo_id: str,
        *,
        is_enabled: bool | None = None,
        strict_mode: bool | None = None,
        egress_allowlist: list[str] | None = None,
    ) -> dict[str, Any] | None:
        updates: dict[str, Any] = {"updated_at": _utc_now()}
        if is_enabled is not None:
            updates["is_enabled"] = bool(is_enabled)
        if strict_mode is not None:
            updates["strict_mode"] = bool(strict_mode)
        if egress_allowlist is not None:
            updates["egress_allowlist"] = list(egress_allowlist)

        def _update() -> dict[str, Any] | None:
            ref = self.db.collection("repositories").document(repo_id)
            snap = ref.get()
            if not snap.exists:
                return None
            ref.update(updates)
            updated = ref.get()
            return updated.to_dict() if updated.exists else None

        return await asyncio.to_thread(_update)

    # ------------------------------------------------------------------
    # BYOK Vault
    # ------------------------------------------------------------------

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
        now = _utc_now()
        doc_id = f"{installation_id}:{provider}"

        def _upsert() -> dict[str, Any]:
            ref = self.db.collection("byok_vault_keys").document(doc_id)
            snap = ref.get()
            existing = snap.to_dict() if snap.exists else {}
            doc = {
                "installation_id": installation_id,
                "provider": provider,
                "wrapped_dek_b64": wrapped_dek_b64,
                "encrypted_key_b64": encrypted_key_b64,
                "nonce_b64": nonce_b64,
                "last4": last4,
                "key_version": key_version,
                "created_at": existing.get("created_at", now),
                "updated_at": now,
            }
            ref.set(doc)
            return doc

        return await asyncio.to_thread(_upsert)

    async def list_vault_keys(self, installation_id: str) -> list[dict[str, Any]]:
        def _list() -> list[dict[str, Any]]:
            docs = (
                self.db.collection("byok_vault_keys")
                .where("installation_id", "==", installation_id)
                .stream()
            )
            results: list[dict[str, Any]] = []
            for doc in docs:
                item = doc.to_dict() or {}
                results.append(
                    {
                        "installation_id": item.get("installation_id", installation_id),
                        "provider": item.get("provider", ""),
                        "last4": item.get("last4", ""),
                        "key_version": item.get("key_version", 1),
                        "created_at": item.get("created_at"),
                        "updated_at": item.get("updated_at"),
                    }
                )
            return results

        return await asyncio.to_thread(_list)

    async def get_vault_key(self, installation_id: str, provider: str) -> dict[str, Any] | None:
        doc_id = f"{installation_id}:{provider}"

        def _get() -> dict[str, Any] | None:
            snap = self.db.collection("byok_vault_keys").document(doc_id).get()
            return snap.to_dict() if snap.exists else None

        return await asyncio.to_thread(_get)

    # ------------------------------------------------------------------
    # Subcollections & Forensic Bundle Storage
    # ------------------------------------------------------------------

    async def save_pr_findings(self, run_id: str, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return

        def _save() -> None:
            batch = self.db.batch()
            col = self.db.collection("pr_runs").document(run_id).collection("findings")
            for idx, finding in enumerate(findings):
                doc_id = str(finding.get("id") or f"finding-{idx:04d}")
                batch.set(col.document(doc_id), finding)
            batch.commit()

        await asyncio.to_thread(_save)

    async def save_sandbox_logs(self, run_id: str, logs: list[dict[str, Any]]) -> None:
        if not logs:
            return

        def _save() -> None:
            batch = self.db.batch()
            col = self.db.collection("pr_runs").document(run_id).collection("sandbox_logs")
            for idx, entry in enumerate(logs):
                doc_id = str(entry.get("id") or f"log-{idx:04d}")
                batch.set(col.document(doc_id), entry)
            batch.commit()

        await asyncio.to_thread(_save)

    async def upload_forensic_bundle(
        self, installation_id: str, run_id: str, bundle_bytes: bytes
    ) -> str | None:
        if self._bucket is None:
            return None

        blob_path = f"forensic-bundles/{installation_id}/{run_id}.json"

        def _upload() -> str:
            blob = self._bucket.blob(blob_path)
            blob.upload_from_string(bundle_bytes, content_type="application/json")
            return f"gs://{self._bucket.name}/{blob_path}"

        return await asyncio.to_thread(_upload)
