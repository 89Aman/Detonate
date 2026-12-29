"""Protocol defining the persistence contract for SQLite and Firestore stores."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class StoreProtocol(Protocol):
    """Async persistence interface shared by Database (SQLite) and FirestoreStore."""

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    # System state
    async def is_chamber_quarantined(self) -> bool: ...

    async def set_chamber_quarantined(self, quarantined: bool, reason: str = "") -> None: ...

    # Runs CRUD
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
    ) -> None: ...

    async def update_run(self, run_id: str, **fields: Any) -> None: ...

    async def get_run(self, run_id: str) -> dict[str, Any] | None: ...

    async def list_runs(self, limit: int = 50) -> list[dict[str, Any]]: ...

    # Run events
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
    ) -> dict[str, Any]: ...

    async def list_events(self, run_id: str, after_seq: int = 0) -> list[dict[str, Any]]: ...

    # Idempotency keys
    async def get_idempotency_record(
        self, repo: str, pr_number: int, head_sha: str
    ) -> dict[str, Any] | None: ...

    async def get_idempotency_by_delivery(self, delivery_id: str) -> dict[str, Any] | None: ...

    async def record_idempotency_key(
        self,
        *,
        repo: str,
        pr_number: int,
        head_sha: str,
        run_id: str,
        delivery_id: str | None = None,
        status: str = "active",
    ) -> None: ...

    async def update_idempotency_status(
        self, repo: str, pr_number: int, head_sha: str, status: str
    ) -> None: ...

    # Multi-tenant installations & repositories
    async def upsert_installation(
        self,
        *,
        installation_id: str,
        owner_uid: str,
        account_login: str = "",
        member_uids: list[str] | None = None,
    ) -> dict[str, Any]: ...

    async def list_installations_for_user(self, uid: str) -> list[dict[str, Any]]: ...

    async def get_installation(self, installation_id: str) -> dict[str, Any] | None: ...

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
    ) -> dict[str, Any]: ...

    async def list_repositories_for_user(self, uid: str) -> list[dict[str, Any]]: ...

    async def update_repository_policy(
        self,
        repo_id: str,
        *,
        is_enabled: bool | None = None,
        strict_mode: bool | None = None,
        egress_allowlist: list[str] | None = None,
    ) -> dict[str, Any] | None: ...

    # BYOK Vault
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
    ) -> dict[str, Any]: ...

    async def list_vault_keys(self, installation_id: str) -> list[dict[str, Any]]: ...

    async def get_vault_key(self, installation_id: str, provider: str) -> dict[str, Any] | None: ...

    # Subcollections & Storage
    async def save_pr_findings(self, run_id: str, findings: list[dict[str, Any]]) -> None: ...

    async def save_sandbox_logs(self, run_id: str, logs: list[dict[str, Any]]) -> None: ...

    async def upload_forensic_bundle(
        self, installation_id: str, run_id: str, bundle_bytes: bytes
    ) -> str | None: ...
