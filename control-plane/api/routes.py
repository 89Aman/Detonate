"""Authenticated Control Plane v1 REST API routes."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from control_plane.auth.firebase_auth import AuthenticatedUser, verify_firebase_token
from control_plane.config import Settings, get_settings
from control_plane.schemas.triage import PrContext
from control_plane.vault.service import VaultService

router = APIRouter(prefix="/api/v1", tags=["v1"])

_EPHEMERAL_DEV_SIGNING_KEY = secrets.token_hex(32)


class InstallationCreateRequest(BaseModel):
    """Register or update a GitHub App installation for the current user."""

    model_config = ConfigDict(extra="forbid")

    installation_id: str = ""
    account_login: str = ""
    member_uids: list[str] | None = None


class VaultKeyPutRequest(BaseModel):
    """Store or rotate an encrypted BYOK provider API key."""

    model_config = ConfigDict(extra="forbid")

    provider: str
    api_key: str = Field(min_length=1)
    validate_key: bool = False
    default_model: str | None = None


class VaultDetectRequest(BaseModel):
    """Auto-detect an LLM provider and discover available models for an API key."""

    model_config = ConfigDict(extra="forbid")

    api_key: str = Field(min_length=1)
    provider_hint: str | None = None


class RepoPolicyPatchRequest(BaseModel):
    """Update repository verification policy."""

    model_config = ConfigDict(extra="forbid")

    is_enabled: bool | None = None
    strict_mode: bool | None = None
    egress_allowlist: list[str] | None = None


def _get_settings(request: Request) -> Settings:
    cfg = getattr(request.app.state, "settings", None)
    return cfg if isinstance(cfg, Settings) else get_settings()


async def _require_user(
    request: Request,
    authorization: str | None = Header(default=None),
) -> AuthenticatedUser:
    cfg = _get_settings(request)
    return await verify_firebase_token(authorization, settings=cfg)


CurrentUser = Annotated[AuthenticatedUser, Depends(_require_user)]


def _get_vault_service(request: Request) -> VaultService:
    vault = getattr(request.app.state, "vault_service", None)
    if isinstance(vault, VaultService):
        return vault
    cfg = _get_settings(request)
    return VaultService(request.app.state.db, cfg.byok_master_kek_b64)


async def _assert_installation_access(db: Any, installation_id: str, user: AuthenticatedUser) -> None:
    inst = await db.get_installation(installation_id)
    if inst is None:
        return
    members = inst.get("member_uids") or []
    if inst.get("owner_uid") != user.uid and user.uid not in members:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this installation.",
        )


@router.get("/installations")
async def list_installations(
    request: Request,
    user: CurrentUser,
) -> list[dict[str, Any]]:
    """List GitHub installations accessible to the authenticated user."""
    db = request.app.state.db
    return await db.list_installations_for_user(user.uid)


@router.post("/installations")
async def create_or_update_installation(
    request: Request,
    payload: InstallationCreateRequest,
    user: CurrentUser,
) -> dict[str, Any]:
    """Create or update a GitHub installation record for the authenticated user."""
    db = request.app.state.db
    inst_id = payload.installation_id.strip() or f"inst_{uuid.uuid4().hex[:12]}"
    members = payload.member_uids if payload.member_uids is not None else [user.uid]
    if user.uid not in members:
        members.append(user.uid)
    return await db.upsert_installation(
        installation_id=inst_id,
        owner_uid=user.uid,
        account_login=payload.account_login.strip() or (user.github_login or user.uid),
        member_uids=members,
    )


@router.post("/vault/detect")
async def detect_vault_key_provider(
    request: Request,
    payload: VaultDetectRequest,
    user: CurrentUser,
) -> dict[str, Any]:
    """Auto-detect the provider and available models for a pasted BYOK API key."""
    _ = user
    vault = _get_vault_service(request)
    return await vault.detect_and_list_models(
        payload.api_key,
        provider_hint=payload.provider_hint,
    )


@router.get("/installations/{installation_id}/vault")
async def list_vault_keys(
    request: Request,
    installation_id: str,
    user: CurrentUser,
) -> dict[str, Any]:
    """List masked BYOK API keys (last-4 only) for an installation."""
    db = request.app.state.db
    await _assert_installation_access(db, installation_id, user)
    vault = _get_vault_service(request)
    keys = await vault.list_masked_keys(installation_id)
    return {"installation_id": installation_id, "keys": keys}


@router.put("/installations/{installation_id}/vault")
async def upsert_vault_key(
    request: Request,
    installation_id: str,
    payload: VaultKeyPutRequest,
    user: CurrentUser,
) -> dict[str, Any]:
    """Encrypt and store (or rotate) a BYOK provider API key; returns masked metadata only."""
    db = request.app.state.db
    await _assert_installation_access(db, installation_id, user)
    vault = _get_vault_service(request)

    if payload.validate_key:
        ping = await vault.validate_ping(payload.provider, payload.api_key)
        if not ping.get("valid"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Provider key validation failed: {ping.get('detail', 'invalid key')}",
            )

    try:
        return await vault.store_key(
            installation_id=installation_id,
            provider=payload.provider,
            api_key=payload.api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/repos")
async def list_repositories(
    request: Request,
    user: CurrentUser,
) -> list[dict[str, Any]]:
    """List repositories accessible to the authenticated user."""
    db = request.app.state.db
    return await db.list_repositories_for_user(user.uid)


@router.patch("/repos/{repo_id}/policy")
async def patch_repository_policy(
    request: Request,
    repo_id: str,
    payload: RepoPolicyPatchRequest,
    user: CurrentUser,
) -> dict[str, Any]:
    """Update auto-check, strict mode, or egress allowlist policy for a repository."""
    db = request.app.state.db
    repos = await db.list_repositories_for_user(user.uid)
    if not any(r.get("id") == repo_id for r in repos):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Repository '{repo_id}' not found.")

    updated = await db.update_repository_policy(
        repo_id,
        is_enabled=payload.is_enabled,
        strict_mode=payload.strict_mode,
        egress_allowlist=payload.egress_allowlist,
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Repository '{repo_id}' not found.")
    return updated


@router.post("/runs/{run_id}/re-detonate")
async def redetonate_run(
    request: Request,
    run_id: str,
    user: CurrentUser,
) -> dict[str, Any]:
    """Re-run forensic verification for an existing run."""
    _ = user
    db = request.app.state.db
    orchestrator = request.app.state.orchestrator
    existing = await db.get_run(run_id)
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run '{run_id}' not found.")

    triage_data = existing.get("triage") or {}
    raw_diff = str(triage_data.get("redacted_diff") or "")
    pr = PrContext(
        repo=str(existing["repo"]),
        pr_number=int(existing["pr_number"]),
        head_sha=str(existing["head_sha"]),
        base_sha=str(existing.get("base_sha") or ""),
        title=str(existing.get("pr_title") or ""),
        author=str(existing.get("pr_author") or ""),
        author_association=str(existing.get("author_association") or "NONE"),
        is_fork=bool(existing.get("is_fork", False)),
        raw_diff=raw_diff,
    )
    detail = await orchestrator.execute_run(pr=pr)
    return detail.model_dump()


@router.get("/runs/{run_id}/bundle")
async def export_run_bundle(
    request: Request,
    run_id: str,
    user: CurrentUser,
) -> dict[str, Any]:
    """Export an HMAC-SHA256 signed forensic JSON bundle for a completed or active run."""
    _ = user
    db = request.app.state.db
    cfg = _get_settings(request)
    row = await db.get_run(run_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run '{run_id}' not found.")

    bundle_payload: dict[str, Any] = {
        "run_id": row["id"],
        "repo": row["repo"],
        "pr_number": row["pr_number"],
        "head_sha": row["head_sha"],
        "state": row["state"],
        "verdict": row.get("verdict"),
        "risk_score": row.get("risk_score"),
        "created_at": row.get("created_at"),
        "completed_at": row.get("completed_at"),
        "triage": row.get("triage"),
        "telemetry": row.get("telemetry"),
        "policy": row.get("policy"),
        "verdict_detail": row.get("verdict_detail"),
        "events": row.get("events", []),
    }
    canonical = json.dumps(bundle_payload, sort_keys=True).encode("utf-8")
    signing_key = (cfg.session_signing_key or _EPHEMERAL_DEV_SIGNING_KEY).encode("utf-8")
    signature = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()

    return {
        "bundle": bundle_payload,
        "signature_hmac_sha256": signature,
        "algorithm": "HMAC-SHA256",
    }
