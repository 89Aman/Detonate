"""Detonate FastAPI Controller — REST API, SSE stream, owner auth, and static Mission Control UI."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.auth import (
    clear_session_cookie,
    require_owner,
    set_session_cookie,
    verify_owner_secret,
)
from app.config import Settings, get_settings
from app.connectors.github import GitHubConnector, GitHubConnectorError
from app.connectors.llm import OpenRouterConnector
from app.db import Database
from app.models import (
    ApproveRequest,
    CreateDetonationRequest,
    DetonationDetail,
    DetonationSummary,
    HealthStatus,
    InboxItem,
    LoginRequest,
)
from app.security.sanitizer import parse_github_pr_url
from app.sprites.client import SpritesClientAdapter
from app.sprites.orchestrator import (
    ChamberBusyError,
    ChamberQuarantinedError,
    DetonationOrchestrator,
)


def create_app(
    settings_override: Settings | None = None,
    *,
    db_override: Database | None = None,
    github_override: GitHubConnector | None = None,
    llm_override: OpenRouterConnector | None = None,
    sprites_override: SpritesClientAdapter | None = None,
) -> FastAPI:
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        http_client = httpx.AsyncClient(
            http2=True,
            timeout=httpx.Timeout(20.0, connect=5.0),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
        db = db_override or Database(settings.sqlite_path)
        if db_override is None:
            await db.connect()

        github = github_override or GitHubConnector(http_client, settings)
        llm = llm_override or OpenRouterConnector(http_client, settings)
        sprites = sprites_override or SpritesClientAdapter(settings)
        orchestrator = DetonationOrchestrator(
            settings=settings, db=db, github=github, llm=llm, sprites=sprites
        )

        app.state.settings = settings
        app.state.http = http_client
        app.state.db = db
        app.state.github = github
        app.state.llm = llm
        app.state.sprites = sprites
        app.state.orchestrator = orchestrator

        try:
            yield
        finally:
            if sprites_override is None:
                await sprites.close()
            if db_override is None:
                await db.close()
            await http_client.aclose()

    app = FastAPI(title="Detonate Control API", version="3.0.0", lifespan=lifespan)

    if settings_override is not None:
        app.dependency_overrides[get_settings] = lambda: settings_override

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        req_id = getattr(request.state, "request_id", None) or f"req_{uuid.uuid4().hex[:8]}"
        if isinstance(exc.detail, dict) and "code" in exc.detail:
            body = {**exc.detail, "request_id": req_id}
        else:
            body = {
                "code": f"HTTP_{exc.status_code}",
                "detail": str(exc.detail),
                "retryable": exc.status_code >= 500,
                "request_id": req_id,
            }
        return JSONResponse(status_code=exc.status_code, content=body)

    # --- Auth Endpoints ---

    @app.post("/api/v1/auth/login")
    async def auth_login(payload: LoginRequest, request: Request, response: Response):
        if not verify_owner_secret(payload.token, settings):
            raise HTTPException(
                status_code=401,
                detail={"code": "INVALID_TOKEN", "detail": "Invalid owner secret.", "retryable": False},
            )
        set_session_cookie(response, request, settings)
        return {"authenticated": True}

    @app.post("/api/v1/auth/logout")
    async def auth_logout(response: Response):
        clear_session_cookie(response)
        return {"authenticated": False}

    @app.get("/api/v1/auth/me")
    async def auth_me(_owner: str = Depends(require_owner)):
        return {"authenticated": True, "owner": _owner}

    # --- Readiness & Inbox ---

    @app.get("/api/v1/health", response_model=HealthStatus)
    async def get_health(request: Request, refresh: bool = False, _owner: str = Depends(require_owner)):
        db: Database = request.app.state.db
        github: GitHubConnector = request.app.state.github
        quarantined = (await db.get_system_flag("chamber_quarantined", "false")).lower() == "true"

        gh_user: str | None = None
        gh_ok = False
        try:
            gh_user = await github.get_user(force_refresh=refresh)
            gh_ok = bool(gh_user)
        except Exception:
            gh_ok = False

        or_ok = bool(settings.openrouter_connection_id)
        return HealthStatus(
            ok=gh_ok and or_ok and not quarantined and bool(settings.pristine_base_checkpoint_id),
            ctrl_sprite=settings.ctrl_sprite_name,
            chamber_sprite=settings.chamber_sprite_name,
            pristine_base_checkpoint_id=settings.pristine_base_checkpoint_id,
            chamber_quarantined=quarantined,
            github_connector_ok=gh_ok,
            openrouter_connector_ok=or_ok,
            github_user=gh_user,
            detail="Ready" if not quarantined else "Chamber quarantined pending verify",
        )

    @app.get("/api/v1/inbox", response_model=list[InboxItem])
    async def get_inbox(request: Request, refresh: bool = False, _owner: str = Depends(require_owner)):
        github: GitHubConnector = request.app.state.github
        db: Database = request.app.state.db
        try:
            items = await github.list_inbox(force_refresh=refresh)
        except GitHubConnectorError as exc:
            raise HTTPException(
                status_code=502,
                detail={"code": "GITHUB_INBOX_ERROR", "detail": str(exc), "retryable": True},
            ) from exc

        latest = await db.latest_by_prs([(i.repo_owner, i.repo_name, i.pr_number) for i in items])
        for item in items:
            if hit := latest.get((item.repo_owner, item.repo_name, item.pr_number)):
                item.last_detonation_id = hit["id"]
                item.last_verdict = hit["verdict"]
                item.last_risk_level = hit["risk_level"]
        return items

    # --- Detonations ---

    @app.post("/api/v1/detonations", status_code=202)
    async def create_detonation(
        payload: CreateDetonationRequest,
        request: Request,
        _owner: str = Depends(require_owner),
    ):
        try:
            repo_owner, repo_name, pr_number = parse_github_pr_url(payload.target_url)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_PR_URL", "detail": str(exc), "retryable": False},
            ) from exc

        det_id = f"det_{secrets.token_hex(8)}"
        orch: DetonationOrchestrator = request.app.state.orchestrator
        try:
            await orch.launch_detonation(
                detonation_id=det_id,
                owner=_owner,
                target_url=payload.target_url.strip(),
                repo_owner=repo_owner,
                repo_name=repo_name,
                pr_number=pr_number,
                allow_pypi_fallback=payload.allow_pypi_fallback,
            )
        except ChamberBusyError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "CHAMBER_BUSY", "detail": str(exc), "retryable": True},
            ) from exc
        except ChamberQuarantinedError as exc:
            raise HTTPException(
                status_code=503,
                detail={"code": "CHAMBER_QUARANTINED", "detail": str(exc), "retryable": False},
            ) from exc

        return {
            "id": det_id,
            "state": "queued",
            "events_url": f"/api/v1/detonations/{det_id}/events",
        }

    @app.get("/api/v1/detonations", response_model=list[DetonationSummary])
    async def list_detonations(request: Request, limit: int = 20, _owner: str = Depends(require_owner)):
        db: Database = request.app.state.db
        return await db.list_detonations(limit=min(max(1, limit), 100))

    @app.get("/api/v1/detonations/{detonation_id}", response_model=DetonationDetail)
    async def get_detonation(detonation_id: str, request: Request, _owner: str = Depends(require_owner)):
        db: Database = request.app.state.db
        row = await db.get_detonation(detonation_id)
        if not row:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "detail": f"Detonation {detonation_id} not found", "retryable": False},
            )
        return row

    @app.get("/api/v1/detonations/{detonation_id}/events")
    async def stream_detonation_events(
        detonation_id: str,
        request: Request,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        _owner: str = Depends(require_owner),
    ):
        db: Database = request.app.state.db
        orch: DetonationOrchestrator = request.app.state.orchestrator
        row = await db.get_detonation(detonation_id)
        if not row:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "detail": f"Detonation {detonation_id} not found", "retryable": False},
            )

        after_seq = int(last_event_id) if (last_event_id and last_event_id.isdigit()) else 0
        terminal_states = {"awaiting_decision", "published", "discarded", "failed", "timed_out"}

        async def event_gen():
            backlog = await db.list_events(detonation_id, after_seq=after_seq)
            last_sent = after_seq
            for ev in backlog:
                last_sent = ev["seq"]
                yield f"id: {ev['seq']}\nevent: {ev['kind']}\ndata: {json.dumps(ev)}\n\n"

            current = await db.get_detonation(detonation_id)
            if current and current["state"] in terminal_states:
                yield "event: stream_end\ndata: {\"done\": true}\n\n"
                return

            q = orch.subscribe(detonation_id)
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    if ev is None:
                        yield "event: stream_end\ndata: {\"done\": true}\n\n"
                        break
                    if ev["seq"] <= last_sent:
                        continue
                    last_sent = ev["seq"]
                    yield f"id: {ev['seq']}\nevent: {ev['kind']}\ndata: {json.dumps(ev)}\n\n"
            finally:
                orch.unsubscribe(detonation_id, q)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    @app.post("/api/v1/detonations/{detonation_id}/approve")
    async def approve_detonation(
        detonation_id: str,
        payload: ApproveRequest,
        request: Request,
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
        _owner: str = Depends(require_owner),
    ):
        db: Database = request.app.state.db
        github: GitHubConnector = request.app.state.github

        idem_key = (idempotency_key or "").strip() or f"auto_{detonation_id}_{payload.action}"

        # Idempotent replay check before anything else
        existing_idem = await db.get_approval_by_idempotency(idem_key)
        if existing_idem:
            if existing_idem["detonation_id"] != detonation_id or existing_idem["action"] != payload.action:
                raise HTTPException(
                    status_code=409,
                    detail={"code": "IDEMPOTENCY_CONFLICT", "detail": "Idempotency-Key reused with different payload", "retryable": False},
                )
            return {
                "state": "published" if existing_idem["action"] == "post_comment" else "discarded",
                "comment_id": existing_idem["github_comment_id"],
                "comment_url": existing_idem["github_comment_url"],
                "replayed": True,
            }

        row = await db.get_detonation(detonation_id)
        if not row:
            raise HTTPException(status_code=404, detail={"code": "NOT_FOUND", "detail": "Detonation not found", "retryable": False})
        if row["state"] != "awaiting_decision":
            raise HTTPException(
                status_code=409,
                detail={"code": "INVALID_STATE", "detail": f"Cannot decide while state is '{row['state']}'", "retryable": False},
            )
        if row["head_sha"] != payload.expected_head_sha:
            raise HTTPException(
                status_code=409,
                detail={"code": "HEAD_SHA_MISMATCH", "detail": "Target PR head SHA changed since detonation", "retryable": False},
            )

        if payload.action == "discard":
            await db.record_approval(
                detonation_id=detonation_id,
                idempotency_key=idem_key,
                action="discard",
                expected_head_sha=payload.expected_head_sha,
                comment_body_sha256=None,
                github_comment_id=None,
                github_comment_url=None,
                new_state="discarded",
            )
            return {"state": "discarded", "comment_id": None, "comment_url": None, "replayed": False}

        comment_md = (payload.comment_markdown or "").strip()
        if not comment_md and row.get("verdict_detail"):
            comment_md = row["verdict_detail"].get("draft_github_comment_md", "").strip()
        if not comment_md:
            raise HTTPException(
                status_code=422,
                detail={"code": "EMPTY_COMMENT", "detail": "Comment markdown is required", "retryable": False},
            )

        try:
            comment_id, comment_url = await github.post_pr_comment(
                row["repo_owner"], row["repo_name"], int(row["pr_number"]), comment_md
            )
        except GitHubConnectorError as exc:
            raise HTTPException(
                status_code=502,
                detail={"code": "GITHUB_PUBLISH_ERROR", "detail": str(exc), "retryable": True},
            ) from exc

        body_sha = hashlib.sha256(comment_md.encode("utf-8")).hexdigest()
        await db.record_approval(
            detonation_id=detonation_id,
            idempotency_key=idem_key,
            action="post_comment",
            expected_head_sha=payload.expected_head_sha,
            comment_body_sha256=body_sha,
            github_comment_id=comment_id,
            github_comment_url=comment_url,
            new_state="published",
        )
        return {"state": "published", "comment_id": comment_id, "comment_url": comment_url, "replayed": False}

    # --- Static Frontend UI (when built) ---
    dist_dir = Path(settings.frontend_dist_dir)
    if dist_dir.exists() and (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        async def serve_spa(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API route not found")
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_file() and str(candidate).startswith(str(dist_dir.resolve())):
                return FileResponse(str(candidate))
            return FileResponse(str(dist_dir / "index.html"))

    return app


app = create_app()
