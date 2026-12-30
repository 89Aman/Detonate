"""GitHub Webhook FastAPI router with HMAC-SHA256 verification and commit-SHA idempotency."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import uuid
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from fastapi.responses import JSONResponse

from control_plane.config import Settings, get_settings
from control_plane.db import Database
from control_plane.logging import bind_log_context, get_logger, set_correlation_id
from control_plane.schemas.triage import PrContext

logger = get_logger(__name__)

router = APIRouter(tags=["webhooks"])

SUPPORTED_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened"})


def parse_issue_comment_payload(payload: dict[str, Any]) -> tuple[PrContext, int | None]:
    """Extract PrContext from an issue_comment webhook on a Pull Request containing /detonate."""
    repo_obj = payload.get("repository") or {}
    issue_obj = payload.get("issue") or {}
    comment_obj = payload.get("comment") or {}
    comment_user = comment_obj.get("user") or {}
    installation_obj = payload.get("installation") or {}

    if not issue_obj.get("pull_request"):
        raise ValueError("issue_comment is not associated with a Pull Request.")

    repo_full_name = str(repo_obj.get("full_name") or "").strip()
    pr_number_raw = issue_obj.get("number")
    comment_id = comment_obj.get("id") or uuid.uuid4().hex[:8]
    if not repo_full_name or not pr_number_raw:
        raise ValueError("issue_comment payload missing repository.full_name or issue.number.")

    pr_number = int(pr_number_raw)
    if pr_number < 1:
        raise ValueError("issue.number must be >= 1.")

    head_sha = str(comment_obj.get("commit_id") or f"comment-{comment_id}").strip()
    pr_context = PrContext(
        repo=repo_full_name,
        pr_number=pr_number,
        head_sha=head_sha,
        title=str(issue_obj.get("title") or ""),
        body=str(comment_obj.get("body") or ""),
        author=str(comment_user.get("login") or ""),
        author_association=str(comment_obj.get("author_association") or "NONE"),
        is_fork=False,
        is_private=bool(repo_obj.get("private", False)),
    )
    inst_id_raw = installation_obj.get("id")
    installation_id = int(inst_id_raw) if inst_id_raw is not None else None
    return pr_context, installation_id


def verify_github_signature(
    payload_bytes: bytes,
    signature_header: str | None,
    secret: str,
) -> bool:
    """Verify GitHub X-Hub-Signature-256 header using constant-time HMAC-SHA256 comparison."""
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False

    digest = hmac.new(
        secret.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, signature_header)


def parse_pull_request_payload(payload: dict[str, Any]) -> tuple[PrContext, int | None]:
    """Extract normalized PrContext and optional GitHub App installation_id from a pull_request webhook."""
    repo_obj = payload.get("repository") or {}
    pr_obj = payload.get("pull_request") or {}
    head_obj = pr_obj.get("head") or {}
    base_obj = pr_obj.get("base") or {}
    user_obj = pr_obj.get("user") or {}
    installation_obj = payload.get("installation") or {}

    repo_full_name = str(repo_obj.get("full_name") or "").strip()
    pr_number_raw = pr_obj.get("number") or payload.get("number")
    head_sha = str(head_obj.get("sha") or "").strip()
    base_sha = str(base_obj.get("sha") or "").strip()

    if not repo_full_name or not pr_number_raw or not head_sha:
        raise ValueError("Webhook payload missing required repository.full_name, pull_request.number, or head.sha.")

    pr_number = int(pr_number_raw)
    if pr_number < 1:
        raise ValueError("pull_request.number must be >= 1.")

    head_repo = head_obj.get("repo") or {}
    base_repo = base_obj.get("repo") or {}
    head_repo_full = str(head_repo.get("full_name") or "").strip()
    base_repo_full = str(base_repo.get("full_name") or repo_full_name).strip()
    is_fork = bool(head_repo.get("fork")) or (bool(head_repo_full) and head_repo_full != base_repo_full)

    author_association = str(pr_obj.get("author_association") or "NONE").strip() or "NONE"
    is_private = bool(repo_obj.get("private", False))

    pr_context = PrContext(
        repo=repo_full_name,
        pr_number=pr_number,
        head_sha=head_sha,
        base_sha=base_sha,
        title=str(pr_obj.get("title") or ""),
        body=str(pr_obj.get("body") or ""),
        author=str(user_obj.get("login") or ""),
        author_association=author_association,
        is_fork=is_fork,
        is_private=is_private,
    )

    inst_id_raw = installation_obj.get("id")
    installation_id = int(inst_id_raw) if inst_id_raw is not None else None
    return pr_context, installation_id


async def _dispatch_to_orchestrator(
    orchestrator: Any,
    *,
    pr_context: PrContext,
    run_id: str,
    installation_id: int | None,
    correlation_id: str,
    delivery_id: str | None,
    db: Any,
    github_client: Any = None,
) -> None:
    """Invoke the control-plane orchestrator cleanly for a webhook-triggered PR run."""
    set_correlation_id(correlation_id)
    bind_log_context(
        run_id=run_id,
        repo=pr_context.repo,
        pr_number=pr_context.pr_number,
        head_sha=pr_context.head_sha,
        stage="webhook_dispatch",
    )

    if github_client is not None and not pr_context.raw_diff and not pr_context.files:
        try:
            raw_diff = await github_client.fetch_pr_diff(
                pr_context.repo,
                pr_context.pr_number,
                installation_id=installation_id,
            )
            files = await github_client.fetch_pr_files(
                pr_context.repo,
                pr_context.pr_number,
                installation_id=installation_id,
            )
            pr_context = pr_context.model_copy(update={"raw_diff": raw_diff, "files": files})
        except Exception as exc:
            logger.warning(
                "Could not fetch PR diff/files from GitHub for %s#%s: %s",
                pr_context.repo,
                pr_context.pr_number,
                exc,
            )

    candidate_names = (
        "handle_webhook_pr",
        "run_webhook_pr",
        "run_pr",
        "analyze_pr",
        "run_pipeline",
        "execute_run",
    )
    handler = None
    for name in candidate_names:
        fn = getattr(orchestrator, name, None)
        if callable(fn):
            handler = fn
            break

    if handler is None:
        logger.error("Orchestrator has no supported webhook dispatch method.")
        if db is not None:
            await db.update_idempotency_status(pr_context.repo, pr_context.pr_number, pr_context.head_sha, "failed")
        return

    all_kwargs: dict[str, Any] = {
        "pr": pr_context,
        "pr_context": pr_context,
        "context": pr_context,
        "run_id": run_id,
        "installation_id": installation_id,
        "correlation_id": correlation_id,
        "delivery_id": delivery_id,
        "publish_to_github": True,
    }
    sig = inspect.signature(handler)
    params = sig.parameters
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if accepts_var_kw:
        call_kwargs = {
            "pr": pr_context,
            "pr_context": pr_context,
            "run_id": run_id,
            "installation_id": installation_id,
            "correlation_id": correlation_id,
            "delivery_id": delivery_id,
            "publish_to_github": True,
        }
    else:
        call_kwargs = {k: v for k, v in all_kwargs.items() if k in params}

    try:
        result = handler(**call_kwargs)
        if inspect.isawaitable(result):
            await result
        if db is not None:
            await db.update_idempotency_status(pr_context.repo, pr_context.pr_number, pr_context.head_sha, "completed")
    except Exception as exc:
        logger.exception("Webhook-triggered forensic run failed for %s#%s: %s", pr_context.repo, pr_context.pr_number, exc)
        if db is not None:
            await db.update_idempotency_status(pr_context.repo, pr_context.pr_number, pr_context.head_sha, "failed")


def _resolve_settings(request: Request) -> Settings:
    app_settings = getattr(request.app.state, "settings", None)
    if isinstance(app_settings, Settings):
        return app_settings
    return get_settings()


def _resolve_db(request: Request) -> Any:
    db = getattr(request.app.state, "db", None)
    if db is not None and hasattr(db, "get_idempotency_record"):
        return db
    return None


@router.post("/webhooks/github")
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> JSONResponse:
    """Receive and verify GitHub webhooks, enforcing HMAC-SHA256 and commit-SHA idempotency."""
    delivery_id = (request.headers.get("X-GitHub-Delivery") or "").strip()
    correlation_id = set_correlation_id(delivery_id or request.headers.get("X-Request-ID"))

    payload_bytes = await request.body()
    settings = _resolve_settings(request)
    signature_header = request.headers.get("X-Hub-Signature-256")

    if not verify_github_signature(payload_bytes, signature_header, settings.github_webhook_secret):
        logger.warning(
            "Rejected GitHub webhook with missing or invalid X-Hub-Signature-256.",
            extra={"event": "webhook_signature_invalid", "delivery_id": delivery_id},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Hub-Signature-256 signature.",
        )

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON webhook payload.",
        ) from exc

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    event_name = (request.headers.get("X-GitHub-Event") or "").strip().lower()
    if event_name == "ping":
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "accepted": True,
                "duplicate": False,
                "deduplicated": False,
                "run_id": None,
                "message": "pong",
            },
        )

    if event_name == "issue_comment":
        action = str(payload.get("action") or "").strip().lower()
        comment_body = str((payload.get("comment") or {}).get("body") or "")
        if action != "created" or "/detonate" not in comment_body.lower():
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content={
                    "accepted": False,
                    "duplicate": False,
                    "deduplicated": False,
                    "run_id": None,
                    "message": "Ignored issue_comment without /detonate command.",
                },
            )
        try:
            pr_context, installation_id = parse_issue_comment_payload(payload)
        except ValueError as exc:
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content={
                    "accepted": False,
                    "duplicate": False,
                    "deduplicated": False,
                    "run_id": None,
                    "message": str(exc),
                },
            )
    elif event_name == "pull_request":
        action = str(payload.get("action") or "").strip().lower()
        if action not in SUPPORTED_PR_ACTIONS:
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content={
                    "accepted": False,
                    "duplicate": False,
                    "deduplicated": False,
                    "run_id": None,
                    "message": f"Ignored pull_request action '{action or 'unknown'}'.",
                },
            )

        try:
            pr_context, installation_id = parse_pull_request_payload(payload)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
    else:
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "accepted": False,
                "duplicate": False,
                "deduplicated": False,
                "run_id": None,
                "message": f"Ignored unsupported event '{event_name or 'unknown'}'.",
            },
        )

    bind_log_context(
        repo=pr_context.repo,
        pr_number=pr_context.pr_number,
        head_sha=pr_context.head_sha,
        stage="webhook_intake",
    )

    db = _resolve_db(request)
    if db is not None:
        existing = None
        if delivery_id:
            existing = await db.get_idempotency_by_delivery(delivery_id)
        if existing is None:
            existing = await db.get_idempotency_record(
                pr_context.repo,
                pr_context.pr_number,
                pr_context.head_sha,
            )

        if existing is not None:
            existing_run_id = str(existing["run_id"])
            logger.info(
                "Deduplicated GitHub webhook for %s#%s@%s (existing run_id=%s).",
                pr_context.repo,
                pr_context.pr_number,
                pr_context.head_sha[:7],
                existing_run_id,
                extra={"event": "webhook_deduplicated", "run_id": existing_run_id},
            )
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "accepted": True,
                    "duplicate": True,
                    "deduplicated": True,
                    "run_id": existing_run_id,
                    "message": "Duplicate webhook for commit SHA already processed or in-flight.",
                },
            )

    run_id = f"run_{uuid.uuid4().hex[:12]}"
    if db is not None:
        await db.create_run(
            run_id=run_id,
            repo=pr_context.repo,
            pr_number=pr_context.pr_number,
            head_sha=pr_context.head_sha,
            base_sha=pr_context.base_sha,
            pr_title=pr_context.title,
            pr_author=pr_context.author,
            author_association=pr_context.author_association,
            is_fork=pr_context.is_fork,
            correlation_id=correlation_id,
        )
        await db.record_idempotency_key(
            repo=pr_context.repo,
            pr_number=pr_context.pr_number,
            head_sha=pr_context.head_sha,
            run_id=run_id,
            delivery_id=delivery_id or None,
            status="active",
        )

    orchestrator = getattr(request.app.state, "orchestrator", None)
    if orchestrator is not None:
        background_tasks.add_task(
            _dispatch_to_orchestrator,
            orchestrator,
            pr_context=pr_context,
            run_id=run_id,
            installation_id=installation_id,
            correlation_id=correlation_id,
            delivery_id=delivery_id or None,
            db=db,
            github_client=getattr(request.app.state, "github_client", None),
        )
    else:
        logger.warning(
            "Webhook accepted for %s#%s@%s (run_id=%s), but app.state.orchestrator is not configured.",
            pr_context.repo,
            pr_context.pr_number,
            pr_context.head_sha[:7],
            run_id,
        )

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "accepted": True,
            "duplicate": False,
            "deduplicated": False,
            "run_id": run_id,
            "message": f"Queued forensic verification for {pr_context.repo}#{pr_context.pr_number}@{pr_context.head_sha[:7]}.",
        },
    )
