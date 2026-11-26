"""Owner authentication: Bearer token for CLI + HMAC-SHA256 HttpOnly cookie for Mission Control UI."""

from __future__ import annotations

import hashlib
import hmac
import time
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, Response

from app.config import Settings, get_settings

SESSION_COOKIE_NAME = "detonate_session"
SESSION_TTL_SECONDS = 7 * 24 * 3600


def verify_owner_secret(candidate: str, settings: Settings) -> bool:
    if not candidate or not settings.detonate_owner_secret:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), settings.detonate_owner_secret.encode("utf-8"))


def create_session_cookie_value(settings: Settings, now_s: int | None = None) -> str:
    ts = str(now_s if now_s is not None else int(time.time()))
    sig = hmac.new(
        settings.session_signing_key.encode("utf-8"),
        f"owner:{ts}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{ts}.{sig}"


def verify_session_cookie_value(value: str | None, settings: Settings, now_s: int | None = None) -> bool:
    if not value or "." not in value:
        return False
    ts_str, sig = value.split(".", 1)
    if not ts_str.isdigit():
        return False
    ts = int(ts_str)
    cur = now_s if now_s is not None else int(time.time())
    if cur - ts > SESSION_TTL_SECONDS or ts > cur + 60:
        return False
    expected = hmac.new(
        settings.session_signing_key.encode("utf-8"),
        f"owner:{ts_str}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(sig, expected)


def set_session_cookie(response: Response, request: Request, settings: Settings) -> None:
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_cookie_value(settings),
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=is_https,
        samesite="strict",
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def _check_same_origin(request: Request) -> None:
    host = request.headers.get("host", "")
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    candidate = origin or referer
    if not candidate:
        return
    parsed = urlparse(candidate)
    if host and parsed.netloc and parsed.netloc != host:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "CSRF_ORIGIN_MISMATCH",
                "detail": "Cross-origin mutating request rejected.",
                "retryable": False,
            },
        )


def require_owner(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> str:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if verify_owner_secret(token, settings):
            return "owner"
        raise HTTPException(
            status_code=401,
            detail={"code": "UNAUTHORIZED", "detail": "Invalid bearer token.", "retryable": False},
        )

    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    if verify_session_cookie_value(cookie_val, settings):
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            _check_same_origin(request)
        return "owner"

    raise HTTPException(
        status_code=401,
        detail={"code": "UNAUTHORIZED", "detail": "Owner authentication required.", "retryable": False},
    )
