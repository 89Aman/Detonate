"""Firebase ID token verification with local dev/test fallback."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import HTTPException, status
from pydantic import BaseModel

from control_plane.config import Settings

try:
    import firebase_admin
    from firebase_admin import auth as fb_auth
    from firebase_admin import credentials as fb_credentials
except ImportError:  # pragma: no cover - optional dependency in minimal local SQLite mode
    firebase_admin = None  # type: ignore[assignment]
    fb_auth = None  # type: ignore[assignment]
    fb_credentials = None  # type: ignore[assignment]


class AuthenticatedUser(BaseModel):
    """Verified caller identity extracted from Firebase Auth or dev token."""

    uid: str
    email: str | None = None
    name: str | None = None
    github_login: str | None = None


def _ensure_firebase_app(settings: Settings) -> None:
    """Initialize the default Firebase Admin app once if not already initialized."""
    if firebase_admin is None:
        return
    if firebase_admin._apps:
        return

    project_id = getattr(settings, "firebase_project_id", "")
    storage_bucket = getattr(settings, "firebase_storage_bucket", "")
    creds_path = getattr(settings, "google_application_credentials", "")

    options: dict[str, Any] = {}
    if project_id:
        options["projectId"] = project_id
    if storage_bucket:
        options["storageBucket"] = storage_bucket

    cred = fb_credentials.Certificate(creds_path) if creds_path else None
    firebase_admin.initialize_app(credential=cred, options=options or None)


def _extract_github_login(decoded: dict[str, Any]) -> str | None:
    login = decoded.get("github_login")
    if isinstance(login, str) and login:
        return login
    firebase_meta = decoded.get("firebase")
    if isinstance(firebase_meta, dict):
        attrs = firebase_meta.get("sign_in_attributes")
        if isinstance(attrs, dict):
            attr_login = attrs.get("login")
            if isinstance(attr_login, str) and attr_login:
                return attr_login
    return None


async def verify_firebase_token(
    authorization: str | None,
    *,
    settings: Settings,
    optional: bool = False,
) -> AuthenticatedUser:
    """Verify a Bearer Firebase ID token and return the authenticated user.

    In ``development`` or ``test`` environments, accepts ``Bearer dev-user:<uid>``
    (or ``dev-user`` default when ``firebase_project_id`` is unset and ``optional=True``).
    """
    firebase_project_id = getattr(settings, "firebase_project_id", "")

    if not authorization or not authorization.strip():
        if optional and settings.is_dev_or_test and not firebase_project_id:
            return AuthenticatedUser(uid="dev-user", name="Dev User", github_login="dev-user")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must use Bearer scheme.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = parts[1].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if settings.is_dev_or_test:
        if token.startswith("dev-user:"):
            uid = token.split(":", 1)[1].strip() or "dev-user"
            return AuthenticatedUser(uid=uid, name=uid, github_login=uid)
        if token == "dev-user" and not firebase_project_id:
            return AuthenticatedUser(uid="dev-user", name="Dev User", github_login="dev-user")

    if fb_auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Firebase Auth SDK is not available to verify token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    _ensure_firebase_app(settings)

    try:
        decoded: dict[str, Any] = await asyncio.to_thread(fb_auth.verify_id_token, token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired Firebase token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    uid = str(decoded.get("uid") or decoded.get("sub") or "").strip()
    if not uid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject UID.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedUser(
        uid=uid,
        email=decoded.get("email"),
        name=decoded.get("name"),
        github_login=_extract_github_login(decoded),
    )
