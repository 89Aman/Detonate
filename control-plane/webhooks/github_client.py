"""Async GitHub App & PAT client for PR ingestion, Check Runs, and idempotent PR comments."""

from __future__ import annotations

import asyncio
import base64
import time
from datetime import UTC, datetime
from typing import Any

import httpx
import jwt

from control_plane.config import Settings, get_settings
from control_plane.logging import get_logger
from control_plane.schemas.telemetry import DetonationTelemetry
from control_plane.schemas.triage import PrFilePatch
from control_plane.schemas.verdict import ForensicVerdict, PolicyDecision, VerdictStatus
from control_plane.webhooks.renderer import (
    REPORT_MARKER,
    render_check_run_output,
    render_pr_comment,
)

logger = get_logger(__name__)

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
CHECK_RUN_NAME = "DetonatePilot Forensic Gate"
COMMIT_STATUS_CONTEXT = "DetonatePilot / Forensic Gate"

_RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})

_VERDICT_TO_CONCLUSION: dict[VerdictStatus, str] = {
    "BLOCK": "failure",
    "WARN": "action_required",
    "PASS": "success",
}

_VERDICT_TO_COMMIT_STATUS: dict[VerdictStatus, str] = {
    "BLOCK": "failure",
    "WARN": "failure",
    "PASS": "success",
}


def decode_private_key(raw_or_b64: str) -> str:
    """Decode a Base64-encoded PEM private key or return raw PEM text if already decoded."""
    cleaned = (raw_or_b64 or "").strip()
    if not cleaned:
        return ""
    if "-----BEGIN" in cleaned:
        return cleaned.replace("\\n", "\n")
    try:
        decoded = base64.b64decode(cleaned).decode("utf-8").strip()
        return decoded.replace("\\n", "\n")
    except Exception as exc:
        raise ValueError("Invalid GITHUB_PRIVATE_KEY_B64: unable to decode base64 PEM.") from exc


def create_app_jwt(
    *,
    app_id: str,
    private_key_pem: str,
    now_epoch: int | None = None,
) -> str:
    """Generate an RS256-signed GitHub App JWT valid for 9 minutes."""
    app_id_clean = str(app_id or "").strip()
    pem_clean = decode_private_key(private_key_pem)
    if not app_id_clean or not pem_clean:
        raise ValueError("GitHub App ID and private key are required to generate an App JWT.")

    now = int(now_epoch if now_epoch is not None else time.time())
    payload = {
        "iat": now - 60,
        "exp": now + 540,
        "iss": app_id_clean,
    }
    token = jwt.encode(payload, pem_clean, algorithm="RS256")
    return token if isinstance(token, str) else token.decode("utf-8")


def verdict_to_check_conclusion(verdict_status: VerdictStatus, *, warn_as_neutral: bool = False) -> str:
    """Map DetonatePilot verdict to GitHub Check Run conclusion."""
    if verdict_status == "WARN" and warn_as_neutral:
        return "neutral"
    return _VERDICT_TO_CONCLUSION.get(verdict_status, "action_required")


class GitHubClient:
    """Async GitHub REST client with RS256 App JWT caching, PAT fallback, Check Runs, and idempotent comments."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.AsyncClient | None = None,
        api_base: str = GITHUB_API_BASE,
        max_retries: int = 2,
    ) -> None:
        self._settings = settings or get_settings()
        self._api_base = api_base.rstrip("/")
        self._max_retries = max(0, max_retries)
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            timeout=httpx.Timeout(30.0, connect=10.0),
            follow_redirects=True,
        )
        # installation_id -> (token, expires_at_monotonic)
        self._token_cache: dict[int, tuple[str, float]] = {}
        self._token_lock = asyncio.Lock()

    async def __aenter__(self) -> GitHubClient:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    @property
    def has_app_credentials(self) -> bool:
        return bool(self._settings.github_app_id.strip() and self._settings.github_private_key_b64.strip())

    @property
    def is_configured(self) -> bool:
        return self.has_app_credentials or bool(self._settings.github_token.strip())

    def _headers(self, token: str, *, accept: str = "application/vnd.github+json") -> dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Accept": accept,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "DetonatePilot/0.1",
        }

    async def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                response = await self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json,
                    params=params,
                )
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < self._max_retries:
                    await asyncio.sleep(0.5 * (2**attempt))
                    continue
                raise

            if response.status_code in _RETRYABLE_STATUS_CODES and attempt < self._max_retries:
                retry_after_raw = response.headers.get("Retry-After", "")
                try:
                    delay = min(float(retry_after_raw), 10.0) if retry_after_raw else 0.5 * (2**attempt)
                except ValueError:
                    delay = 0.5 * (2**attempt)
                await asyncio.sleep(max(0.1, delay))
                continue
            return response

        if last_exc is not None:
            raise last_exc
        raise RuntimeError(f"GitHub API request failed after retries: {method} {url}")

    async def get_installation_token(self, installation_id: int | None = None) -> str:
        """Return a cached GitHub App installation token, or fall back to GITHUB_TOKEN PAT."""
        if installation_id is not None and self.has_app_credentials:
            inst_id = int(installation_id)
            cached = self._token_cache.get(inst_id)
            now_mono = time.monotonic()
            if cached and cached[1] - 120.0 > now_mono:
                return cached[0]

            async with self._token_lock:
                cached = self._token_cache.get(inst_id)
                now_mono = time.monotonic()
                if cached and cached[1] - 120.0 > now_mono:
                    return cached[0]

                app_jwt = create_app_jwt(
                    app_id=self._settings.github_app_id,
                    private_key_pem=self._settings.github_private_key_b64,
                )
                url = f"{self._api_base}/app/installations/{inst_id}/access_tokens"
                resp = await self._request("POST", url, headers=self._headers(app_jwt))
                resp.raise_for_status()
                data = resp.json()
                token = str(data.get("token") or "").strip()
                if not token:
                    raise ValueError("GitHub installation token response missing 'token'.")

                ttl_seconds = 3000.0
                expires_at_raw = data.get("expires_at")
                if isinstance(expires_at_raw, str) and expires_at_raw:
                    try:
                        exp_dt = datetime.fromisoformat(expires_at_raw.replace("Z", "+00:00"))
                        delta = (exp_dt - datetime.now(UTC)).total_seconds()
                        if delta > 60:
                            ttl_seconds = delta
                    except ValueError:
                        pass

                self._token_cache[inst_id] = (token, time.monotonic() + ttl_seconds)
                return token

        pat = self._settings.github_token.strip()
        if pat:
            return pat

        raise ValueError(
            "GitHub credentials are not configured: set GITHUB_APP_ID + GITHUB_PRIVATE_KEY_B64 "
            "or GITHUB_TOKEN."
        )

    # ------------------------------------------------------------------
    # PR Ingestion Helpers
    # ------------------------------------------------------------------

    async def fetch_pr_metadata(
        self,
        repo: str,
        pr_number: int,
        *,
        installation_id: int | None = None,
    ) -> dict[str, Any]:
        """Fetch pull request metadata JSON."""
        token = await self.get_installation_token(installation_id)
        url = f"{self._api_base}/repos/{repo}/pulls/{pr_number}"
        resp = await self._request("GET", url, headers=self._headers(token))
        resp.raise_for_status()
        return dict(resp.json())

    async def fetch_pr_diff(
        self,
        repo: str,
        pr_number: int,
        *,
        installation_id: int | None = None,
    ) -> str:
        """Fetch raw unified diff text for a pull request."""
        token = await self.get_installation_token(installation_id)
        url = f"{self._api_base}/repos/{repo}/pulls/{pr_number}"
        resp = await self._request(
            "GET",
            url,
            headers=self._headers(token, accept="application/vnd.github.v3.diff"),
        )
        resp.raise_for_status()
        return resp.text

    async def fetch_pr_files(
        self,
        repo: str,
        pr_number: int,
        *,
        installation_id: int | None = None,
        max_pages: int = 5,
    ) -> list[PrFilePatch]:
        """Fetch changed files and patches for a pull request."""
        token = await self.get_installation_token(installation_id)
        files: list[PrFilePatch] = []
        for page in range(1, max_pages + 1):
            url = f"{self._api_base}/repos/{repo}/pulls/{pr_number}/files"
            resp = await self._request(
                "GET",
                url,
                headers=self._headers(token),
                params={"per_page": 100, "page": page},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not isinstance(batch, list) or not batch:
                break
            for item in batch:
                files.append(
                    PrFilePatch(
                        filename=str(item.get("filename", "")),
                        status=str(item.get("status", "modified")),
                        additions=max(0, int(item.get("additions", 0))),
                        deletions=max(0, int(item.get("deletions", 0))),
                        patch=str(item.get("patch") or ""),
                    )
                )
            if len(batch) < 100:
                break
        return files

    async def fetch_pr_tarball(
        self,
        repo: str,
        ref: str,
        *,
        installation_id: int | None = None,
    ) -> bytes:
        """Download repository tarball bytes for the given commit SHA or ref."""
        token = await self.get_installation_token(installation_id)
        url = f"{self._api_base}/repos/{repo}/tarball/{ref}"
        resp = await self._request("GET", url, headers=self._headers(token))
        resp.raise_for_status()
        return resp.content

    async def is_head_current(
        self,
        repo: str,
        pr_number: int,
        expected_head_sha: str,
        *,
        installation_id: int | None = None,
    ) -> bool:
        """Verify that PR head SHA has not been superseded before publishing results."""
        try:
            pr_data = await self.fetch_pr_metadata(repo, pr_number, installation_id=installation_id)
            current_sha = str((pr_data.get("head") or {}).get("sha") or "")
            return not current_sha or current_sha == expected_head_sha
        except Exception as exc:
            logger.warning("Could not verify current HEAD for %s#%s: %s", repo, pr_number, exc)
            return True

    # ------------------------------------------------------------------
    # GitHub Check Runs API (+ Commit Status fallback)
    # ------------------------------------------------------------------

    async def start_check_run(
        self,
        repo: str,
        head_sha: str,
        *,
        installation_id: int | None = None,
    ) -> int | None:
        """Create an in-progress Check Run on webhook intake."""
        token = await self.get_installation_token(installation_id)
        url = f"{self._api_base}/repos/{repo}/check-runs"
        payload = {
            "name": CHECK_RUN_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "started_at": datetime.now(UTC).isoformat(),
            "output": {
                "title": "Running DetonatePilot forensic verification...",
                "summary": "Stage 1 triage, Stage 2 isolated detonation, and Stage 3 Policy Gate are executing.",
            },
        }
        resp = await self._request("POST", url, headers=self._headers(token), json=payload)
        if resp.status_code in (200, 201):
            data = resp.json()
            check_id = data.get("id")
            return int(check_id) if check_id is not None else None

        logger.warning(
            "Unable to start GitHub Check Run on %s@%s (status=%s)",
            repo,
            head_sha[:7],
            resp.status_code,
        )
        return None

    async def publish_check_run(
        self,
        repo: str,
        head_sha: str,
        verdict: ForensicVerdict,
        *,
        telemetry: DetonationTelemetry | None = None,
        policy: PolicyDecision | None = None,
        pr_number: int | None = None,
        run_id: str | None = None,
        check_run_id: int | None = None,
        installation_id: int | None = None,
        warn_as_neutral: bool = False,
    ) -> int | None:
        """Create or complete a GitHub Check Run with verdict conclusion and structured annotations."""
        token = await self.get_installation_token(installation_id)
        conclusion = verdict_to_check_conclusion(verdict.status, warn_as_neutral=warn_as_neutral)
        output = render_check_run_output(
            verdict,
            telemetry=telemetry,
            policy=policy,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            run_id=run_id,
        )

        completed_at = datetime.now(UTC).isoformat()
        if check_run_id is not None:
            url = f"{self._api_base}/repos/{repo}/check-runs/{check_run_id}"
            payload: dict[str, Any] = {
                "status": "completed",
                "conclusion": conclusion,
                "completed_at": completed_at,
                "output": output,
            }
            resp = await self._request("PATCH", url, headers=self._headers(token), json=payload)
        else:
            url = f"{self._api_base}/repos/{repo}/check-runs"
            payload = {
                "name": CHECK_RUN_NAME,
                "head_sha": head_sha,
                "status": "completed",
                "conclusion": conclusion,
                "completed_at": completed_at,
                "output": output,
            }
            resp = await self._request("POST", url, headers=self._headers(token), json=payload)

        if resp.status_code in (200, 201):
            data = resp.json()
            resolved_id = data.get("id", check_run_id)
            return int(resolved_id) if resolved_id is not None else None

        # Graceful degradation on 403/422 (e.g. fork PR or classic PAT without checks:write)
        if resp.status_code in (403, 422):
            logger.warning(
                "Check Runs API returned %s on %s@%s; falling back to Commit Status API.",
                resp.status_code,
                repo,
                head_sha[:7],
            )
            await self._publish_commit_status_fallback(
                token=token,
                repo=repo,
                head_sha=head_sha,
                verdict=verdict,
                description=output["title"][:140],
            )
            return None

        resp.raise_for_status()
        return None

    async def _publish_commit_status_fallback(
        self,
        *,
        token: str,
        repo: str,
        head_sha: str,
        verdict: ForensicVerdict,
        description: str,
    ) -> None:
        url = f"{self._api_base}/repos/{repo}/statuses/{head_sha}"
        payload = {
            "state": _VERDICT_TO_COMMIT_STATUS.get(verdict.status, "failure"),
            "context": COMMIT_STATUS_CONTEXT,
            "description": description[:140],
        }
        try:
            resp = await self._request("POST", url, headers=self._headers(token), json=payload)
            if resp.status_code not in (200, 201):
                logger.warning("Commit Status fallback returned %s on %s@%s", resp.status_code, repo, head_sha[:7])
        except Exception as exc:
            logger.warning("Commit Status fallback failed on %s@%s: %s", repo, head_sha[:7], exc)

    # ------------------------------------------------------------------
    # Single Idempotent PR Comment (NEVER auto-approves PRs)
    # ------------------------------------------------------------------

    async def find_existing_report_comment(
        self,
        repo: str,
        pr_number: int,
        *,
        installation_id: int | None = None,
        max_pages: int = 5,
    ) -> int | None:
        """Locate an existing PR issue comment containing the DetonatePilot hidden HTML marker."""
        token = await self.get_installation_token(installation_id)
        for page in range(1, max_pages + 1):
            url = f"{self._api_base}/repos/{repo}/issues/{pr_number}/comments"
            resp = await self._request(
                "GET",
                url,
                headers=self._headers(token),
                params={"per_page": 100, "page": page},
            )
            resp.raise_for_status()
            comments = resp.json()
            if not isinstance(comments, list) or not comments:
                break
            for item in comments:
                body = str(item.get("body") or "")
                if REPORT_MARKER in body:
                    cid = item.get("id")
                    if cid is not None:
                        return int(cid)
            if len(comments) < 100:
                break
        return None

    async def upsert_pr_comment(
        self,
        repo: str,
        pr_number: int,
        body: str,
        *,
        installation_id: int | None = None,
        existing_comment_id: int | None = None,
    ) -> int | None:
        """Create or update the single idempotent DetonatePilot PR comment in-place."""
        token = await self.get_installation_token(installation_id)
        normalized_body = body if REPORT_MARKER in body else f"{REPORT_MARKER}\n{body}"

        target_id = existing_comment_id
        if target_id is None:
            target_id = await self.find_existing_report_comment(
                repo,
                pr_number,
                installation_id=installation_id,
            )

        if target_id is not None:
            url = f"{self._api_base}/repos/{repo}/issues/comments/{target_id}"
            resp = await self._request(
                "PATCH",
                url,
                headers=self._headers(token),
                json={"body": normalized_body},
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                return int(data.get("id", target_id))
            if resp.status_code != 404:
                resp.raise_for_status()

        # Not found (or previously deleted 404) -> create new comment
        url = f"{self._api_base}/repos/{repo}/issues/{pr_number}/comments"
        resp = await self._request(
            "POST",
            url,
            headers=self._headers(token),
            json={"body": normalized_body},
        )
        resp.raise_for_status()
        data = resp.json()
        cid = data.get("id")
        return int(cid) if cid is not None else None

    async def publish_forensic_report(
        self,
        *,
        repo: str,
        pr_number: int,
        head_sha: str,
        verdict: ForensicVerdict,
        telemetry: DetonationTelemetry | None = None,
        policy: PolicyDecision | None = None,
        run_id: str | None = None,
        installation_id: int | None = None,
        check_run_id: int | None = None,
        existing_comment_id: int | None = None,
        inspector_url: str | None = None,
        check_stale_head: bool = True,
    ) -> dict[str, int | None]:
        """Publish BOTH GitHub Check Run and single idempotent PR comment (never auto-approves)."""
        if check_stale_head and not await self.is_head_current(
            repo,
            pr_number,
            head_sha,
            installation_id=installation_id,
        ):
            logger.info(
                "Skipping stale GitHub report publish for %s#%s@%s (superseded by newer push).",
                repo,
                pr_number,
                head_sha[:7],
            )
            return {"check_run_id": check_run_id, "comment_id": existing_comment_id}

        published_check_id = await self.publish_check_run(
            repo=repo,
            head_sha=head_sha,
            verdict=verdict,
            telemetry=telemetry,
            policy=policy,
            pr_number=pr_number,
            run_id=run_id,
            check_run_id=check_run_id,
            installation_id=installation_id,
        )

        comment_body = render_pr_comment(
            verdict,
            telemetry=telemetry,
            policy=policy,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            run_id=run_id,
            inspector_url=inspector_url,
        )
        published_comment_id = await self.upsert_pr_comment(
            repo=repo,
            pr_number=pr_number,
            body=comment_body,
            installation_id=installation_id,
            existing_comment_id=existing_comment_id,
        )

        return {
            "check_run_id": published_check_id,
            "comment_id": published_comment_id,
        }
