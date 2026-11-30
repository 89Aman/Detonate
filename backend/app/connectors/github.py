"""Zero-secret GitHub Fly Connector client (all requests via Fly Control Plane Gateway)."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import httpx
import jwt

from app.config import Settings
from app.models import InboxItem, PrBundle, PrFilePatch


class GitHubConnectorError(RuntimeError):
    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


class GitHubConnector:
    """Calls GitHub solely through Fly's zero-secret Gateway with NO auth headers."""

    def __init__(self, http_client: httpx.AsyncClient, settings: Settings) -> None:
        self.http = http_client
        self.settings = settings
        self._inbox_cache: tuple[float, list[InboxItem]] | None = None
        self._user_cache: tuple[float, str] | None = None

    @property
    def base_url(self) -> str:
        base = self.settings.sprites_gateway_base.rstrip("/")
        return f"{base}/github/{self.settings.github_connection_id}"

    async def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        if not self.settings.github_connection_id:
            raise GitHubConnectorError("GITHUB_CONNECTION_ID is not configured", status_code=503)
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "detonate-ctrl/1.0"}
        if extra := kwargs.pop("headers", None):
            headers.update(extra)
        resp = await self.http.request(method, f"{self.base_url}{path}", headers=headers, **kwargs)
        if resp.status_code >= 400:
            raise GitHubConnectorError(
                f"GitHub Connector {method} {path} returned HTTP {resp.status_code}: {resp.text[:300]}",
                status_code=502 if resp.status_code >= 500 else resp.status_code,
            )
        return resp

    async def get_user(self, force_refresh: bool = False) -> str:
        now = time.monotonic()
        if not force_refresh and self._user_cache and (now - self._user_cache[0]) < 60.0:
            return self._user_cache[1]
        resp = await self._request("GET", "/user")
        login = str(resp.json().get("login", ""))
        self._user_cache = (now, login)
        return login

    async def list_inbox(self, force_refresh: bool = False) -> list[InboxItem]:
        now = time.monotonic()
        if not force_refresh and self._inbox_cache and (now - self._inbox_cache[0]) < 30.0:
            return self._inbox_cache[1]

        owner_login = await self.get_user(force_refresh=force_refresh)
        q1 = "/search/issues?q=is:pr+is:open+review-requested:@me&sort=updated&order=desc&per_page=15"
        q2 = f"/search/issues?q=is:pr+is:open+user:{owner_login}&sort=updated&order=desc&per_page=15"

        r1, r2 = await asyncio.gather(self._request("GET", q1), self._request("GET", q2))

        seen: dict[tuple[str, str, int], InboxItem] = {}
        for source, resp in (("review_requested", r1), ("owned_repo", r2)):
            for item in resp.json().get("items", []):
                repo_url = str(item.get("repository_url", ""))
                parts = repo_url.rstrip("/").split("/")
                if len(parts) < 2:
                    continue
                repo_owner, repo_name = parts[-2], parts[-1]
                pr_num = int(item["number"])
                key = (repo_owner, repo_name, pr_num)
                if key in seen:
                    continue
                seen[key] = InboxItem(
                    repo_owner=repo_owner,
                    repo_name=repo_name,
                    pr_number=pr_num,
                    title=str(item.get("title", "")),
                    author=str((item.get("user") or {}).get("login", "unknown")),
                    html_url=str(item.get("html_url", "")),
                    updated_at=str(item.get("updated_at", "")),
                    source=source,  # type: ignore[arg-type]
                )

        items = sorted(seen.values(), key=lambda x: x.updated_at, reverse=True)
        self._inbox_cache = (now, items)
        return items

    async def get_pr_bundle(self, owner: str, repo: str, pr_number: int) -> PrBundle:
        pr_resp, files_resp = await asyncio.gather(
            self._request("GET", f"/repos/{owner}/{repo}/pulls/{pr_number}"),
            self._request("GET", f"/repos/{owner}/{repo}/pulls/{pr_number}/files?per_page=50"),
        )
        pr_data = pr_resp.json()
        files: list[PrFilePatch] = []
        for f in files_resp.json():
            files.append(
                PrFilePatch(
                    filename=str(f.get("filename", "")),
                    status=str(f.get("status", "modified")),
                    additions=int(f.get("additions", 0)),
                    deletions=int(f.get("deletions", 0)),
                    patch=str(f.get("patch", "")),
                )
            )
        return PrBundle(
            repo_owner=owner,
            repo_name=repo,
            pr_number=pr_number,
            pr_title=str(pr_data.get("title", "")),
            pr_author=str((pr_data.get("user") or {}).get("login", "unknown")),
            head_sha=str((pr_data.get("head") or {}).get("sha", "")),
            base_sha=str((pr_data.get("base") or {}).get("sha", "")),
            html_url=str(pr_data.get("html_url", "")),
            files=files,
        )

    async def download_tarball_bytes(self, owner: str, repo: str, ref_sha: str, max_bytes: int) -> bytes:
        """Download raw archive bytes strictly in memory (never unpacked on ctrl-detonate)."""
        if not self.settings.github_connection_id:
            raise GitHubConnectorError("GITHUB_CONNECTION_ID is not configured", status_code=503)

        url = f"{self.base_url}/repos/{owner}/{repo}/tarball/{ref_sha}"
        buf = bytearray()
        async with self.http.stream(
            "GET",
            url,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "detonate-ctrl/1.0"},
            follow_redirects=True,
        ) as resp:
            if resp.status_code >= 400:
                body = await resp.aread()
                raise GitHubConnectorError(
                    f"Tarball fetch returned HTTP {resp.status_code}: {body[:200].decode(errors='replace')}",
                    status_code=502,
                )
            async for chunk in resp.aiter_bytes(chunk_size=65536):
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise GitHubConnectorError(
                        f"PR tarball exceeds {max_bytes} byte limit",
                        status_code=422,
                    )
        return bytes(buf)

    def _resolve_app_private_key(self) -> str:
        raw = self.settings.github_app_private_key.strip()
        if not raw.startswith("-----") and Path(raw).is_file():
            return Path(raw).read_text(encoding="utf-8")
        return raw.replace("\\n", "\n")

    async def _get_app_installation_token(self, owner: str, repo: str) -> str:
        now = int(time.time())
        app_jwt = jwt.encode(
            {"iat": now - 60, "exp": now + 540, "iss": self.settings.github_app_id},
            self._resolve_app_private_key(),
            algorithm="RS256",
        )
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {app_jwt}",
            "User-Agent": "detonate-ctrl/1.0",
        }
        inst = await self.http.get(f"https://api.github.com/repos/{owner}/{repo}/installation", headers=headers)
        if inst.status_code >= 400:
            raise GitHubConnectorError(
                f"GitHub App installation lookup returned HTTP {inst.status_code}: {inst.text[:300]}",
                status_code=502 if inst.status_code >= 500 else inst.status_code,
            )
        inst_id = inst.json()["id"]
        tok = await self.http.post(
            f"https://api.github.com/app/installations/{inst_id}/access_tokens",
            headers=headers,
        )
        if tok.status_code >= 400:
            raise GitHubConnectorError(
                f"GitHub App token exchange returned HTTP {tok.status_code}: {tok.text[:300]}",
                status_code=502 if tok.status_code >= 500 else tok.status_code,
            )
        return str(tok.json()["token"])

    async def post_pr_comment(self, owner: str, repo: str, pr_number: int, markdown: str) -> tuple[int, str]:
        """Post forensic audit comment ONLY after explicit owner approval."""
        if self.settings.github_app_id and self.settings.github_app_private_key:
            token = await self._get_app_installation_token(owner, repo)
            resp = await self.http.post(
                f"https://api.github.com/repos/{owner}/{repo}/issues/{pr_number}/comments",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {token}",
                    "User-Agent": "detonate-ctrl/1.0",
                },
                json={"body": markdown},
            )
            if resp.status_code >= 400:
                raise GitHubConnectorError(
                    f"GitHub App comment POST returned HTTP {resp.status_code}: {resp.text[:300]}",
                    status_code=502 if resp.status_code >= 500 else resp.status_code,
                )
            data = resp.json()
            return int(data["id"]), str(data["html_url"])

        resp = await self._request(
            "POST",
            f"/repos/{owner}/{repo}/issues/{pr_number}/comments",
            json={"body": markdown},
        )
        data = resp.json()
        return int(data["id"]), str(data["html_url"])
