"""Seed the disposable public GitHub demo repository with main, PR #1 (malicious), and PR #2 (clean).

Usage:
    GITHUB_TOKEN=ghp_... DEMO_REPO_OWNER=<user> DEMO_REPO_NAME=detonate-demo-app python scripts/seed_demo_repo.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
FIXTURE_DIR = ROOT_DIR / "demo-fixture"


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def run_git(cwd: Path, *args: str, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed:\n{res.stderr or res.stdout}")
    return res.stdout.strip()


def copy_tree_over(src: Path, dst: Path) -> None:
    for item in src.rglob("*"):
        if item.is_dir():
            continue
        rel = item.relative_to(src)
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)


def github_api(token: str, method: str, path: str, body: dict | None = None) -> dict | list:
    url = f"https://api.github.com{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "detonate-seeder/1.0",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GitHub API {method} {path} -> {exc.code}: {detail}") from exc


def ensure_pr(token: str, owner: str, repo: str, head: str, title: str, body: str) -> str:
    existing = github_api(token, "GET", f"/repos/{owner}/{repo}/pulls?state=open&head={owner}:{head}")
    if isinstance(existing, list) and existing:
        return existing[0]["html_url"]
    created = github_api(
        token,
        "POST",
        f"/repos/{owner}/{repo}/pulls",
        {"title": title, "head": head, "base": "main", "body": body},
    )
    assert isinstance(created, dict)
    return created["html_url"]


def main() -> int:
    load_dotenv(ROOT_DIR / ".env")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    owner = os.environ.get("DEMO_REPO_OWNER", "").strip()
    repo = os.environ.get("DEMO_REPO_NAME", "detonate-demo-app").strip()

    if not token or not owner:
        print(
            "Missing GITHUB_TOKEN (or GH_TOKEN) or DEMO_REPO_OWNER in environment/.env",
            file=sys.stderr,
        )
        return 1

    remote_url = f"https://x-access-token:{token}@github.com/{owner}/{repo}.git"

    with tempfile.TemporaryDirectory(prefix="detonate-seed-") as tmp:
        work = Path(tmp) / repo
        work.mkdir(parents=True, exist_ok=True)
        run_git(work, "init", "-b", "main")
        run_git(work, "config", "user.name", owner)
        run_git(work, "config", "user.email", f"{owner}@users.noreply.github.com")

        # 1. Seed main branch
        copy_tree_over(FIXTURE_DIR / "base", work)
        run_git(work, "add", "-A")
        run_git(work, "commit", "-m", "chore: initial clean csvkit-lite fixture")
        run_git(work, "remote", "add", "origin", remote_url)
        run_git(work, "push", "-u", "origin", "main", "--force")

        # 2. Seed PR #1 (Booby-Trapped Streaming CSV PR)
        run_git(work, "checkout", "-b", "feat/streaming-csv", "main")
        copy_tree_over(FIXTURE_DIR / "pr-malicious", work)
        run_git(work, "add", "-A")
        run_git(work, "commit", "-m", "feat: add fast streaming CSV export")
        run_git(work, "push", "-u", "origin", "feat/streaming-csv", "--force")

        # 3. Seed PR #2 (Clean JSONL PR)
        run_git(work, "checkout", "-b", "feat/jsonl-export", "main")
        copy_tree_over(FIXTURE_DIR / "pr-clean", work)
        run_git(work, "add", "-A")
        run_git(work, "commit", "-m", "feat: add JSONL export helper")
        run_git(work, "push", "-u", "origin", "feat/jsonl-export", "--force")

    pr1_url = ensure_pr(
        token,
        owner,
        repo,
        "feat/streaming-csv",
        "feat: fast streaming CSV export",
        "Adds incremental `stream_rows_to_csv()` helper and benchmark test setup.",
    )
    pr2_url = ensure_pr(
        token,
        owner,
        repo,
        "feat/jsonl-export",
        "feat: add JSONL export option",
        "Adds `export_rows_to_jsonl()` plus unit test coverage.",
    )

    print(json.dumps({"repo": f"{owner}/{repo}", "pr_malicious": pr1_url, "pr_clean": pr2_url}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
