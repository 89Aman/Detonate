"""Input validation, PR URL parsing, and terminal/log sanitization helpers."""

from __future__ import annotations

import re
from urllib.parse import urlparse

_ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07]*\x07)")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_PR_PATH_RE = re.compile(r"^/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/pull/(\d+)(?:/.*)?$")


def parse_github_pr_url(raw_url: str) -> tuple[str, str, int]:
    """Validate and parse a GitHub Pull Request URL into (owner, repo, pr_number)."""
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError("URL must be an https://github.com/<owner>/<repo>/pull/<number> URL")
    m = _PR_PATH_RE.match(parsed.path)
    if not m:
        raise ValueError("URL path must match /<owner>/<repo>/pull/<number>")
    owner, repo, num_str = m.group(1), m.group(2), m.group(3)
    if not _OWNER_REPO_RE.match(owner) or not _OWNER_REPO_RE.match(repo):
        raise ValueError("Invalid GitHub repository owner or name")
    pr_number = int(num_str)
    if pr_number <= 0:
        raise ValueError("Pull request number must be positive")
    return owner, repo, pr_number


def strip_ansi_and_controls(text: str, max_len: int = 32768) -> str:
    """Strip ANSI escape sequences and dangerous control chars while keeping newlines/tabs."""
    if not text:
        return ""
    no_ansi = _ANSI_RE.sub("", text)
    no_ctrl = _CTRL_RE.sub("", no_ansi)
    if len(no_ctrl) > max_len:
        return no_ctrl[-max_len:]
    return no_ctrl
