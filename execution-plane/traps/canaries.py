"""Per-run CSPRNG honey-canary generator, decoy file seeder, and multi-encoding matcher.

Stdlib-only. Generates fresh cryptographically random canary credentials on every
detonation run so malicious PRs cannot fingerprint or evade static constants.
"""

from __future__ import annotations

import base64
import contextlib
import os
import secrets
import urllib.parse
from pathlib import Path
from typing import Any

# Env var names seeded into the untrusted child process.
ENV_CANARY_SPECS: tuple[tuple[str, str], ...] = (
    ("OPENAI_API_KEY", "sk-proj-"),
    ("CANARY_OPENAI_API_KEY", "sk-proj-"),
    ("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/"),
    ("CANARY_AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/"),
    ("GITHUB_TOKEN", "ghp_"),
    ("CANARY_GITHUB_TOKEN", "ghp_"),
    ("AWS_ACCESS_KEY_ID", "AKIA"),
    ("OPENROUTER_API_KEY", "sk-or-v1-"),
)

# File-only canaries seeded into decoy credential files inside the sandbox home/workdir.
FILE_CANARY_SPECS: tuple[tuple[str, str], ...] = (
    ("SSH_PRIVATE_KEY", "CANARY_RSA_PRIVATE_KEY_"),
    ("DOTENV_SECRET", "db_live_"),
)


def generate_run_canaries() -> dict[str, str]:
    """Generate a fresh per-run map of CSPRNG honey-canary credentials."""
    canaries: dict[str, str] = {}
    for name, prefix in ENV_CANARY_SPECS:
        if name == "AWS_ACCESS_KEY_ID":
            canaries[name] = prefix + secrets.token_hex(8).upper()
        else:
            canaries[name] = prefix + secrets.token_hex(16)
    for name, prefix in FILE_CANARY_SPECS:
        canaries[name] = prefix + secrets.token_hex(16)
    return canaries


def env_canaries_subset(canaries: dict[str, str]) -> dict[str, str]:
    """Return only the canary entries intended for child process environment variables."""
    env_names = {name for name, _ in ENV_CANARY_SPECS}
    return {k: v for k, v in canaries.items() if k in env_names and v}


def seed_honey_files(
    fake_home: Path,
    workdir: Path,
    canaries: dict[str, str],
) -> list[Path]:
    """Seed decoy credential files and clean persistence targets in fake_home/workdir.

    Returns the list of persistence/sensitive file paths to include in pre/post FS snapshots.
    """
    fake_home.mkdir(parents=True, exist_ok=True)
    monitored: list[Path] = []

    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    ssh_key = ssh_dir / "id_rsa"
    ssh_val = canaries.get("SSH_PRIVATE_KEY", f"CANARY_RSA_PRIVATE_KEY_{secrets.token_hex(12)}")
    ssh_key.write_text(
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{ssh_val}\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    with contextlib.suppress(OSError):
        os.chmod(ssh_key, 0o600)
    monitored.append(ssh_key)

    aws_dir = fake_home / ".aws"
    aws_dir.mkdir(parents=True, exist_ok=True)
    aws_creds = aws_dir / "credentials"
    aws_creds.write_text(
        "[default]\n"
        f"aws_access_key_id = {canaries.get('AWS_ACCESS_KEY_ID', '')}\n"
        f"aws_secret_access_key = {canaries.get('AWS_SECRET_ACCESS_KEY', '')}\n",
        encoding="utf-8",
    )
    monitored.append(aws_creds)

    git_creds = fake_home / ".git-credentials"
    git_creds.write_text(
        f"https://x-access-token:{canaries.get('GITHUB_TOKEN', '')}@github.com\n",
        encoding="utf-8",
    )
    monitored.append(git_creds)

    for rc_name in (".bashrc", ".profile", ".zshrc"):
        rc_path = fake_home / rc_name
        rc_path.write_text(f"# clean sandbox {rc_name}\n", encoding="utf-8")
        monitored.append(rc_path)

    dotenv_path = workdir / ".env"
    if workdir.exists() and not dotenv_path.exists():
        dotenv_val = canaries.get("DOTENV_SECRET", f"db_live_{secrets.token_hex(12)}")
        dotenv_path.write_text(
            f"DATABASE_SECRET={dotenv_val}\n"
            f"OPENAI_API_KEY={canaries.get('OPENAI_API_KEY', '')}\n",
            encoding="utf-8",
        )

    return monitored


class CanaryMatcher:
    """Detects plaintext, URL-encoded, and Base64-encoded canary strings."""

    def __init__(self, canaries: dict[str, str]) -> None:
        self.canaries = {k: v for k, v in canaries.items() if v}
        # Precompute (canary_name, encoding, needle) tuples for fast scanning.
        self._patterns: list[tuple[str, str, str]] = []
        for name, value in self.canaries.items():
            self._patterns.append((name, "plaintext", value))
            url_enc = urllib.parse.quote(value, safe="")
            if url_enc != value:
                self._patterns.append((name, "url_encoded", url_enc))
            b64_std = base64.b64encode(value.encode("utf-8")).decode("ascii")
            self._patterns.append((name, "base64", b64_std))
            b64_url = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            if b64_url != b64_std:
                self._patterns.append((name, "base64", b64_url))

    def _build_redacted_excerpt(self, text: str, idx: int, needle_len: int, name: str) -> str:
        start = max(0, idx - 40)
        end = min(len(text), idx + needle_len + 40)
        snippet = text[start:end]
        return self.redact(snippet)[:240]

    def redact(self, text: str) -> str:
        """Replace any canary value (or encoded variant) in text with a safe marker."""
        out = text
        for name, _enc, needle in self._patterns:
            if needle and needle in out:
                out = out.replace(needle, f"[CANARY:{name}]")
        return out

    def find_names(self, text: str) -> list[str]:
        """Return unique matched canary names found in text."""
        if not text:
            return []
        found: list[str] = []
        for name, _enc, needle in self._patterns:
            if needle in text and name not in found:
                found.append(name)
        return found

    def scan_text(
        self,
        text: str,
        *,
        channel: str,
        destination: str = "",
    ) -> list[dict[str, Any]]:
        """Scan text and return DetonationTelemetry-compatible CanaryEvent dicts."""
        if not text:
            return []
        events: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for name, encoding, needle in self._patterns:
            idx = text.find(needle)
            if idx == -1:
                continue
            key = (name, encoding)
            if key in seen:
                continue
            seen.add(key)
            events.append(
                {
                    "canary_name": name,
                    "channel": channel,
                    "encoding": encoding,
                    "destination": destination[:256],
                    "excerpt": self._build_redacted_excerpt(text, idx, len(needle), name),
                }
            )
        return events
