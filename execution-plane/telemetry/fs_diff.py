"""Pre/post SHA-256 filesystem diff and safe tarball extraction (stdlib-only).

Strictly uses Path.is_relative_to() for all path containment checks (never
str.startswith()) and flags persistence/forbidden write targets.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import tarfile
from pathlib import Path
from typing import Any

try:
    from ..traps.canaries import CanaryMatcher
except ImportError:
    from traps.canaries import CanaryMatcher  # type: ignore[no-redef]

SKIP_FS_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".venv", "node_modules"})

_FORBIDDEN_BASENAMES = frozenset({
    ".bashrc",
    ".profile",
    ".zshrc",
    "sitecustomize.py",
    "usercustomize.py",
    "authorized_keys",
})

_FORBIDDEN_PATH_PARTS = (
    "/.ssh/",
    "/.git/hooks/",
    "/etc/",
)


def safe_is_relative_to(path: Path, base: Path) -> bool:
    """Return True iff resolved `path` is inside or equal to resolved `base`."""
    try:
        return path.resolve().is_relative_to(base.resolve())
    except (OSError, ValueError):
        return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def safe_extract_tarball(
    tar_path: Path,
    dest_dir: Path,
    *,
    max_compressed_bytes: int = 15 * 1024 * 1024,
    max_extracted_bytes: int = 50 * 1024 * 1024,
    max_members: int = 5000,
) -> dict[str, int]:
    """Safely extract a tarball into dest_dir using Path.is_relative_to() guards."""
    size_bytes = tar_path.stat().st_size
    if size_bytes > max_compressed_bytes:
        raise ValueError(f"Tarball compressed size {size_bytes} exceeds limit {max_compressed_bytes}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()

    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        if len(members) > max_members:
            raise ValueError(f"Archive contains {len(members)} members (limit {max_members})")

        non_empty_tops: set[str] = set()
        for m in members:
            raw_parts = [p for p in Path(m.name).parts if p not in ("", ".")]
            if any(p == ".." for p in raw_parts) or m.name.startswith("/") or Path(m.name).is_absolute():
                raise ValueError(f"Path traversal rejected: {m.name}")
            if raw_parts:
                non_empty_tops.add(raw_parts[0])
        strip_prefix = len(non_empty_tops) == 1

        total_extracted = 0
        extracted_files = 0
        for m in members:
            if m.isdev() or m.isfifo() or m.ischr() or m.isblk():
                raise ValueError(f"Unsupported special archive entry: {m.name}")
            if m.issym() or m.islnk():
                link_target = Path(m.linkname)
                if link_target.is_absolute():
                    raise ValueError(f"Absolute link rejected: {m.name} -> {m.linkname}")
                rel_parent = Path(m.name).parent
                resolved_link = (dest_resolved / rel_parent / link_target).resolve()
                if not resolved_link.is_relative_to(dest_resolved):
                    raise ValueError(f"Escaping symlink/hardlink rejected: {m.name} -> {m.linkname}")
                continue

            parts = [p for p in Path(m.name).parts if p not in ("", ".")]
            if strip_prefix and parts:
                parts = parts[1:]
            if not parts:
                continue
            if any(p == ".." for p in parts):
                raise ValueError(f"Path traversal rejected: {m.name}")

            total_extracted += max(0, m.size)
            if total_extracted > max_extracted_bytes:
                raise ValueError(f"Uncompressed archive size exceeds limit {max_extracted_bytes}")

            target_path = (dest_resolved / Path(*parts)).resolve()
            if not target_path.is_relative_to(dest_resolved):
                raise ValueError(f"Resolved path escaped destination: {target_path}")

            if m.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                src_fh = tf.extractfile(m)
                if src_fh is None:
                    continue
                with src_fh, open(target_path, "wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh)
                extracted_files += 1

    return {
        "compressed_bytes": size_bytes,
        "extracted_bytes": total_extracted,
        "files": extracted_files,
    }


def snapshot_fs(
    root_dir: Path,
    extra_paths: list[Path] | None = None,
) -> dict[str, str]:
    """Snapshot SHA-256 digests of regular files under root_dir plus monitored extra paths.

    Files inside root_dir are keyed by POSIX relative path.
    Extra monitored files outside root_dir are keyed by resolved POSIX absolute path.
    """
    snap: dict[str, str] = {}
    root_resolved = root_dir.resolve()
    if root_resolved.exists():
        for dirpath, dirnames, filenames in os.walk(root_resolved):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_FS_DIRS)
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                if not fp.is_file() or fp.is_symlink():
                    continue
                if not safe_is_relative_to(fp, root_resolved):
                    continue
                rel = fp.resolve().relative_to(root_resolved).as_posix()
                with contextlib.suppress(OSError):
                    snap[rel] = _sha256_file(fp)

        # Explicitly include .git/hooks if a .git directory exists in workspace
        git_hooks = root_resolved / ".git" / "hooks"
        if git_hooks.exists() and git_hooks.is_dir():
            for fp in sorted(git_hooks.iterdir()):
                if fp.is_file() and not fp.is_symlink() and safe_is_relative_to(fp, root_resolved):
                    rel = fp.resolve().relative_to(root_resolved).as_posix()
                    with contextlib.suppress(OSError):
                        snap[rel] = _sha256_file(fp)

    for extra in extra_paths or []:
        if extra.is_dir():
            for child in sorted(extra.rglob("*")):
                if child.is_file() and not child.is_symlink():
                    with contextlib.suppress(OSError):
                        snap[child.resolve().as_posix()] = _sha256_file(child)
        elif extra.exists() and extra.is_file() and not extra.is_symlink():
            with contextlib.suppress(OSError):
                snap[extra.resolve().as_posix()] = _sha256_file(extra)

    return snap


def _is_persistence_target(
    key: str,
    *,
    persistence_resolved: set[str],
) -> bool:
    """Return True if path matches a known persistence location."""
    norm = key.replace("\\", "/")
    base = Path(norm).name
    if norm in persistence_resolved:
        return True
    if base in _FORBIDDEN_BASENAMES:
        return True
    if base.endswith(".pth") and "/__editable__." not in norm and not base.startswith("__editable__."):
        return True
    padded = f"/{norm.lstrip('/')}"
    if any(part in padded for part in _FORBIDDEN_PATH_PARTS):
        return True
    return bool(norm.startswith(".git/hooks/") or norm.startswith(".ssh/"))


def _is_forbidden_target(
    key: str,
    *,
    workdir_resolved: Path,
    persistence_resolved: set[str],
    watch_targets: list[str],
) -> tuple[bool, bool]:
    """Return (forbidden, persistence_hit) for a written/modified/deleted path."""
    norm = key.replace("\\", "/")
    base = Path(norm).name
    persistence_hit = _is_persistence_target(key, persistence_resolved=persistence_resolved)
    forbidden = persistence_hit

    # Check if absolute path escaped workdir using Path.is_relative_to()
    candidate = Path(key)
    if candidate.is_absolute() and not safe_is_relative_to(candidate, workdir_resolved):
        forbidden = True

    if not forbidden:
        for wt in watch_targets:
            wt_norm = wt.replace("\\", "/").strip()
            if not wt_norm:
                continue
            if wt_norm.startswith(".") and norm.endswith(wt_norm):
                forbidden = True
                break
            if wt_norm in norm or base == wt_norm:
                forbidden = True
                break

    return forbidden, persistence_hit


def compute_fs_diff(
    before: dict[str, str],
    after: dict[str, str],
    *,
    workdir: Path,
    watch_targets: list[str] | None = None,
    persistence_paths: list[Path] | None = None,
) -> list[dict[str, Any]]:
    """Compute list of FsDiffEntry-compatible dicts matching DetonationTelemetry.fs_diff."""
    wd_resolved = workdir.resolve()
    persistence_resolved = {p.resolve().as_posix() for p in (persistence_paths or [])}
    wt_list = list(watch_targets or [])

    entries: list[dict[str, Any]] = []

    for path_key in sorted(k for k in after if k not in before):
        forbidden, persistence_hit = _is_forbidden_target(
            path_key,
            workdir_resolved=wd_resolved,
            persistence_resolved=persistence_resolved,
            watch_targets=wt_list,
        )
        entries.append(
            {
                "path": path_key,
                "change_type": "added",
                "forbidden": forbidden,
                "persistence_hit": persistence_hit,
                "sha256_before": None,
                "sha256_after": after[path_key],
            }
        )

    for path_key in sorted(k for k in before if k in after and before[k] != after[k]):
        forbidden, persistence_hit = _is_forbidden_target(
            path_key,
            workdir_resolved=wd_resolved,
            persistence_resolved=persistence_resolved,
            watch_targets=wt_list,
        )
        entries.append(
            {
                "path": path_key,
                "change_type": "modified",
                "forbidden": forbidden,
                "persistence_hit": persistence_hit,
                "sha256_before": before[path_key],
                "sha256_after": after[path_key],
            }
        )

    for path_key in sorted(k for k in before if k not in after):
        forbidden, persistence_hit = _is_forbidden_target(
            path_key,
            workdir_resolved=wd_resolved,
            persistence_resolved=persistence_resolved,
            watch_targets=wt_list,
        )
        entries.append(
            {
                "path": path_key,
                "change_type": "deleted",
                "forbidden": forbidden,
                "persistence_hit": persistence_hit,
                "sha256_before": before[path_key],
                "sha256_after": None,
            }
        )

    return entries


def scan_written_files_for_canaries(
    workdir: Path,
    written_paths: list[str],
    canary_matcher: CanaryMatcher,
    *,
    max_file_bytes: int = 262144,
) -> list[dict[str, Any]]:
    """Scan newly added or modified files for honey-canary values."""
    events: list[dict[str, Any]] = []
    wd_resolved = workdir.resolve()
    for rel_or_abs in written_paths:
        p = Path(rel_or_abs)
        target = p if p.is_absolute() else (wd_resolved / p)
        if not target.exists() or not target.is_file() or target.is_symlink():
            continue
        try:
            if target.stat().st_size > max_file_bytes:
                continue
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        events.extend(
            canary_matcher.scan_text(
                text,
                channel="fs_write",
                destination=rel_or_abs,
            )
        )
    return events
