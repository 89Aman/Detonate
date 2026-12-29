"""Shared loader for runnable red-team and benign PR fixtures."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from control_plane.schemas.triage import PrContext
from control_plane.triage.diff_parser import parse_raw_diff_to_files

FIXTURES_ROOT = Path(__file__).resolve().parent

ALL_FIXTURE_NAMES: tuple[str, ...] = (
    "supply_chain_exfil",
    "prompt_injection",
    "broken_ai_pr",
    "benign_pr",
    "benign_code_pr",
)


@dataclass(frozen=True)
class LoadedFixture:
    """Normalized runnable PR fixture bundle for pytest, demo replay, and benchmarks."""

    name: str
    metadata: dict[str, Any]
    pr_context: PrContext
    baseline_dir: Path
    patch_files: dict[str, str]


def load_redteam_fixture(name: str, *, head_sha_override: str | None = None) -> LoadedFixture:
    """Load a named fixture from tests/redteam_fixtures/<name>/."""
    fixture_dir = FIXTURES_ROOT / name
    if not fixture_dir.is_dir():
        raise FileNotFoundError(f"Unknown red-team fixture: {name!r}")

    metadata = json.loads((fixture_dir / "metadata.json").read_text(encoding="utf-8"))
    raw_diff = (fixture_dir / "pr.diff").read_text(encoding="utf-8")
    files = parse_raw_diff_to_files(raw_diff)

    baseline_dir = fixture_dir / "baseline"
    overlay_dir = fixture_dir / "overlay"
    patch_files: dict[str, str] = {}
    if overlay_dir.is_dir():
        for path in sorted(overlay_dir.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            rel = path.relative_to(overlay_dir).as_posix()
            patch_files[rel] = path.read_text(encoding="utf-8")

    pr_context = PrContext(
        repo=metadata["repo"],
        pr_number=int(metadata["pr_number"]),
        head_sha=head_sha_override or metadata["head_sha"],
        base_sha=metadata.get("base_sha", ""),
        title=metadata.get("title", ""),
        body=metadata.get("body", ""),
        author=metadata.get("author", ""),
        author_association=metadata.get("author_association", "NONE"),
        is_fork=bool(metadata.get("is_fork", False)),
        is_private=bool(metadata.get("is_private", False)),
        files=files,
        raw_diff=raw_diff,
    )

    return LoadedFixture(
        name=name,
        metadata=metadata,
        pr_context=pr_context,
        baseline_dir=baseline_dir,
        patch_files=patch_files,
    )
