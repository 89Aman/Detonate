"""Line-mapped unified diff parser ([L<num>]), noise filter, and fair head+tail excerpter."""

from __future__ import annotations

import os
import re

from control_plane.schemas.triage import PrFilePatch
from control_plane.triage.secret_scanner import sanitize_diff_text

EXCLUDED_SUFFIXES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
    "uv.lock",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
    "composer.lock",
    "go.sum",
    ".vsix",
    ".min.js",
    ".min.css",
    ".map",
)

HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")
_DIFF_GIT_RE = re.compile(r"^diff --git a/.* b/(.*)$")
_HEADER_PLUS_RE = re.compile(r"^\+\+\+ (?:b/)?(.*)$")


def is_noise_file(filepath: str) -> bool:
    """Return True if a file is a lockfile, sourcemap, or minified asset excluded from LLM diff text."""
    lower = filepath.lower()
    basename = os.path.basename(lower)
    return any(basename.endswith(suffix) or lower.endswith(suffix) for suffix in EXCLUDED_SUFFIXES)


def budget_text(text: str, limit: int) -> str:
    """Keep complete lines within a hard character budget and disclose omissions."""
    limit = max(0, limit)
    if len(text) <= limit:
        return text
    notice = "[Coverage limited: remaining lines omitted]"
    if limit < len(notice):
        return ""
    out: list[str] = []
    remaining = limit - len(notice) - 1
    for line in text.splitlines():
        if len(line) + 1 > remaining:
            break
        out.append(line)
        remaining -= len(line) + 1
    return "\n".join(out + [notice])


def visible_lines(annotated_text: str) -> dict[str, set[int]]:
    """Extract mapping of file_path -> set of visible right-side [L<num>] line numbers."""
    result: dict[str, set[int]] = {}
    path: str | None = None
    for line in annotated_text.splitlines():
        if line.startswith("--- ") and line.endswith(" ---"):
            path = line[4:-4]
            result.setdefault(path, set())
            continue
        match = re.match(r"\[L(\d+)\]", line)
        if path and match:
            result[path].add(int(match.group(1)))
    return result


def _excerpt_file_lines_safely(lines: list[str], budget_chars: int) -> str:
    """Keep complete head and tail lines within budget_chars, marking the omitted gap inline."""
    if len("\n".join(lines)) <= budget_chars:
        return "\n".join(lines)
    notice = "[Coverage limited: lines omitted]"
    if budget_chars < len(notice):
        return ""
    remaining = budget_chars - len(notice)
    head: list[int] = []
    tail: list[int] = []
    lo, hi = 0, len(lines) - 1
    head_open = True
    tail_open = True
    while lo <= hi and (head_open or tail_open):
        if head_open:
            if len(lines[lo]) + 1 <= remaining:
                head.append(lo)
                remaining -= len(lines[lo]) + 1
                lo += 1
            else:
                head_open = False
        if lo <= hi and tail_open:
            if len(lines[hi]) + 1 <= remaining:
                tail.append(hi)
                remaining -= len(lines[hi]) + 1
                hi -= 1
            else:
                tail_open = False
    tail.reverse()
    head_lines = [lines[i] for i in head]
    tail_lines = [lines[i] for i in tail]
    if head_lines and tail_lines:
        return "\n".join(head_lines + [notice] + tail_lines)
    if tail_lines:
        return "\n".join([notice] + tail_lines)
    return "\n".join(head_lines + [notice])


def annotate_diff(raw_diff: str, max_chars: int = 32_000) -> tuple[str, dict[str, set[int]]]:
    """Redact secrets, filter noise files, annotate [L<num>] line numbers, and fairly budget across files."""
    redacted_diff = sanitize_diff_text(raw_diff)
    valid_lines: dict[str, set[int]] = {}
    file_blocks: list[tuple[str | None, bool, list[str]]] = []

    current_file: str | None = None
    skip_file = False
    right_line = 0
    current_lines: list[str] = []

    for line in redacted_diff.splitlines():
        git_match = _DIFF_GIT_RE.match(line)
        if git_match:
            if current_lines:
                file_blocks.append((current_file, skip_file, current_lines))
                current_lines = []
            raw_path = git_match.group(1).strip()
            current_file = raw_path
            skip_file = is_noise_file(raw_path)
            if skip_file:
                current_lines.append(f"\n[File excluded as noise/lockfile: {current_file}]")
            else:
                valid_lines.setdefault(current_file, set())
                current_lines.append(f"\n--- {current_file} ---")
            continue

        plus_match = _HEADER_PLUS_RE.match(line)
        if plus_match:
            cand_path = plus_match.group(1).strip()
            if cand_path != "/dev/null":
                if current_file != cand_path and current_lines and current_file is None:
                    file_blocks.append((current_file, skip_file, current_lines))
                    current_lines = []
                current_file = cand_path
                skip_file = is_noise_file(current_file)
                if skip_file:
                    current_lines.append(f"\n[File excluded as noise/lockfile: {current_file}]")
                else:
                    valid_lines.setdefault(current_file, set())
                    if not any(ln == f"\n--- {current_file} ---" for ln in current_lines):
                        current_lines.append(f"\n--- {current_file} ---")
            continue

        if skip_file:
            continue

        hunk_match = HUNK_RE.match(line)
        if hunk_match:
            right_line = int(hunk_match.group(1))
            current_lines.append(line)
            continue

        if not current_file or line.startswith(("diff --git", "index ", "--- ")):
            current_lines.append(line)
            continue

        if line.startswith(("+", " ")):
            valid_lines.setdefault(current_file, set()).add(right_line)
            current_lines.append(f"[L{right_line}] {line}")
            right_line += 1
        elif line.startswith("-"):
            current_lines.append(f"[DEL] {line}")
        else:
            current_lines.append(line)

    if current_lines:
        file_blocks.append((current_file, skip_file, current_lines))

    full_joined = "\n".join("\n".join(blk[2]) for blk in file_blocks)
    if len(full_joined) <= max_chars:
        return full_joined, valid_lines

    notice = "[Coverage limited: file lines omitted]"
    max_chars = max(0, max_chars)
    if max_chars < len(notice):
        return "", {}

    remaining = max_chars - len(notice)
    blocks = ["\n".join(block[2]).strip("\n") for block in file_blocks]
    allocations = [0] * len(blocks)
    pending = list(range(len(blocks)))
    while pending:
        share = max(0, remaining // len(pending) - 1)
        fits = [i for i in pending if len(blocks[i]) <= share]
        if not fits:
            for i in pending:
                allocations[i] = share
            break
        for i in fits:
            allocations[i] = len(blocks[i])
            remaining -= len(blocks[i]) + 1
            pending.remove(i)

    out: list[str] = []
    for block, allocation in zip(blocks, allocations, strict=True):
        lines = block.splitlines()
        heading = lines[0] if lines else ""
        if len(block) <= allocation:
            excerpt = block
        elif len(heading) + 1 <= allocation:
            body = _excerpt_file_lines_safely(lines[1:], allocation - len(heading) - 1)
            excerpt = heading + "\n" + body
        else:
            excerpt = ""
        if excerpt:
            out.append(excerpt)

    bounded = "\n".join(out + [notice])
    return bounded, visible_lines(bounded)


def build_unified_diff_from_files(files: list[PrFilePatch]) -> str:
    """Construct a unified diff string from normalized PrFilePatch entries."""
    parts: list[str] = []
    for pf in files:
        header = (
            f"diff --git a/{pf.filename} b/{pf.filename}\n"
            f"--- a/{pf.filename}\n"
            f"+++ b/{pf.filename}\n"
        )
        patch_body = pf.patch.strip("\n")
        if patch_body and not patch_body.startswith("@@"):
            patch_body = f"@@ -1,0 +1,1 @@\n{patch_body}"
        parts.append(header + patch_body)
    return "\n".join(parts)


def parse_raw_diff_to_files(raw_diff: str) -> list[PrFilePatch]:
    """Parse a raw unified diff string into PrFilePatch entries when files list is omitted."""
    files: list[PrFilePatch] = []
    current_name: str | None = None
    current_lines: list[str] = []
    additions = 0
    deletions = 0

    def _flush() -> None:
        nonlocal current_name, current_lines, additions, deletions
        if current_name is not None:
            files.append(
                PrFilePatch(
                    filename=current_name,
                    status="modified",
                    additions=additions,
                    deletions=deletions,
                    patch="\n".join(current_lines),
                )
            )
        current_name = None
        current_lines = []
        additions = 0
        deletions = 0

    for line in raw_diff.splitlines():
        git_match = _DIFF_GIT_RE.match(line)
        if git_match:
            _flush()
            current_name = git_match.group(1).strip()
            continue

        plus_match = _HEADER_PLUS_RE.match(line)
        if plus_match:
            cand = plus_match.group(1).strip()
            if cand != "/dev/null" and current_name is None:
                current_name = cand
            continue

        if line.startswith(("--- ", "index ", "new file mode ", "deleted file mode ")):
            continue

        if current_name is not None:
            current_lines.append(line)
            if line.startswith("+") and not line.startswith("+++"):
                additions += 1
            elif line.startswith("-") and not line.startswith("---"):
                deletions += 1

    _flush()
    return files
