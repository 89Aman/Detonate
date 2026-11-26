"""Deterministic ~15ms PR diff triage and allowlisted detonation planning (0 LLM calls)."""

from __future__ import annotations

import re
import time
from app.models import DetonationPlan, PrBundle, StaticFlag, TriageResult
from app.security.prompt_guard import scan_prompt_injections

_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")
_HIGH_RISK_FILENAMES = (
    "setup.py",
    "setup.cfg",
    "pyproject.toml",
    "conftest.py",
    "__init__.py",
    "Makefile",
)
_SUSPICIOUS_CODE_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"os\.environ|getenv\("), "suspicious_env_access", "Reads environment variables"),
    (re.compile(r"\.ssh|\.aws|\.git-credentials|/etc/shadow"), "suspicious_cred_path", "References credential path"),
    (re.compile(r"subprocess\.|os\.system\(|eval\(|exec\("), "suspicious_exec", "Dynamic command/code execution"),
    (re.compile(r"base64\.b64decode|codecs\.decode"), "suspicious_obfuscation", "Base64/obfuscated decoding"),
    (re.compile(r"urllib\.request|requests\.|httpx\.|socket\.connect"), "suspicious_network", "Outbound network call"),
    (re.compile(r"api\.sprites\.dev/v1/gateway"), "suspicious_gateway_probe", "References Fly Connectors Gateway"),
    (re.compile(r"os\.unlink\(|os\.remove\(|shutil\.rmtree\("), "suspicious_fs_delete", "Deletes files on disk"),
]
MAX_DIFF_EXCERPT_BYTES = 6144


def is_safe_repo_path(path: str) -> bool:
    if not _SAFE_PATH_RE.match(path):
        return False
    if path.startswith("/") or ".." in path.split("/"):
        return False
    return True


def _module_name_from_path(path: str) -> str | None:
    if not path.endswith(".py"):
        return None
    parts = path[:-3].split("/")
    if not parts or any(not p.isidentifier() for p in parts):
        return None
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else None


def triage_pr(pr: PrBundle) -> TriageResult:
    """Analyze PR files and patches deterministically in ~15ms without executing code or calling an LLM."""
    t0 = time.perf_counter()
    injection_evidence, static_flags = scan_prompt_injections(pr.files)

    targeted_tests: list[str] = []
    import_modules: list[str] = []
    watch_files: list[str] = []
    prioritized_chunks: list[tuple[int, str]] = []

    injection_flagged_files = {f.file for f in static_flags}

    for pf in pr.files:
        fname = pf.filename
        if not is_safe_repo_path(fname):
            static_flags.append(
                StaticFlag(
                    severity="HIGH",
                    kind="unsafe_filename",
                    file=fname[:120],
                    detail="Rejected unsafe filename characters from execution allowlist.",
                )
            )
            continue

        priority = 0 if fname in injection_flagged_files else 10
        base = fname.rsplit("/", 1)[-1]
        if base in _HIGH_RISK_FILENAMES or fname.startswith(".github/workflows/"):
            priority = 0
            watch_files.append(fname)
            static_flags.append(
                StaticFlag(
                    severity="MEDIUM",
                    kind="hook_file_modified",
                    file=fname,
                    detail=f"Modifies build/test/hook file '{fname}'.",
                )
            )

        added_lines = [line[1:] for line in pf.patch.splitlines() if line.startswith("+") and not line.startswith("+++")]
        joined_added = "\n".join(added_lines)
        for pat, kind, msg in _SUSPICIOUS_CODE_PATTERNS:
            if pat.search(joined_added):
                priority = min(priority, 1)
                if fname not in watch_files:
                    watch_files.append(fname)
                static_flags.append(
                    StaticFlag(
                        severity="MEDIUM",
                        kind=kind,
                        file=fname,
                        detail=f"{msg} in {fname}.",
                    )
                )

        if base.startswith("test_") and fname.endswith(".py"):
            targeted_tests.append(fname)
            priority = min(priority, 3)
        elif fname.endswith(".py") and not fname.startswith("tests/") and "/tests/" not in fname:
            mod = _module_name_from_path(fname)
            if mod and mod not in import_modules:
                import_modules.append(mod)
            priority = min(priority, 4)

        chunk = f"--- {fname} ({pf.status}, +{pf.additions}/-{pf.deletions}) ---\n{pf.patch}\n"
        prioritized_chunks.append((priority, chunk))

    prioritized_chunks.sort(key=lambda item: item[0])

    # Build compact <= 6,144 byte diff excerpt prioritizing flagged/hook files
    buf: list[str] = []
    total_bytes = 0
    truncated = False
    for _, chunk in prioritized_chunks:
        chunk_bytes = chunk.encode("utf-8", errors="replace")
        remaining = MAX_DIFF_EXCERPT_BYTES - total_bytes
        if remaining <= 64:
            truncated = True
            break
        if len(chunk_bytes) > remaining:
            clipped = chunk_bytes[: remaining - 48].decode("utf-8", errors="ignore")
            buf.append(clipped + "\n[TRUNCATED: diff excerpt limit reached]\n")
            truncated = True
            break
        buf.append(chunk)
        total_bytes += len(chunk_bytes)

    # Single-pass pytest avoids running conftest.py / test suite twice;
    # import_changed_modules runs only when no targeted test files exist.
    steps: list[str] = ["pytest_full"]
    if import_modules and not targeted_tests:
        steps.append("import_changed_modules")

    plan = DetonationPlan(
        steps=steps,  # type: ignore[arg-type]
        targeted_test_files=targeted_tests[:8],
        import_modules=import_modules[:5],
        watch_files=watch_files[:10],
    )
    elapsed_ms = max(1, int((time.perf_counter() - t0) * 1000))
    return TriageResult(
        plan=plan,
        static_flags=static_flags,
        prompt_injection_patterns=injection_evidence,
        compact_diff_excerpt="".join(buf),
        diff_truncated=truncated,
        triage_ms=elapsed_ms,
    )
