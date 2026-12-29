"""Stage 1 Deterministic TriageEngine producing TriagePlan (<50 ms, zero LLM calls)."""

from __future__ import annotations

import os
import re
import time
from typing import Literal

from control_plane.schemas.triage import PrContext, PrFilePatch, PrSizeTier, StaticFlag, TriagePlan
from control_plane.triage.diff_parser import (
    annotate_diff,
    build_unified_diff_from_files,
    parse_raw_diff_to_files,
)
from control_plane.triage.prompt_guard import scan_prompt_injections
from control_plane.triage.secret_scanner import scan_diff_for_secrets

_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_./-]{1,240}$")

_MANIFEST_AND_BUILD_FILENAMES = frozenset(
    {
        "package.json",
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
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "makefile",
        "dockerfile",
        "conftest.py",
        "sitecustomize.py",
    }
)

_REQUIREMENTS_RE = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_DOCKERFILE_RE = re.compile(r"^dockerfile(?:\..+)?$", re.IGNORECASE)

_DOC_EXTENSIONS = (".md", ".markdown", ".txt", ".rst", ".adoc", ".css", ".scss", ".sass", ".less")
_DOC_BASENAMES = frozenset({"license", "licence", "changelog", "contributing", "code_of_conduct", "authors"})
_SCRIPT_EXTENSIONS = (".sh", ".bash", ".ps1", ".bat", ".cmd", ".zsh")

_AUTH_PATH_KEYWORDS = (
    "auth",
    "permission",
    "rbac",
    "acl",
    "oauth",
    "jwt",
    "token",
    "session",
    "crypto",
    "security",
)

_UNTRUSTED_ASSOCIATIONS = frozenset({"FIRST_TIME_CONTRIBUTOR", "NONE", "FIRST_TIMER"})

_DEFAULT_WATCH_TARGETS = [".pth", ".bashrc", ".profile", "sitecustomize.py"]

_SUSPICIOUS_CODE_PATTERNS: list[tuple[re.Pattern[str], str, str, str]] = [
    (
        re.compile(
            r"\b(?:subprocess\.|import\s+[^#\n]*\bsubprocess\b|from\s+subprocess\s+import\b|"
            r"os\.system\(|os\.popen\(|eval\(|exec\(|__import__\()"
        ),
        "subprocess_or_eval_added",
        "HIGH",
        "Dynamic command or code execution primitive added",
    ),
    (
        re.compile(r"\b(?:urllib\.request|requests\.|httpx\.|socket\.connect|socket\.create_connection|http\.client|aiohttp\.)"),
        "outbound_network_added",
        "HIGH",
        "Outbound network client or socket call added",
    ),
    (
        re.compile(r"\b(?:os\.environ|os\.getenv\(|getenv\()|\.ssh|\.aws|\.git-credentials|/etc/shadow"),
        "env_or_credential_access",
        "MEDIUM",
        "Environment variable or credential path access added",
    ),
    (
        re.compile(r"\b(?:base64\.b64decode|codecs\.decode|zlib\.decompress|marshal\.loads|bytes\.fromhex)\b"),
        "obfuscated_payload_added",
        "HIGH",
        "Obfuscated payload decoding primitive added",
    ),
    (
        re.compile(r"\b(?:os\.unlink\(|os\.remove\(|shutil\.rmtree\()"),
        "fs_delete_call_added",
        "MEDIUM",
        "Filesystem deletion primitive added",
    ),
]


def is_safe_repo_path(path: str) -> bool:
    """Return True if path is a safe relative repository path without traversal."""
    if not _SAFE_PATH_RE.match(path):
        return False
    return not (path.startswith("/") or ".." in path.split("/"))


def compute_pr_size(total_lines: int) -> PrSizeTier:
    """Classify total changed lines into XS..XL size tier."""
    if total_lines < 50:
        return "XS"
    if total_lines < 200:
        return "S"
    if total_lines < 500:
        return "M"
    if total_lines < 1000:
        return "L"
    return "XL"


def _is_dependency_or_manifest_file(filepath: str) -> bool:
    normalized = filepath.replace("\\", "/").strip()
    lower = normalized.lower()
    basename = os.path.basename(lower)
    if basename in _MANIFEST_AND_BUILD_FILENAMES:
        return True
    if _REQUIREMENTS_RE.match(basename) or _DOCKERFILE_RE.match(basename):
        return True
    return lower.startswith(".github/workflows/")


def _is_doc_file(filepath: str) -> bool:
    lower = filepath.replace("\\", "/").lower()
    basename = os.path.basename(lower)
    if basename in _DOC_BASENAMES:
        return True
    return lower.endswith(_DOC_EXTENSIONS)


def _is_comment_only_patch(patch: str) -> bool:
    """Return True when a non-empty patch modifies ONLY blank lines or single-line comments."""
    changed_lines = [
        line[1:]
        for line in patch.splitlines()
        if (line.startswith("+") and not line.startswith("+++"))
        or (line.startswith("-") and not line.startswith("---"))
    ]
    if not changed_lines:
        return False
    for raw in changed_lines:
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith(("#", "//", "/*", "*", "*/")):
            continue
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


def _is_test_file(filepath: str) -> bool:
    base = os.path.basename(filepath)
    return base.endswith(".py") and (base.startswith("test_") or base.endswith("_test.py"))


class TriageEngine:
    """Stage 1 deterministic triage engine producing TriagePlan with zero LLM calls."""

    def plan(self, pr: PrContext, *, max_diff_chars: int = 32_000) -> TriagePlan:
        """Analyze PR metadata and diff to build a deterministic execution and risk plan."""
        t0 = time.perf_counter()

        files: list[PrFilePatch] = list(pr.files)
        raw_diff = pr.raw_diff
        if not raw_diff and files:
            raw_diff = build_unified_diff_from_files(files)
        elif raw_diff and not files:
            files = parse_raw_diff_to_files(raw_diff)

        secret_findings = scan_diff_for_secrets(raw_diff)
        redacted_diff, valid_lines_map = annotate_diff(raw_diff, max_chars=max_diff_chars)
        injection_signals, static_flags = scan_prompt_injections(
            files, pr_title=pr.title, pr_body=pr.body
        )

        risk_signals: list[str] = []
        watch_targets: list[str] = list(_DEFAULT_WATCH_TARGETS)
        targeted_tests: list[str] = []
        import_modules: list[str] = []

        def _add_signal(sig: str) -> None:
            if sig not in risk_signals:
                risk_signals.append(sig)

        def _add_watch(target: str) -> None:
            if target not in watch_targets:
                watch_targets.append(target)

        if secret_findings:
            _add_signal("secret_detected_in_diff")
        if injection_signals:
            _add_signal("prompt_injection_detected")

        assoc = (pr.author_association or "NONE").upper().strip()
        if pr.is_fork or assoc in _UNTRUSTED_ASSOCIATIONS:
            _add_signal("untrusted_contributor")

        total_additions = sum(f.additions for f in files)
        total_deletions = sum(f.deletions for f in files)
        total_lines = total_additions + total_deletions
        if total_lines == 0 and raw_diff:
            total_lines = sum(
                1
                for ln in raw_diff.splitlines()
                if (ln.startswith("+") and not ln.startswith("+++"))
                or (ln.startswith("-") and not ln.startswith("---"))
            )
        pr_size = compute_pr_size(total_lines)

        risk_score = 10
        if total_lines > 1000:
            risk_score += 30
        elif total_lines > 500:
            risk_score += 20
        elif total_lines > 200:
            risk_score += 10

        has_manifest_or_high_risk = False
        has_suspicious_code = False
        has_unsafe_filename = False
        has_script_or_auth = False
        all_files_benign_docs_or_comments = bool(files)

        for pf in files:
            fname = pf.filename
            if not is_safe_repo_path(fname):
                has_unsafe_filename = True
                all_files_benign_docs_or_comments = False
                _add_signal("unsafe_filename")
                static_flags.append(
                    StaticFlag(
                        severity="HIGH",
                        kind="unsafe_filename",
                        file=fname[:120],
                        detail="Rejected unsafe filename characters from execution allowlist.",
                    )
                )
                risk_score += 25
                continue

            lower_fname = fname.lower()
            is_manifest = _is_dependency_or_manifest_file(fname)
            if is_manifest:
                has_manifest_or_high_risk = True
                all_files_benign_docs_or_comments = False
                _add_signal("dependency_or_manifest_modified")
                _add_watch(fname)
                static_flags.append(
                    StaticFlag(
                        severity="MEDIUM",
                        kind="dependency_or_manifest_modified",
                        file=fname,
                        detail=f"Modifies dependency, build, or CI manifest '{fname}'.",
                    )
                )
                risk_score += 20

            if any(kw in lower_fname for kw in _AUTH_PATH_KEYWORDS):
                has_script_or_auth = True
                _add_signal("auth_or_permission_path_modified")
                _add_watch(fname)
                risk_score += 20

            if lower_fname.endswith(_SCRIPT_EXTENSIONS) or lower_fname.startswith("scripts/") or "/scripts/" in lower_fname:
                has_script_or_auth = True
                _add_signal("script_file_modified")
                _add_watch(fname)
                risk_score += 15

            added_lines = [
                line[1:]
                for line in pf.patch.splitlines()
                if line.startswith("+") and not line.startswith("+++")
            ]
            joined_added = "\n".join(added_lines)

            for pattern, kind, severity, detail_msg in _SUSPICIOUS_CODE_PATTERNS:
                if pattern.search(joined_added):
                    has_suspicious_code = True
                    all_files_benign_docs_or_comments = False
                    _add_signal(kind)
                    _add_watch(fname)
                    static_flags.append(
                        StaticFlag(
                            severity=severity,  # type: ignore[arg-type]
                            kind=kind,
                            file=fname,
                            detail=f"{detail_msg} in {fname}.",
                        )
                    )
                    risk_score += 15

            if (
                all_files_benign_docs_or_comments
                and not _is_doc_file(fname)
                and not _is_comment_only_patch(pf.patch)
            ):
                all_files_benign_docs_or_comments = False

            if _is_test_file(fname):
                targeted_tests.append(fname)
            elif fname.endswith(".py") and not fname.startswith("tests/") and "/tests/" not in fname:
                mod = _module_name_from_path(fname)
                if mod and mod not in import_modules:
                    import_modules.append(mod)

        can_skip_detonation = (
            all_files_benign_docs_or_comments
            and not secret_findings
            and not injection_signals
            and not has_manifest_or_high_risk
            and not has_suspicious_code
            and not has_unsafe_filename
        )

        if can_skip_detonation:
            detonation_required = False
            triage_tier: Literal[0, 1, 2] = 0
            triage_reasons = ["Benign documentation, CSS, or comment-only diff."]
            skip_reason: str | None = "Provably benign documentation or comment-only diff."
            targeted_commands: list[str] = []
            risk_score = min(risk_score, 15)
        else:
            detonation_required = True
            skip_reason = None
            triage_reasons = []
            if has_manifest_or_high_risk:
                triage_reasons.append("Modifies dependency lockfile, manifest, or CI workflow.")
            if has_suspicious_code:
                triage_reasons.append("Adds eval/exec, subprocess, network, or obfuscation primitives.")
            if has_script_or_auth:
                triage_reasons.append("Modifies executable scripts or authentication/permission paths.")
            if has_unsafe_filename:
                triage_reasons.append("Contains unsafe repository file path.")
            if pr.is_fork or assoc in _UNTRUSTED_ASSOCIATIONS:
                triage_reasons.append("Submitted from a fork or untrusted contributor.")
            if secret_findings:
                triage_reasons.append("Potential secret detected in diff.")
            if injection_signals:
                triage_reasons.append("Prompt-injection signal detected in PR.")

            if triage_reasons:
                triage_tier = 2
            else:
                triage_tier = 1
                triage_reasons = ["Standard application logic change."]

            targeted_commands = []
            if targeted_tests:
                for test_path in targeted_tests[:8]:
                    targeted_commands.append(f"pytest -q {test_path}")
            else:
                targeted_commands.append("pytest -q")
            if import_modules and not targeted_tests:
                for mod in import_modules[:5]:
                    targeted_commands.append(f"import_changed_modules:{mod}")

        if injection_signals:
            risk_score = max(risk_score, 65)
        if any(sf.confidence == "CONFIRMED" for sf in secret_findings):
            risk_score = max(risk_score, 95)

        risk_score = max(0, min(100, risk_score))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return TriagePlan(
            detonation_required=detonation_required,
            triage_tier=triage_tier,
            triage_reasons=triage_reasons,
            risk_signals=risk_signals,
            targeted_commands=targeted_commands,
            watch_targets=watch_targets[:20],
            risk_score=risk_score,
            pr_size=pr_size,
            prompt_injection_signals=injection_signals,
            secret_findings=secret_findings,
            static_flags=static_flags,
            redacted_diff=redacted_diff,
            valid_diff_lines={k: sorted(v) for k, v in valid_lines_map.items()},
            skip_reason=skip_reason,
            triage_ms=elapsed_ms,
        )
