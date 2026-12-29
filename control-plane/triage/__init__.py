"""Stage 1 Deterministic Triage package."""

from control_plane.triage.diff_parser import (
    EXCLUDED_SUFFIXES,
    annotate_diff,
    budget_text,
    build_unified_diff_from_files,
    is_noise_file,
    parse_raw_diff_to_files,
    visible_lines,
)
from control_plane.triage.planner import TriageEngine, compute_pr_size, is_safe_repo_path
from control_plane.triage.prompt_guard import scan_prompt_injections, wrap_untrusted_data
from control_plane.triage.secret_scanner import (
    SECRET_PATTERNS,
    mask_secret,
    sanitize_diff_text,
    scan_diff_for_secrets,
)

__all__ = [
    "EXCLUDED_SUFFIXES",
    "SECRET_PATTERNS",
    "TriageEngine",
    "annotate_diff",
    "budget_text",
    "build_unified_diff_from_files",
    "compute_pr_size",
    "is_noise_file",
    "is_safe_repo_path",
    "mask_secret",
    "parse_raw_diff_to_files",
    "sanitize_diff_text",
    "scan_diff_for_secrets",
    "scan_prompt_injections",
    "visible_lines",
    "wrap_untrusted_data",
]
