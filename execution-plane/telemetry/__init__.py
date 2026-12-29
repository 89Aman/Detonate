"""Filesystem diff, safe tarball extraction, syscall parser, and telemetry collector."""

from .collector import build_telemetry, emit_event, emit_telemetry, parse_pytest_summary
from .fs_diff import (
    compute_fs_diff,
    safe_extract_tarball,
    safe_is_relative_to,
    scan_written_files_for_canaries,
    snapshot_fs,
)
from .syscall_parser import is_strace_available, parse_strace_log, wrap_with_strace

__all__ = [
    "build_telemetry",
    "compute_fs_diff",
    "emit_event",
    "emit_telemetry",
    "is_strace_available",
    "parse_pytest_summary",
    "parse_strace_log",
    "safe_extract_tarball",
    "safe_is_relative_to",
    "scan_written_files_for_canaries",
    "snapshot_fs",
    "wrap_with_strace",
]
