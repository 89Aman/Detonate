"""Honey-canary traps, loopback HTTP/HTTPS sinkhole, and PEP 578 audit hook."""

from .audit_hook import (
    extract_canary_events_from_audit,
    read_audit_alerts,
    write_sitecustomize,
)
from .canaries import CanaryMatcher, generate_run_canaries, seed_honey_files
from .sinkhole import SinkholeState, ThreadedSinkholeServer, start_sinkhole

__all__ = [
    "CanaryMatcher",
    "SinkholeState",
    "ThreadedSinkholeServer",
    "extract_canary_events_from_audit",
    "generate_run_canaries",
    "read_audit_alerts",
    "seed_honey_files",
    "start_sinkhole",
    "write_sitecustomize",
]
