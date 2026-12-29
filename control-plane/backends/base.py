"""ExecutionBackend protocol and shared backend exceptions."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from control_plane.schemas import DetonationTelemetry, TriagePlan


class BackendQuarantinedError(RuntimeError):
    """Raised when an execution chamber failed rewind/sentinel verification and is quarantined."""


@runtime_checkable
class ExecutionBackend(Protocol):
    """Abstract contract for isolated PR detonation backends."""

    async def detonate(
        self,
        *,
        plan: TriagePlan,
        baseline_dir: Path | None = None,
        tarball_bytes: bytes | None = None,
        patch_files: dict[str, str] | None = None,
        command_timeout_s: int = 60,
        total_timeout_s: int = 120,
        on_event: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
    ) -> DetonationTelemetry:
        """Execute an isolated detonation and return verified telemetry after rewind."""
        ...

    async def health(self) -> dict[str, Any]:
        """Return backend readiness and capability metadata."""
        ...
