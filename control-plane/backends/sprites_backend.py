"""Fly.io Sprites chamber-detonate execution backend.

Preserves Detonate's zero-secret 2-Sprite isolation model:
- Locked NetworkPolicy (allow api.sprites.dev, deny *)
- Live HTTP 403 Fly Gateway isolation probe
- CoW `pristine-base` checkpoint restore + `.sentinel` SHA-256 verification
- Guaranteed `_force_safe_rewind` in `try / finally` + quarantine signal on failure.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from control_plane.backends.base import BackendQuarantinedError
from control_plane.schemas import DetonationTelemetry, TriagePlan


class _LineStreamWriter:
    """Line-buffered stdout sink invoked as WebSocket frames arrive from sprites-py."""

    def __init__(self, on_line: Callable[[str], None]) -> None:
        self._buf = bytearray()
        self._on_line = on_line

    def write(self, data: bytes | str) -> int:
        raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
        self._buf.extend(raw)
        while b"\n" in self._buf:
            idx = self._buf.index(b"\n")
            line = bytes(self._buf[:idx]).decode("utf-8", errors="replace").rstrip("\r")
            del self._buf[: idx + 1]
            self._on_line(line)
        return len(raw)

    def flush(self) -> None:
        if self._buf:
            line = bytes(self._buf).decode("utf-8", errors="replace").rstrip("\r")
            self._buf.clear()
            if line:
                self._on_line(line)


class FlySpritesBackend:
    """Production Fly.io Sprites chamber-detonate adapter with guaranteed CoW rewind."""

    def __init__(
        self,
        *,
        api_token: str,
        chamber_sprite_name: str = "chamber-detonate",
        pristine_checkpoint_id: str = "pristine-base",
        expected_sentinel_sha256: str = "",
        gateway_probe_url: str = "",
        harness_remote_path: str = "/opt/detonate/execution-plane/runner/harness.py",
        on_quarantine: Callable[[str], Awaitable[None]] | None = None,
    ) -> None:
        self.api_token = api_token
        self.chamber_sprite_name = chamber_sprite_name
        self.pristine_checkpoint_id = pristine_checkpoint_id
        self.expected_sentinel_sha256 = expected_sentinel_sha256
        self.gateway_probe_url = gateway_probe_url
        self.harness_remote_path = harness_remote_path
        self.on_quarantine = on_quarantine
        self.quarantined = False
        self._client: Any = None

    def _get_client(self) -> Any:
        if not self.api_token:
            raise RuntimeError("FLY_API_TOKEN / SPRITES_TOKEN is not configured")
        if self._client is None:
            try:
                from sprites import AsyncSpritesClient
            except ImportError as exc:
                raise RuntimeError("sprites-py package is required for FlySpritesBackend") from exc
            self._client = AsyncSpritesClient(self.api_token)
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def health(self) -> dict[str, Any]:
        sprites_installed = True
        try:
            import sprites  # noqa: F401
        except ImportError:
            sprites_installed = False
        return {
            "status": "quarantined" if self.quarantined else ("ok" if self.api_token and sprites_installed else "degraded"),
            "backend": "fly_sprites",
            "chamber_sprite_name": self.chamber_sprite_name,
            "pristine_checkpoint_id": self.pristine_checkpoint_id,
            "token_configured": bool(self.api_token),
            "sprites_sdk_installed": sprites_installed,
            "quarantined": self.quarantined,
        }

    async def _set_locked_network_policy(self) -> None:
        from sprites import NetworkPolicy, PolicyRule

        sprite = self._get_client().sprite(self.chamber_sprite_name)
        policy = NetworkPolicy(
            rules=[
                PolicyRule(domain="api.sprites.dev", action="allow"),
                PolicyRule(domain="*", action="deny"),
            ]
        )
        await sprite.update_network_policy(policy)

    async def _wake_and_verify_sentinel(self) -> str:
        sprite = self._get_client().sprite(self.chamber_sprite_name)
        raw = await sprite.filesystem("/").path("/opt/detonate/.sentinel").read_text()
        observed_sha = hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()
        if self.expected_sentinel_sha256 and observed_sha != self.expected_sentinel_sha256:
            raise RuntimeError(
                f"Chamber sentinel mismatch before run ({observed_sha[:12]} != {self.expected_sentinel_sha256[:12]})"
            )
        return observed_sha

    async def _restore_and_verify(
        self,
        *,
        persistence_hits: list[str] | None = None,
    ) -> tuple[bool, float, str]:
        """Restore CoW pristine-base checkpoint and verify sentinel + workspace cleanliness."""
        sprite = self._get_client().sprite(self.chamber_sprite_name)
        t0 = time.perf_counter()
        stream = await sprite.restore_checkpoint(self.pristine_checkpoint_id, timeout=60.0)
        for msg in stream:
            if getattr(msg, "error", None):
                raise RuntimeError(f"Checkpoint restore failed: {msg.error}")
        rewind_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        fs = sprite.filesystem("/")

        async def _workspace_clean() -> bool:
            try:
                entries = await fs.path("/workspace/target").listdir()
                return len(entries) == 0
            except Exception:
                return True

        p_list = list(persistence_hits or [])
        raw_sentinel, ws_clean, *p_flags = await asyncio.gather(
            fs.path("/opt/detonate/.sentinel").read_text(),
            _workspace_clean(),
            *(fs.path(p).exists() for p in p_list),
        )
        observed_sha = hashlib.sha256(raw_sentinel.strip().encode("utf-8")).hexdigest()
        sentinel_ok = (not self.expected_sentinel_sha256) or (observed_sha == self.expected_sentinel_sha256)
        persistence_removed = not any(bool(flag) for flag in p_flags)
        return (sentinel_ok and bool(ws_clean) and persistence_removed), rewind_ms, observed_sha

    async def _force_safe_rewind(self, reason: str) -> tuple[bool, float, str | None]:
        """Always relock NetworkPolicy and rewind chamber; quarantine on any failure."""
        with contextlib.suppress(Exception):
            await self._set_locked_network_policy()
        try:
            verified, rewind_ms, observed_sha = await self._restore_and_verify()
            if not verified:
                await self._trigger_quarantine(f"Sentinel/cleanliness verification failed after rewind ({reason})")
            return verified, rewind_ms, observed_sha
        except Exception as exc:
            await self._trigger_quarantine(f"Checkpoint restore failed ({reason}): {exc}")
            return False, 0.0, None

    async def _trigger_quarantine(self, reason: str) -> None:
        self.quarantined = True
        if self.on_quarantine is not None:
            with contextlib.suppress(Exception):
                await self.on_quarantine(reason)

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
        if self.quarantined:
            raise BackendQuarantinedError("chamber-detonate is quarantined pending restore verification")

        from sprites.exceptions import ExitError

        t_start = time.perf_counter()
        sprite = self._get_client().sprite(self.chamber_sprite_name)
        observed_sentinel = await self._wake_and_verify_sentinel()
        await self._set_locked_network_policy()

        if tarball_bytes is not None:
            await sprite.filesystem("/").path("/tmp/detonate_in/source.tar.gz").write_bytes(tarball_bytes)

        plan_b64 = base64.b64encode(plan.model_dump_json().encode("utf-8")).decode("ascii")
        event_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        telemetry_holder: list[dict[str, Any]] = []

        async def _drain_events() -> None:
            while True:
                item = await event_queue.get()
                if item is None:
                    break
                if on_event is not None:
                    with contextlib.suppress(Exception):
                        await on_event(item)

        drain_task = asyncio.create_task(_drain_events())

        def _handle_line(line: str) -> None:
            if line.startswith("DETONATE_EVENT:"):
                with contextlib.suppress(json.JSONDecodeError):
                    event_queue.put_nowait(json.loads(line[len("DETONATE_EVENT:") :]))
            elif line.startswith("DETONATE_TELEMETRY:"):
                with contextlib.suppress(json.JSONDecodeError):
                    telemetry_holder.append(json.loads(line[len("DETONATE_TELEMETRY:") :]))

        stdout_writer = _LineStreamWriter(_handle_line)
        stderr_writer = _LineStreamWriter(lambda _l: None)

        cmd_args = [
            "python3",
            self.harness_remote_path,
            "--workdir",
            "/workspace/target",
            "--plan-b64",
            plan_b64,
            "--command-timeout",
            str(command_timeout_s),
            "--total-timeout",
            str(total_timeout_s),
            "--gateway-probe-url",
            self.gateway_probe_url,
            "--out-dir",
            "/tmp/detonate_out",
            "--backend",
            "fly_sprites",
            "--sentinel-sha256",
            observed_sentinel,
        ]
        if tarball_bytes is not None:
            cmd_args.extend(["--tarball", "/tmp/detonate_in/source.tar.gz"])

        rc = 0
        timed_out = False
        rewind_verified = False
        rewind_ms = 0.0
        post_sentinel: str | None = observed_sentinel

        try:
            cmd = sprite.command(
                *cmd_args,
                env={"PYTHONUNBUFFERED": "1"},
                stdout=stdout_writer,
                stderr=stderr_writer,
                timeout=float(total_timeout_s + 20),
            )
            try:
                await cmd.run()
            except ExitError as exc:
                rc = exc.exit_code
            except TimeoutError:
                timed_out = True
                rc = 124
            finally:
                stdout_writer.flush()
                stderr_writer.flush()
                event_queue.put_nowait(None)
                await drain_task

            if not telemetry_holder:
                try:
                    raw_json = await sprite.filesystem("/").path("/tmp/detonate_out/telemetry.json").read_text()
                    telemetry_holder.append(json.loads(raw_json))
                except Exception:
                    pass
        finally:
            persistence_hits: list[str] = []
            if telemetry_holder:
                for entry in telemetry_holder[-1].get("fs_diff") or []:
                    if isinstance(entry, dict) and entry.get("persistence_hit") and entry.get("path"):
                        persistence_hits.append(str(entry["path"]))
            try:
                await self._set_locked_network_policy()
                rewind_verified, rewind_ms, post_sentinel = await self._restore_and_verify(
                    persistence_hits=persistence_hits
                )
                if not rewind_verified:
                    await self._trigger_quarantine("Post-detonation rewind verification failed")
            except Exception as exc:
                rewind_verified, rewind_ms, post_sentinel = await self._force_safe_rewind(str(exc))

        duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        if not telemetry_holder:
            return DetonationTelemetry(
                exit_code=rc or 1,
                duration_ms=duration_ms,
                rewind_ms=rewind_ms,
                rewind_verified=rewind_verified,
                sentinel_sha256=post_sentinel,
                gateway_isolation_verified=False,
                timed_out=timed_out,
                backend="fly_sprites",
            )

        data = telemetry_holder[-1]
        data["rewind_ms"] = rewind_ms
        data["rewind_verified"] = rewind_verified
        data["sentinel_sha256"] = post_sentinel or observed_sentinel
        data["backend"] = "fly_sprites"
        if timed_out:
            data["timed_out"] = True
        return DetonationTelemetry.model_validate(data)
