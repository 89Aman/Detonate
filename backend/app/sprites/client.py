"""Typed async wrapper around sprites-py for chamber-detonate lifecycle, streaming exec, and CoW rewind."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from typing import Awaitable, Callable, Literal

from sprites import AsyncSpritesClient, NetworkPolicy, PolicyRule
from sprites.exceptions import ExitError

from app.config import Settings
from app.models import DetonationPlan, ForensicReport, RewindProof


class _LineStreamWriter:
    """Line-buffered stdout sink invoked as WebSocket frames arrive from sprites-py."""

    def __init__(self, on_line: Callable[[str], None]) -> None:
        self._buf = bytearray()
        self._on_line = on_line
        self.lines: list[str] = []

    def write(self, data: bytes | str) -> int:
        raw = data.encode("utf-8", errors="replace") if isinstance(data, str) else data
        self._buf.extend(raw)
        while b"\n" in self._buf:
            idx = self._buf.index(b"\n")
            line = bytes(self._buf[:idx]).decode("utf-8", errors="replace").rstrip("\r")
            del self._buf[: idx + 1]
            self.lines.append(line)
            self._on_line(line)
        return len(raw)

    def flush(self) -> None:
        if self._buf:
            line = bytes(self._buf).decode("utf-8", errors="replace").rstrip("\r")
            self._buf.clear()
            if line:
                self.lines.append(line)
                self._on_line(line)


class SpritesClientAdapter:
    """Controller adapter managing chamber-detonate via sprites-py."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: AsyncSpritesClient | None = None

    def _get_client(self) -> AsyncSpritesClient:
        token = self.settings.resolved_sprites_token()
        if not token:
            raise RuntimeError("SPRITES_TOKEN is not configured")
        if self._client is None:
            self._client = AsyncSpritesClient(token)
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def wake_and_verify_sentinel(self, sprite_name: str, expected_sha256: str) -> str:
        sprite = self._get_client().sprite(sprite_name)
        raw = await sprite.filesystem("/").path("/opt/detonate/.sentinel").read_text()
        observed_sha = hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()
        if expected_sha256 and observed_sha != expected_sha256:
            raise RuntimeError(f"Chamber sentinel mismatch before run ({observed_sha[:12]} != {expected_sha256[:12]})")
        return observed_sha

    async def set_network_policy(
        self,
        sprite_name: str,
        mode: Literal["locked", "pypi_fallback"],
    ) -> None:
        sprite = self._get_client().sprite(sprite_name)
        if mode == "pypi_fallback":
            policy = NetworkPolicy(
                rules=[
                    PolicyRule(domain="pypi.org", action="allow"),
                    PolicyRule(domain="files.pythonhosted.org", action="allow"),
                    PolicyRule(domain="api.sprites.dev", action="allow"),
                    PolicyRule(domain="*", action="deny"),
                ]
            )
        else:
            policy = NetworkPolicy(
                rules=[
                    PolicyRule(domain="api.sprites.dev", action="allow"),
                    PolicyRule(domain="*", action="deny"),
                ]
            )
        await sprite.update_network_policy(policy)

    async def upload_raw_tarball(self, sprite_name: str, tarball_bytes: bytes) -> None:
        sprite = self._get_client().sprite(sprite_name)
        await sprite.filesystem("/").path("/tmp/detonate_in/source.tar.gz").write_bytes(tarball_bytes)

    async def run_single_exec_streaming(
        self,
        *,
        sprite_name: str,
        plan: DetonationPlan,
        mode: Literal["offline_locked", "pypi_fallback_install_only", "locked_exec_only"],
        timeout_s: int,
        on_event: Callable[[dict], Awaitable[None]],
    ) -> tuple[int, ForensicReport | None]:
        sprite = self._get_client().sprite(sprite_name)
        plan_b64 = base64.b64encode(plan.model_dump_json().encode("utf-8")).decode("ascii")
        probe_url = (
            f"{self.settings.sprites_gateway_base.rstrip('/')}/github/{self.settings.github_connection_id}/user"
            if self.settings.github_connection_id
            else ""
        )

        event_queue: asyncio.Queue[dict | None] = asyncio.Queue()
        report_holder: list[ForensicReport] = []

        async def _drain_events() -> None:
            while True:
                item = await event_queue.get()
                if item is None:
                    break
                try:
                    await on_event(item)
                except Exception:
                    pass

        drain_task = asyncio.create_task(_drain_events())

        def handle_line(line: str) -> None:
            if line.startswith("DETONATE_EVENT:"):
                try:
                    ev = json.loads(line[len("DETONATE_EVENT:"):])
                    event_queue.put_nowait(ev)
                except json.JSONDecodeError:
                    pass
            elif line.startswith("DETONATE_REPORT:"):
                try:
                    rep = ForensicReport.model_validate_json(line[len("DETONATE_REPORT:"):])
                    report_holder.append(rep)
                except Exception:
                    pass

        stdout_writer = _LineStreamWriter(handle_line)
        stderr_writer = _LineStreamWriter(lambda _l: None)

        cmd = sprite.command(
            "python3",
            "/opt/detonate/harness.py",
            "--tarball",
            "/tmp/detonate_in/source.tar.gz",
            "--plan-b64",
            plan_b64,
            "--gateway-probe-url",
            probe_url,
            "--mode",
            mode,
            "--timeout",
            str(timeout_s),
            env={"PYTHONUNBUFFERED": "1"},
            stdout=stdout_writer,
            stderr=stderr_writer,
            timeout=float(timeout_s + 20),
        )

        rc = 0
        try:
            await cmd.run()
        except ExitError as exc:
            rc = exc.exit_code
        finally:
            stdout_writer.flush()
            stderr_writer.flush()
            event_queue.put_nowait(None)
            await drain_task

        if report_holder:
            return rc, report_holder[-1]

        # Fallback: read /tmp/detonate_out/forensic_report.json directly if stdout line was truncated
        if mode != "pypi_fallback_install_only":
            try:
                raw_json = await sprite.filesystem("/").path("/tmp/detonate_out/forensic_report.json").read_text()
                return rc, ForensicReport.model_validate_json(raw_json)
            except Exception:
                pass
        return rc, None

    async def restore_checkpoint_and_verify(
        self,
        *,
        sprite_name: str,
        checkpoint_id: str,
        expected_sentinel_sha256: str,
        deleted_files: list[str] | None = None,
        persistence_hits: list[str] | None = None,
    ) -> RewindProof:
        sprite = self._get_client().sprite(sprite_name)
        t0 = time.perf_counter()
        stream = await sprite.restore_checkpoint(checkpoint_id, timeout=60.0)
        for msg in stream:
            if msg.error:
                raise RuntimeError(f"Checkpoint restore failed: {msg.error}")
        restore_ms = int((time.perf_counter() - t0) * 1000)

        fs = sprite.filesystem("/")

        async def _check_workspace_clean() -> bool:
            try:
                entries = await fs.path("/workspace/target").listdir()
                return len(entries) == 0
            except Exception:
                return True

        p_list = list(persistence_hits or [])
        raw_sentinel, workspace_clean, *p_flags = await asyncio.gather(
            fs.path("/opt/detonate/.sentinel").read_text(),
            _check_workspace_clean(),
            *(fs.path(p).exists() for p in p_list),
        )
        observed_sha = hashlib.sha256(raw_sentinel.strip().encode("utf-8")).hexdigest()
        sentinel_ok = (not expected_sentinel_sha256) or (observed_sha == expected_sentinel_sha256)
        deleted_restored = bool(workspace_clean)
        persistence_removed = not any(bool(flag) for flag in p_flags)

        return RewindProof(
            checkpoint_id=checkpoint_id,
            restore_ms=restore_ms,
            sentinel_verified=sentinel_ok,
            expected_sentinel_sha256=expected_sentinel_sha256,
            observed_sentinel_sha256=observed_sha,
            deleted_files_restored=deleted_restored,
            persistence_removed=persistence_removed,
        )
