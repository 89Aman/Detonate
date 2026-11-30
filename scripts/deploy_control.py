"""Deploy Detonate backend + built Mission Control UI onto ctrl-detonate Sprite.

Usage:
    python scripts/deploy_control.py
"""

from __future__ import annotations

import io
import os
import sys
import tarfile
from pathlib import Path

import sprites.websocket as _sprites_ws
from sprites import SpritesClient, URLSettings

# Give cold-starting Sprites more than websockets' 10s default open_timeout.
_orig_ws_connect = _sprites_ws.connect


def _ws_connect_with_timeout(*args, **kwargs):
    kwargs.setdefault("open_timeout", 60.0)
    return _orig_ws_connect(*args, **kwargs)


_sprites_ws.connect = _ws_connect_with_timeout

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIST = ROOT_DIR / "frontend" / "dist"

CTRL_ENV_KEYS = (
    "SPRITES_TOKEN",
    "CHAMBER_SPRITE_NAME",
    "PRISTINE_BASE_CHECKPOINT_ID",
    "PRISTINE_SENTINEL_SHA256",
    "GITHUB_CONNECTION_ID",
    "GITHUB_APP_ID",
    "GITHUB_APP_PRIVATE_KEY",
    "OPENROUTER_CONNECTION_ID",
    "OPENROUTER_MODEL",
    "SPRITES_GATEWAY_BASE",
    "DETONATE_OWNER_SECRET",
    "SESSION_SIGNING_KEY",
    "DETONATION_STAGE_TIMEOUT_S",
    "DETONATION_WALL_TIMEOUT_S",
    "MAX_TARBALL_BYTES",
)


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    try:
        from dotenv import dotenv_values

        for k, v in dotenv_values(path).items():
            if v is not None:
                os.environ.setdefault(k, v)
        return
    except ImportError:
        pass
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def build_bundle_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for file_path in BACKEND_DIR.rglob("*"):
            if file_path.is_dir():
                continue
            rel = file_path.relative_to(BACKEND_DIR)
            if any(part in (".venv", "__pycache__", ".pytest_cache", "tests") for part in rel.parts):
                continue
            tf.add(file_path, arcname=(Path("backend") / rel).as_posix())

        if FRONTEND_DIST.exists():
            for file_path in FRONTEND_DIST.rglob("*"):
                if file_path.is_dir():
                    continue
                rel = file_path.relative_to(FRONTEND_DIST)
                tf.add(file_path, arcname=(Path("frontend/dist") / rel).as_posix())
    return buf.getvalue()


def main() -> int:
    load_dotenv(ROOT_DIR / ".env")
    token = os.environ.get("SPRITES_TOKEN") or os.environ.get("SPRITE_TOKEN") or ""
    if not token:
        print("Missing SPRITES_TOKEN (or SPRITE_TOKEN) in .env", file=sys.stderr)
        return 1
    os.environ.setdefault("SPRITES_TOKEN", token)

    missing = [
        k for k in (
            "PRISTINE_BASE_CHECKPOINT_ID",
            "PRISTINE_SENTINEL_SHA256",
            "GITHUB_CONNECTION_ID",
            "OPENROUTER_CONNECTION_ID",
            "DETONATE_OWNER_SECRET",
            "SESSION_SIGNING_KEY",
        )
        if not os.environ.get(k)
    ]
    if missing:
        print(f"Missing required .env variables: {', '.join(missing)}", file=sys.stderr)
        return 1

    if not FRONTEND_DIST.exists():
        print("Warning: frontend/dist not found; deploying API-only until `npm run build` runs.")

    ctrl_name = os.environ.get("CTRL_SPRITE_NAME", "ctrl-detonate")
    client = SpritesClient(token, timeout=120.0)
    try:
        ctrl = client.sprite(ctrl_name)
        bundle = build_bundle_tar()
        print(f"[deploy] Uploading {len(bundle) / 1024:.1f} KB bundle to {ctrl_name}...")

        fs = ctrl.filesystem("/")
        ctrl.run("bash", "-c", "sudo mkdir -p /opt/detonate-control /var/lib/detonate && sudo chown -R $(id -u):$(id -g) /opt/detonate-control /var/lib/detonate", capture_output=True, check=True)
        for attempt in range(2):
            try:
                fs.path("/tmp/detonate-control-bundle.tar.gz").write_bytes(bundle)
                break
            except Exception:
                if attempt == 1:
                    raise

        setup_sh = r"""
set -euo pipefail
export PATH="/.sprite/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
tar -xzf /tmp/detonate-control-bundle.tar.gz -C /opt/detonate-control
rm -f /tmp/detonate-control-bundle.tar.gz
UV_BIN="$(command -v uv || echo "/.sprite/bin/uv")"
cd /opt/detonate-control/backend
"$UV_BIN" sync --no-dev
"""
        ctrl.run("bash", "-c", setup_sh, capture_output=True, check=True, timeout=180.0)

        service_env = {k: os.environ[k] for k in CTRL_ENV_KEYS if os.environ.get(k)}
        pem_val = service_env.get("GITHUB_APP_PRIVATE_KEY", "").strip()
        if pem_val and not pem_val.startswith("-----") and Path(pem_val).is_file():
            service_env["GITHUB_APP_PRIVATE_KEY"] = Path(pem_val).read_text(encoding="utf-8")
        service_env["SQLITE_PATH"] = "/var/lib/detonate/detonate.db"
        service_env["FRONTEND_DIST_DIR"] = "/opt/detonate-control/frontend/dist"

        print("[deploy] Registering persistent Sprite HTTP service 'detonate-web' (port 8000)...")
        try:
            for _ in ctrl.stop_service("detonate-web"):
                pass
        except Exception:
            pass
        try:
            ctrl.delete_service("detonate-web")
        except Exception:
            pass
        for msg in ctrl.create_service(
            service_name="detonate-web",
            cmd="/opt/detonate-control/backend/.venv/bin/uvicorn",
            args=["app.main:app", "--host", "0.0.0.0", "--port", "8000"],
            http_port=8000,
            env=service_env,
            dir="/opt/detonate-control/backend",
        ):
            if msg.type == "error":
                raise RuntimeError(f"Service deploy error: {msg.data}")
            if msg.data:
                print(f"  [service:{msg.type}] {msg.data}")

        ctrl.update_url_settings(URLSettings(auth="public"))
        info = client.get_sprite(ctrl_name)
        print(f"[deploy] Deployed successfully! Sprite URL: {getattr(info, 'url', 'check `sprite info ctrl-detonate`')}")
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
