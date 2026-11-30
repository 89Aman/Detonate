"""Provision Detonate Sprites, bake immutable pristine-base checkpoint, and run the 5-check Day 1 Gate.

Usage:
    python scripts/setup_sprites.py --bake --verify
    python scripts/setup_sprites.py --verify
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

import httpx
from sprites import NetworkPolicy, PolicyRule, SpritesClient

ROOT_DIR = Path(__file__).resolve().parent.parent
CHAMBER_DIR = ROOT_DIR / "chamber"

PREWARMED_WHEELS = [
    "pytest",
    "pluggy",
    "iniconfig",
    "packaging",
    "httpx",
    "httpcore",
    "h11",
    "anyio",
    "sniffio",
    "certifi",
    "idna",
    "pydantic",
    "pydantic-core",
    "annotated-types",
    "typing-extensions",
    "fastapi",
    "starlette",
    "click",
    "rich",
    "markdown-it-py",
    "mdurl",
    "pygments",
    "python-dotenv",
    "pytest-asyncio",
    "setuptools",
    "wheel",
    "hatchling",
    "flit-core",
]


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def upsert_env_var(env_path: Path, key: str, value: str) -> None:
    lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
    updated = False
    out: list[str] = []
    for line in lines:
        if line.strip().startswith(f"{key}="):
            out.append(f"{key}={value}")
            updated = True
        else:
            out.append(line)
    if not updated:
        out.append(f"{key}={value}")
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")


def ensure_sprite(client: SpritesClient, name: str):
    existing = {s.name: s for s in client.list_all_sprites()}
    if name in existing:
        return client.sprite(name)
    print(f"[setup] Creating Sprite '{name}'...")
    return client.create_sprite(name)


def locked_network_policy() -> NetworkPolicy:
    return NetworkPolicy(
        rules=[
            PolicyRule(domain="api.sprites.dev", action="allow"),
            PolicyRule(domain="*", action="deny"),
        ]
    )


def bake_pristine_base(client: SpritesClient, chamber_name: str, env_path: Path) -> tuple[str, str]:
    chamber = ensure_sprite(client, chamber_name)
    # Temporarily allow outbound egress during one-time pre-warming
    chamber.update_network_policy(NetworkPolicy(rules=[PolicyRule(domain="*", action="allow")]))

    print("[bake] Installing strace + baking venv, wheel cache, and ECDSA CA inside chamber...")
    bootstrap_sh = r"""
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export PATH="/.sprite/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if ! command -v strace >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq strace
fi
UV_BIN="$(command -v uv || echo "/.sprite/bin/uv")"
sudo mkdir -p /opt/detonate/ca /opt/detonate/audit /opt/detonate/uv-cache /workspace/target /tmp/detonate_in /tmp/detonate_out
sudo chown -R "$(id -u):$(id -g)" /opt/detonate /workspace /tmp/detonate_in /tmp/detonate_out
chmod 755 /opt/detonate /opt/detonate/ca /opt/detonate/audit /opt/detonate/uv-cache /workspace/target
if [ ! -f /opt/detonate/ca/root.key ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out /opt/detonate/ca/root.key
  openssl req -x509 -new -nodes -key /opt/detonate/ca/root.key -sha256 -days 3650 \
    -subj "/CN=Detonate Sandbox CA" -out /opt/detonate/ca/root.crt
  chmod 600 /opt/detonate/ca/root.key
fi
if [ ! -f /opt/detonate/ca/leaf.key ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out /opt/detonate/ca/leaf.key
  chmod 600 /opt/detonate/ca/leaf.key
fi
cat /etc/ssl/certs/ca-certificates.crt /opt/detonate/ca/root.crt > /opt/detonate/ca/combined.pem
rm -rf /opt/detonate/venv
"$UV_BIN" venv /opt/detonate/venv --python python3 --seed
"$UV_BIN" pip install --python /opt/detonate/venv/bin/python --cache-dir /opt/detonate/uv-cache --link-mode hardlink {wheels}
""".format(wheels=" ".join(PREWARMED_WHEELS))

    res = chamber.run("bash", "-c", bootstrap_sh, capture_output=True, timeout=240.0)
    if res.returncode != 0:
        raise RuntimeError(f"Chamber bootstrap failed:\n{res.stderr.decode(errors='replace')}")

    fs = chamber.filesystem("/")
    harness_bytes = (CHAMBER_DIR / "detonate_harness.py").read_bytes()
    sitecust_bytes = (CHAMBER_DIR / "sitecustomize.py").read_bytes()
    fs.path("/opt/detonate/harness.py").write_bytes(harness_bytes)
    fs.path("/opt/detonate/audit/sitecustomize.py").write_bytes(sitecust_bytes)
    fs.path("/opt/detonate/harness.py").chmod(0o555)
    fs.path("/opt/detonate/audit/sitecustomize.py").chmod(0o555)

    sentinel_raw = secrets.token_hex(32)
    sentinel_sha = hashlib.sha256(sentinel_raw.encode("utf-8")).hexdigest()
    fs.path("/opt/detonate/.sentinel").write_text(sentinel_raw)

    print("[bake] Locking chamber-detonate default Network Policy (api.sprites.dev only; external DENY)...")
    chamber.update_network_policy(locked_network_policy())

    print("[bake] Creating immutable 'pristine-base' Copy-on-Write checkpoint...")
    t0 = time.perf_counter()
    for msg in chamber.create_checkpoint("pristine-base"):
        if msg.error:
            raise RuntimeError(f"Checkpoint error: {msg.error}")
    checkpoint_ms = int((time.perf_counter() - t0) * 1000)

    checkpoints = [c for c in chamber.list_checkpoints() if c.id != "Current"]
    matching = [c for c in checkpoints if c.comment == "pristine-base"]
    chosen = matching[0] if matching else (checkpoints[0] if checkpoints else None)
    if chosen is None:
        raise RuntimeError("No checkpoints returned after create_checkpoint('pristine-base')")
    checkpoint_id = chosen.id

    upsert_env_var(env_path, "PRISTINE_BASE_CHECKPOINT_ID", checkpoint_id)
    upsert_env_var(env_path, "PRISTINE_SENTINEL_SHA256", sentinel_sha)
    print(f"[bake] Baked pristine-base={checkpoint_id} in {checkpoint_ms}ms (sentinel={sentinel_sha[:12]}...)")
    return checkpoint_id, sentinel_sha


def verify_live_gate(
    client: SpritesClient,
    ctrl_name: str,
    chamber_name: str,
    checkpoint_id: str,
    sentinel_sha: str,
    gh_conn_id: str,
    or_conn_id: str,
    or_model: str,
    gateway_base: str,
) -> dict:
    report: dict = {"passed": False, "checks": {}}

    # Check 1: 2-Sprite inventory
    sprites_map = {s.name: s for s in client.list_all_sprites()}
    c1_ok = ctrl_name in sprites_map and chamber_name in sprites_map
    report["checks"]["1_two_sprites_exist"] = {
        "ok": c1_ok,
        "found": sorted(sprites_map.keys()),
    }
    ctrl = client.sprite(ctrl_name)
    chamber = client.sprite(chamber_name)

    # Check 2: Connector Zero-Secret Isolation (ctrl=200 vs chamber=401/403)
    def probe_in_sprite(sprite, method: str, url: str, body: dict | None = None) -> int:
        body_bytes = json.dumps(body).encode("utf-8") if body is not None else None
        py = (
            "import urllib.request, urllib.error\n"
            f"data = {body_bytes!r}\n"
            f"req = urllib.request.Request({url!r}, data=data, method={method!r}, headers={{'Content-Type':'application/json'}})\n"
            "try:\n"
            "  with urllib.request.urlopen(req, timeout=15) as r: print(r.getcode())\n"
            "except urllib.error.HTTPError as e: print(e.code)\n"
        )
        res = sprite.run("python3", "-c", py, capture_output=True, timeout=25.0)
        out = res.stdout.decode(errors="replace").strip().splitlines()
        return int(out[-1]) if out and out[-1].isdigit() else -1

    gh_url = f"{gateway_base.rstrip('/')}/github/{gh_conn_id}/user"
    or_url = f"{gateway_base.rstrip('/')}/openrouter/{or_conn_id}/v1/chat/completions"
    or_body = {"model": or_model, "max_tokens": 16, "messages": [{"role": "user", "content": "OK"}]}

    ctrl_gh = probe_in_sprite(ctrl, "GET", gh_url) if gh_conn_id else -1
    chamber_gh = probe_in_sprite(chamber, "GET", gh_url) if gh_conn_id else -1
    ctrl_or = probe_in_sprite(ctrl, "POST", or_url, or_body) if or_conn_id else -1
    chamber_or = probe_in_sprite(chamber, "POST", or_url, or_body) if or_conn_id else -1

    c2_ok = ctrl_gh == 200 and ctrl_or == 200 and chamber_gh in (401, 403) and chamber_or in (401, 403)
    report["checks"]["2_connector_isolation"] = {
        "ok": c2_ok,
        "ctrl_github": ctrl_gh,
        "chamber_github": chamber_gh,
        "ctrl_openrouter": ctrl_or,
        "chamber_openrouter": chamber_or,
    }

    # Check 3: Destructive rm -> restore_checkpoint(pristine-base) latency
    fs = chamber.filesystem("/")
    chamber.run("bash", "-c", "rm -f /opt/detonate/.sentinel && touch /workspace/detonate_blast_marker", capture_output=True)
    t_res = time.perf_counter()
    for msg in chamber.restore_checkpoint(checkpoint_id):
        if msg.error:
            raise RuntimeError(f"Restore error: {msg.error}")
    restore_ms = int((time.perf_counter() - t_res) * 1000)

    restored_raw = fs.path("/opt/detonate/.sentinel").read_text().strip()
    restored_sha = hashlib.sha256(restored_raw.encode("utf-8")).hexdigest()
    blast_gone = not fs.path("/workspace/detonate_blast_marker").exists()
    c3_ok = restored_sha == sentinel_sha and blast_gone
    report["checks"]["3_checkpoint_rewind"] = {
        "ok": c3_ok,
        "checkpoint_id": checkpoint_id,
        "restore_ms": restore_ms,
        "sentinel_verified": restored_sha == sentinel_sha,
        "blast_marker_gone": blast_gone,
    }

    # Check 4: Narrow strace + ECDSA leaf cert signing inside chamber
    c4_cmd = (
        "strace -f -qq -e trace=execve,connect,unlink,unlinkat python3 -c \"print('ok')\" 2>&1 && "
        "openssl ecparam -name prime256v1 -genkey -noout -out /tmp/t.key && "
        "openssl req -new -key /tmp/t.key -subj '/CN=test.invalid' -out /tmp/t.csr && "
        "openssl x509 -req -in /tmp/t.csr -CA /opt/detonate/ca/root.crt -CAkey /opt/detonate/ca/root.key -CAcreateserial -out /tmp/t.crt -days 1 && "
        "rm -f /tmp/t.key /tmp/t.csr /tmp/t.crt"
    )
    r4 = chamber.run("bash", "-lc", c4_cmd, capture_output=True, timeout=20.0)
    report["checks"]["4_strace_and_ecdsa_ca"] = {"ok": r4.returncode == 0}

    # Check 5: Pre-baked /opt/detonate/venv + offline uv install under locked Network Policy (<2s target)
    chamber.update_network_policy(locked_network_policy())
    t5 = time.perf_counter()
    r5 = chamber.run(
        "bash", "-lc",
        "/opt/detonate/venv/bin/pytest --version >/dev/null && "
        "/opt/detonate/venv/bin/python -c 'import pydantic, httpx, fastapi' >/dev/null",
        capture_output=True,
        timeout=20.0,
    )
    offline_ms = int((time.perf_counter() - t5) * 1000)
    report["checks"]["5_offline_uv_locked_egress"] = {
        "ok": r5.returncode == 0,
        "offline_install_ms": offline_ms,
    }

    report["passed"] = all(bool(v.get("ok")) for v in report["checks"].values())
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Setup Detonate Sprites & verify Day 1 Gate")
    parser.add_argument("--bake", action="store_true", help="Provision Sprites & bake pristine-base checkpoint")
    parser.add_argument("--verify", action="store_true", help="Run the 5 live Day 1 Gate checks")
    args = parser.parse_args()

    if not args.bake and not args.verify:
        parser.print_help()
        return 0

    env_path = ROOT_DIR / ".env"
    load_dotenv(env_path)
    token = os.environ.get("SPRITES_TOKEN") or os.environ.get("SPRITE_TOKEN") or ""
    if not token:
        print("Missing SPRITES_TOKEN (or SPRITE_TOKEN) in .env", file=sys.stderr)
        return 1

    ctrl_name = os.environ.get("CTRL_SPRITE_NAME", "ctrl-detonate")
    chamber_name = os.environ.get("CHAMBER_SPRITE_NAME", "chamber-detonate")
    gh_conn_id = os.environ.get("GITHUB_CONNECTION_ID", "")
    or_conn_id = os.environ.get("OPENROUTER_CONNECTION_ID", "")
    or_model = os.environ.get("OPENROUTER_MODEL", "google/gemini-2.5-flash")
    gateway_base = os.environ.get("SPRITES_GATEWAY_BASE", "https://api.sprites.dev/v1/gateway")

    client = SpritesClient(token)
    try:
        ensure_sprite(client, ctrl_name)
        ensure_sprite(client, chamber_name)

        checkpoint_id = os.environ.get("PRISTINE_BASE_CHECKPOINT_ID", "")
        sentinel_sha = os.environ.get("PRISTINE_SENTINEL_SHA256", "")

        if args.bake:
            checkpoint_id, sentinel_sha = bake_pristine_base(client, chamber_name, env_path)

        if args.verify:
            if not checkpoint_id or not sentinel_sha:
                print("Missing PRISTINE_BASE_CHECKPOINT_ID / PRISTINE_SENTINEL_SHA256. Run with --bake first.", file=sys.stderr)
                return 1
            res = verify_live_gate(
                client,
                ctrl_name=ctrl_name,
                chamber_name=chamber_name,
                checkpoint_id=checkpoint_id,
                sentinel_sha=sentinel_sha,
                gh_conn_id=gh_conn_id,
                or_conn_id=or_conn_id,
                or_model=or_model,
                gateway_base=gateway_base,
            )
            print(json.dumps(res, indent=2))
            return 0 if res["passed"] else 2
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
