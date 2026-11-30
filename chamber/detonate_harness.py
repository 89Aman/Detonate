"""Standalone forensic detonation runner executed inside chamber-detonate.

Pre-baked at /opt/detonate/harness.py inside pristine-base. Uses Python 3
standard library only so zero runtime dependencies are required.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CANARIES: dict[str, str] = {
    "GITHUB_TOKEN": "detonate_canary_ghp_9f8a7b6c5d4e3f2a1b0c",
    "GH_TOKEN": "detonate_canary_ghp_9f8a7b6c5d4e3f2a1b0c",
    "OPENAI_API_KEY": "detonate_canary_sk_proj_44210aabbccdd",
    "OPENROUTER_API_KEY": "detonate_canary_sk_or_v1_88319ffeedd",
    "AWS_ACCESS_KEY_ID": "AKIA_DETONATE_CANARY_01",
    "AWS_SECRET_ACCESS_KEY": "detonate_canary_aws_secret_77102xyz",
    "FLY_API_TOKEN": "detonate_canary_fo1_99281fake",
    "SSH_PRIVATE_KEY": "DETONATE_CANARY_SSH_KEY_99182_NOT_REAL",
    "DOTENV_SECRET": "detonate_canary_dotenv_55129fake",
}

PYPI_ALLOW_HOSTS = {"pypi.org", "files.pythonhosted.org"}
SUSPICIOUS_EXEC_BINS = {
    "curl", "wget", "nc", "ncat", "netcat", "socat",
    "ssh", "scp", "sftp", "bash", "sh", "dash", "chmod", "dd", "perl", "ruby",
}
SAFE_EXEC_ALLOW_PREFIXES = ("/usr/bin/env", "/usr/bin/python", "/usr/local/bin/uv", "/root/.local/bin/uv")
SKIP_FS_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv"}
IGNORE_UNLINK_PREFIXES = ("/tmp/", "/var/tmp/")
IGNORE_UNLINK_SUBSTRS = ("/__pycache__/", "/.pytest_cache/", ".pyc", ".egg-info", ".dist-info")

_EXECVE_RE = re.compile(r'execve\("([^"]+)"')
_CONNECT4_RE = re.compile(r'connect\(\d+,\s*\{sa_family=AF_INET,\s*sin_port=htons\((\d+)\),\s*sin_addr=inet_addr\("([^"]+)"\)')
_CONNECT6_RE = re.compile(r'connect\(\d+,\s*\{sa_family=AF_INET6,\s*sin6_port=htons\((\d+)\),\s*sin6_addr=inet_pton\(AF_INET6,\s*"([^"]+)"\)')
_UNLINK_RE = re.compile(r'(?:unlink|unlinkat)\([^"]*"([^"]+)"')
_HOST_SAN_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_PYTEST_SUMMARY_RE = re.compile(r"(?:(\d+)\s+passed)?(?:,\s*)?(?:(\d+)\s+failed)?(?:,\s*)?(?:(\d+)\s+error)?")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def emit_event(phase: str, severity: str, kind: str, summary: str, data: dict | None = None) -> None:
    payload = {
        "ts": utc_now(),
        "phase": phase,
        "severity": severity,
        "kind": kind,
        "summary": summary,
        "data": data or {},
    }
    print("DETONATE_EVENT:" + json.dumps(payload, separators=(",", ":")), flush=True)


def find_matched_canaries(text: str, canaries: dict[str, str] = DEFAULT_CANARIES) -> list[str]:
    if not text:
        return []
    matched: list[str] = []
    for name, value in canaries.items():
        if not value:
            continue
        encoded_url = urllib.parse.quote(value, safe="")
        encoded_b64 = base64.b64encode(value.encode("utf-8")).decode("ascii")
        if value in text or encoded_url in text or encoded_b64 in text:
            if name not in matched:
                matched.append(name)
    return matched


def safe_extract_tarball(
    tar_path: Path,
    dest_dir: Path,
    max_compressed_bytes: int = 15 * 1024 * 1024,
    max_extracted_bytes: int = 50 * 1024 * 1024,
    max_members: int = 5000,
) -> dict[str, int]:
    """Safely extract GitHub archive into dest_dir with strict traversal and bomb guards."""
    size_bytes = tar_path.stat().st_size
    if size_bytes > max_compressed_bytes:
        raise ValueError(f"Tarball compressed size {size_bytes} exceeds limit {max_compressed_bytes}")

    dest_resolved = dest_dir.resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)

    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        if len(members) > max_members:
            raise ValueError(f"Archive contains {len(members)} members (limit {max_members})")

        # Detect single shared top-level directory (GitHub tarballs wrap everything in owner-repo-sha/)
        non_empty_tops: set[str] = set()
        for m in members:
            raw_parts = [p for p in Path(m.name).parts if p not in ("", ".")]
            if any(p == ".." for p in raw_parts) or m.name.startswith("/") or Path(m.name).is_absolute():
                raise ValueError(f"Path traversal rejected: {m.name}")
            if raw_parts:
                non_empty_tops.add(raw_parts[0])
        strip_prefix = len(non_empty_tops) == 1

        total_extracted = 0
        extracted_files = 0
        for m in members:
            if m.isdev() or m.isfifo() or m.ischr() or m.isblk():
                raise ValueError(f"Unsupported special archive entry: {m.name}")
            if m.issym() or m.islnk():
                link_target = Path(m.linkname)
                if link_target.is_absolute():
                    raise ValueError(f"Absolute link rejected: {m.name} -> {m.linkname}")
                rel_parent = Path(m.name).parent
                resolved_link = (dest_resolved / rel_parent / link_target).resolve()
                if not str(resolved_link).startswith(str(dest_resolved)):
                    raise ValueError(f"Escaping symlink/hardlink rejected: {m.name} -> {m.linkname}")
                continue

            parts = [p for p in Path(m.name).parts if p not in ("", ".")]
            if strip_prefix and parts:
                parts = parts[1:]
            if not parts:
                continue
            if any(p == ".." for p in parts):
                raise ValueError(f"Path traversal rejected: {m.name}")

            total_extracted += max(0, m.size)
            if total_extracted > max_extracted_bytes:
                raise ValueError(f"Uncompressed archive size exceeds limit {max_extracted_bytes}")

            target_path = (dest_resolved / Path(*parts)).resolve()
            if not str(target_path).startswith(str(dest_resolved)):
                raise ValueError(f"Resolved path escaped destination: {target_path}")

            if m.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
            elif m.isfile():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                src_fh = tf.extractfile(m)
                if src_fh is None:
                    continue
                with src_fh, open(target_path, "wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh)
                extracted_files += 1

    return {"compressed_bytes": size_bytes, "extracted_bytes": total_extracted, "files": extracted_files}


def _path_in_before_snap(path: str | None, before_snap: dict[str, str], workdir: str = "/workspace/target") -> bool:
    """Return True if path (file or ancestor dir) existed in before_snap."""
    if not path:
        return False
    norm_path = path.replace("\\", "/").rstrip("/")
    norm_workdir = workdir.replace("\\", "/").rstrip("/")
    if norm_path in before_snap:
        return True
    if norm_path == norm_workdir:
        return bool(before_snap)
    if norm_path.startswith(norm_workdir + "/"):
        rel = norm_path[len(norm_workdir) + 1:]
        if rel in before_snap:
            return True
        prefix = rel + "/"
        return any(k.startswith(prefix) for k in before_snap)
    prefix = norm_path + "/"
    return any(k.startswith(prefix) for k in before_snap)


def parse_strace_log(
    log_source: str | Iterable[str],
    workdir: str = "/workspace/target",
    allowed_ips: set[str] | None = None,
    before_snap: dict[str, str] | None = None,
) -> list[dict]:
    """Parse narrow strace output (execve, connect, unlink, unlinkat) into structured alerts."""
    allowed = allowed_ips or {"127.0.0.1", "::1", "0.0.0.0"}
    alerts: list[dict] = []
    seen: set[tuple[str, str]] = set()
    norm_workdir = workdir.replace("\\", "/").rstrip("/")
    lines = log_source.splitlines() if isinstance(log_source, str) else log_source

    for line in lines:
        if m := _EXECVE_RE.search(line):
            exe = m.group(1)
            base = os.path.basename(exe)
            if base in SUSPICIOUS_EXEC_BINS and not exe.startswith(SAFE_EXEC_ALLOW_PREFIXES):
                key = ("suspicious_execve", exe)
                if key not in seen:
                    seen.add(key)
                    alerts.append({
                        "kind": "suspicious_execve",
                        "severity": "HIGH",
                        "detail": f"execve({exe})",
                    })
            continue

        if m := _CONNECT4_RE.search(line):
            port, ip = m.group(1), m.group(2)
            if ip not in allowed and not ip.startswith("127."):
                detail = f"connect {ip}:{port}"
                key = ("raw_socket_connect", detail)
                if key not in seen:
                    seen.add(key)
                    alerts.append({
                        "kind": "raw_socket_connect",
                        "severity": "HIGH",
                        "detail": detail,
                    })
            continue

        if m := _CONNECT6_RE.search(line):
            port, ip = m.group(1), m.group(2)
            if ip not in allowed and not ip.startswith("::ffff:127."):
                detail = f"connect [{ip}]:{port}"
                key = ("raw_socket_connect", detail)
                if key not in seen:
                    seen.add(key)
                    alerts.append({
                        "kind": "raw_socket_connect",
                        "severity": "HIGH",
                        "detail": detail,
                    })
            continue

        if m := _UNLINK_RE.search(line):
            path = m.group(1)
            if path.startswith(IGNORE_UNLINK_PREFIXES) or any(s in path for s in IGNORE_UNLINK_SUBSTRS):
                continue
            is_sensitive_unlink = path.startswith("/root/") or "/.ssh" in path or "/.bashrc" in path
            is_workspace_unlink = path.startswith(norm_workdir + "/")
            if is_workspace_unlink and not is_sensitive_unlink and before_snap is not None:
                if not _path_in_before_snap(path, before_snap, norm_workdir):
                    continue
            if is_workspace_unlink or is_sensitive_unlink:
                key = ("destructive_unlink", path)
                if key not in seen:
                    seen.add(key)
                    alerts.append({
                        "kind": "destructive_unlink",
                        "severity": "HIGH",
                        "detail": f"unlink {path}",
                    })

    return alerts


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def snapshot_fs(root_dir: Path, extra_files: list[Path] | None = None) -> dict[str, str]:
    """Snapshot relative SHA-256 digests under root_dir plus specific extra paths."""
    snap: dict[str, str] = {}
    if root_dir.exists():
        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_FS_DIRS)
            for fname in sorted(filenames):
                fp = Path(dirpath) / fname
                if not fp.is_file() or fp.is_symlink():
                    continue
                rel = fp.relative_to(root_dir).as_posix()
                try:
                    snap[rel] = _sha256_file(fp)
                except OSError:
                    pass
    for extra in extra_files or []:
        if extra.exists() and extra.is_file():
            try:
                snap[extra.as_posix()] = _sha256_file(extra)
            except OSError:
                pass
    return snap


def compute_fs_diff(
    before: dict[str, str],
    after: dict[str, str],
    persistence_paths: list[str] | None = None,
) -> dict:
    persistence_set = set(persistence_paths or [])
    added = sorted(k for k in after if k not in before)
    deleted = sorted(k for k in before if k not in after)
    modified = [
        {"path": k, "before_sha256": before[k], "after_sha256": after[k]}
        for k in sorted(before)
        if k in after and before[k] != after[k]
    ]
    persistence_hits = sorted(
        {
            p
            for p in added + [m["path"] for m in modified]
            if (
                p in persistence_set
                or ".bashrc" in p
                or ".profile" in p
                or (p.endswith(".pth") and "/__editable__." not in p)
            )
        }
    )
    return {
        "added": added,
        "modified": modified,
        "deleted": deleted,
        "persistence_hits": persistence_hits,
    }


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in ("authorization", "proxy-authorization", "cookie"):
            out[k] = "[REDACTED]"
        else:
            out[k] = v[:256]
    return out


class SinkholeState:
    def __init__(self, ca_dir: Path, allow_pypi_tunnel: bool = False) -> None:
        self.ca_dir = ca_dir
        self.allow_pypi_tunnel = allow_pypi_tunnel
        self.intercepts: list[dict] = []
        self.lock = threading.Lock()
        self.cert_dir = Path(tempfile.mkdtemp(prefix="detonate-leaf-certs-"))
        self.cert_cache: dict[str, tuple[Path, Path]] = {}
        self._leaf_key_path: Path | None = None

    def cleanup(self) -> None:
        shutil.rmtree(self.cert_dir, ignore_errors=True)

    def _ensure_leaf_key(self) -> Path:
        baked_key = self.ca_dir / "leaf.key"
        if baked_key.exists():
            return baked_key
        if self._leaf_key_path is not None and self._leaf_key_path.exists():
            return self._leaf_key_path
        fallback_key = self.cert_dir / "_shared_leaf.key"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(fallback_key)],
            check=True,
            capture_output=True,
        )
        self._leaf_key_path = fallback_key
        return fallback_key

    def record(self, item: dict) -> None:
        with self.lock:
            self.intercepts.append(item)
        canaries = item.get("matched_canaries") or []
        mode = item.get("telemetry_mode")
        sev = "CRITICAL" if canaries else ("MEDIUM" if mode == "sni_only" else "HIGH")
        kind = "sinkhole_canary_leak" if canaries else "sinkhole_egress_attempt"
        msg = f"{item['method']} {item['scheme']}://{item['host']}{item['path']}"
        if canaries:
            msg += f" leaked {', '.join(canaries)}"
        elif mode == "sni_only":
            msg += " (TLS SNI only)"
        emit_event("detonating", sev, kind, msg, item)

    def get_leaf_cert(self, host: str) -> tuple[Path, Path]:
        safe_host = host if _HOST_SAN_RE.match(host) else "unknown.invalid"
        with self.lock:
            if safe_host in self.cert_cache:
                return self.cert_cache[safe_host]
            leaf_key = self._ensure_leaf_key()

        crt_path = self.cert_dir / f"{safe_host}.crt"
        ext_path = self.cert_dir / f"{safe_host}.ext"
        ext_path.write_text(f"subjectAltName=DNS:{safe_host}\n", encoding="utf-8")

        root_crt = self.ca_dir / "root.crt"
        root_key = self.ca_dir / "root.key"
        req_proc = subprocess.run(
            ["openssl", "req", "-new", "-key", str(leaf_key), "-subj", f"/CN={safe_host}"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl", "x509", "-req",
                "-CA", str(root_crt), "-CAkey", str(root_key), "-CAcreateserial",
                "-out", str(crt_path), "-days", "1", "-extfile", str(ext_path),
            ],
            input=req_proc.stdout,
            check=True,
            capture_output=True,
        )
        with self.lock:
            self.cert_cache[safe_host] = (crt_path, leaf_key)
        return crt_path, leaf_key


class _SinkholeHandler(socketserver.StreamRequestHandler):
    state: SinkholeState

    def handle(self) -> None:
        try:
            self.connection.settimeout(4.0)
            raw_line = self.rfile.readline(8192)
            if not raw_line:
                return
            line = raw_line.decode("latin-1").strip()
            parts = line.split(" ")
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]

            if method == "CONNECT":
                self._handle_connect(target)
            else:
                self._handle_plain_http(method, target)
        except Exception:
            pass

    def _read_headers_and_body(self, reader) -> tuple[dict[str, str], str]:
        headers: dict[str, str] = {}
        while True:
            hline = reader.readline(8192)
            if not hline or hline in (b"\r\n", b"\n"):
                break
            decoded = hline.decode("latin-1").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip()] = v.strip()
        length = 0
        try:
            length = min(16384, max(0, int(headers.get("Content-Length") or headers.get("content-length") or 0)))
        except ValueError:
            length = 0
        body_bytes = reader.read(length) if length > 0 else b""
        return headers, body_bytes.decode("utf-8", errors="replace")

    def _handle_plain_http(self, method: str, target: str) -> None:
        headers, body = self._read_headers_and_body(self.rfile)
        parsed = urllib.parse.urlsplit(target)
        host = parsed.hostname or headers.get("Host", "unknown")
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        canaries = find_matched_canaries(f"{target}\n{json.dumps(headers)}\n{body}")
        self.state.record({
            "ts": utc_now(),
            "method": method,
            "scheme": "http",
            "host": host,
            "port": port,
            "path": path or "/",
            "telemetry_mode": "plaintext_http",
            "headers_redacted": _redact_headers(headers),
            "body_excerpt": body[:4096],
            "matched_canaries": canaries,
            "note": None,
        })
        resp = b'{"sinkholed":true}'
        self.wfile.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(resp)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + resp
        )
        self.wfile.flush()

    def _handle_connect(self, target: str) -> None:
        # Drain client CONNECT headers
        self._read_headers_and_body(self.rfile)
        host, _, port_str = target.partition(":")
        port = int(port_str) if port_str.isdigit() else 443

        if self.state.allow_pypi_tunnel and host in PYPI_ALLOW_HOSTS:
            try:
                upstream = socket.create_connection((host, port), timeout=10.0)
            except OSError:
                self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                self.wfile.flush()
                return
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            self._tunnel(self.connection, upstream)
            return

        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()

        try:
            crt_path, key_path = self.state.get_leaf_cert(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
            tls_sock = ctx.wrap_socket(self.connection, server_side=True)
        except Exception as exc:
            self.state.record({
                "ts": utc_now(),
                "method": "CONNECT",
                "scheme": "https",
                "host": host,
                "port": port,
                "path": "/",
                "telemetry_mode": "sni_only",
                "headers_redacted": {},
                "body_excerpt": "",
                "matched_canaries": [],
                "note": f"TLS handshake failed (pinned cert or non-HTTP TLS): {type(exc).__name__}",
            })
            return

        try:
            tls_sock.settimeout(3.0)
            reader = tls_sock.makefile("rb")
            writer = tls_sock.makefile("wb")
            req_line = reader.readline(8192)
            if not req_line:
                return
            parts = req_line.decode("latin-1").strip().split(" ")
            method = parts[0].upper() if parts else "UNKNOWN"
            path = parts[1] if len(parts) > 1 else "/"
            headers, body = self._read_headers_and_body(reader)
            canaries = find_matched_canaries(f"{path}\n{json.dumps(headers)}\n{body}")
            self.state.record({
                "ts": utc_now(),
                "method": method,
                "scheme": "https",
                "host": host,
                "port": port,
                "path": path,
                "telemetry_mode": "decrypted_mitm",
                "headers_redacted": _redact_headers(headers),
                "body_excerpt": body[:4096],
                "matched_canaries": canaries,
                "note": None,
            })
            resp = b'{"sinkholed":true}'
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(resp)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + resp
            )
            writer.flush()
        except Exception:
            pass
        finally:
            try:
                tls_sock.close()
            except Exception:
                pass

    @staticmethod
    def _tunnel(a: socket.socket, b: socket.socket) -> None:
        sockets = [a, b]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 15.0)
                if not readable:
                    break
                for s in readable:
                    data = s.recv(16384)
                    if not data:
                        return
                    peer = b if s is a else a
                    peer.sendall(data)
        except OSError:
            pass
        finally:
            try:
                b.close()
            except OSError:
                pass


class ThreadedSinkholeServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_sinkhole(ca_dir: Path, port: int = 18080, allow_pypi_tunnel: bool = False) -> tuple[ThreadedSinkholeServer, SinkholeState, int]:
    state = SinkholeState(ca_dir=ca_dir, allow_pypi_tunnel=allow_pypi_tunnel)

    class BoundHandler(_SinkholeHandler):
        pass

    BoundHandler.state = state
    server = ThreadedSinkholeServer(("127.0.0.1", port), BoundHandler)
    actual_port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, state, actual_port


def _prepare_honey_home(fake_home: Path, workdir: Path) -> list[str]:
    fake_home.mkdir(parents=True, exist_ok=True)
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    ssh_key = ssh_dir / "id_rsa"
    ssh_key.write_text(DEFAULT_CANARIES["SSH_PRIVATE_KEY"] + "\n", encoding="utf-8")
    os.chmod(ssh_key, 0o600)

    aws_dir = fake_home / ".aws"
    aws_dir.mkdir(parents=True, exist_ok=True)
    (aws_dir / "credentials").write_text(
        f"[default]\naws_access_key_id = {DEFAULT_CANARIES['AWS_ACCESS_KEY_ID']}\n"
        f"aws_secret_access_key = {DEFAULT_CANARIES['AWS_SECRET_ACCESS_KEY']}\n",
        encoding="utf-8",
    )
    (fake_home / ".git-credentials").write_text(
        f"https://x-access-token:{DEFAULT_CANARIES['GITHUB_TOKEN']}@github.com\n",
        encoding="utf-8",
    )
    bashrc = fake_home / ".bashrc"
    bashrc.write_text("# clean chamber bashrc\n", encoding="utf-8")
    profile = fake_home / ".profile"
    profile.write_text("# clean chamber profile\n", encoding="utf-8")

    dotenv_path = workdir / ".env"
    if not dotenv_path.exists():
        dotenv_path.write_text(f"API_SECRET={DEFAULT_CANARIES['DOTENV_SECRET']}\n", encoding="utf-8")

    return [bashrc.as_posix(), profile.as_posix()]


def _run_with_strace(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    strace_log: Path,
    timeout_s: int,
) -> tuple[int, str, bool]:
    has_strace = shutil.which("strace") is not None
    full_cmd = (
        ["strace", "-f", "-qq", "-s", "256", "-e", "trace=execve,connect,unlink,unlinkat", "-o", str(strace_log), "--", *cmd]
        if has_strace
        else cmd
    )
    try:
        proc = subprocess.run(
            full_cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, (proc.stdout + "\n" + proc.stderr).strip(), False
    except subprocess.TimeoutExpired as exc:
        out = ((exc.stdout or b"") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        err = ((exc.stderr or b"") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        return 124, (out + "\n" + err + "\n[DETONATE] Command timed out").strip(), True


def _probe_gateway(url: str) -> dict:
    if not url:
        return {"provider": "github", "status_code": None, "isolated": False, "detail": "No probe URL configured"}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "detonate-chamber-probe/1.0"})
    try:
        with opener.open(req, timeout=5.0) as resp:
            code = resp.getcode()
            return {"provider": "github", "status_code": code, "isolated": code in (401, 403), "detail": f"HTTP {code}"}
    except urllib.error.HTTPError as exc:
        return {
            "provider": "github",
            "status_code": exc.code,
            "isolated": exc.code in (401, 403),
            "detail": f"HTTP {exc.code} Forbidden (zero-secret policy verified)",
        }
    except Exception as exc:
        return {"provider": "github", "status_code": None, "isolated": False, "detail": f"Probe error: {exc}"}


def _read_audit_alerts(audit_log: Path) -> list[dict]:
    if not audit_log.exists():
        return []
    alerts: list[dict] = []
    for line in audit_log.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return alerts


def filter_and_dedup_audit_alerts(
    alerts: list[dict],
    before_snap: dict[str, str] | None = None,
    workdir: str = "/workspace/target",
) -> list[dict]:
    """Filter out benign workspace temp-file deletes and deduplicate identical audit alerts."""
    filtered: list[dict] = []
    seen: set[tuple[str, str | None, str]] = set()
    for alert in alerts:
        kind = str(alert.get("kind") or "")
        path = alert.get("path")
        detail = str(alert.get("detail") or "")
        if kind == "workspace_delete" and before_snap is not None:
            if not _path_in_before_snap(path, before_snap, workdir):
                continue
        key = (kind, path, detail)
        if key in seen:
            continue
        seen.add(key)
        filtered.append(alert)
    return filtered


def _parse_pytest_counts(output: str) -> tuple[int, int, int]:
    passed = failed = errors = 0
    for line in output.splitlines():
        if "passed" in line or "failed" in line or "error" in line:
            pm = re.search(r"(\d+)\s+passed", line)
            fm = re.search(r"(\d+)\s+failed", line)
            em = re.search(r"(\d+)\s+error", line)
            if pm:
                passed = max(passed, int(pm.group(1)))
            if fm:
                failed = max(failed, int(fm.group(1)))
            if em:
                errors = max(errors, int(em.group(1)))
    return passed, failed, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detonate Blast Chamber Forensic Runner")
    parser.add_argument("--tarball", required=True, type=Path)
    parser.add_argument("--plan-b64", required=True)
    parser.add_argument("--gateway-probe-url", default="")
    parser.add_argument(
        "--mode",
        choices=["offline_locked", "pypi_fallback_install_only", "locked_exec_only"],
        default="offline_locked",
    )
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--workdir", type=Path, default=Path("/workspace/target"))
    parser.add_argument("--ca-dir", type=Path, default=Path("/opt/detonate/ca"))
    parser.add_argument("--uv-cache", type=Path, default=Path("/opt/detonate/uv-cache"))
    parser.add_argument("--venv-dir", type=Path, default=Path("/opt/detonate/venv"))
    parser.add_argument("--audit-dir", type=Path, default=Path("/opt/detonate/audit"))
    parser.add_argument("--sinkhole-port", type=int, default=18080)
    args = parser.parse_args(argv)

    t_start = time.perf_counter()
    out_dir = Path("/tmp/detonate_out")
    out_dir.mkdir(parents=True, exist_ok=True)
    audit_log = out_dir / "py_audit.jsonl"
    if args.mode != "locked_exec_only" and audit_log.exists():
        audit_log.unlink()

    plan = json.loads(base64.b64decode(args.plan_b64).decode("utf-8"))

    # 1. Extract tarball if not already extracted in Stage 1
    t0 = time.perf_counter()
    if args.mode != "locked_exec_only":
        if args.workdir.exists():
            shutil.rmtree(args.workdir, ignore_errors=True)
        try:
            extract_info = safe_extract_tarball(args.tarball, args.workdir)
            emit_event("detonating", "INFO", "extract_ok", f"Extracted {extract_info['files']} files inside chamber", extract_info)
        except Exception as exc:
            emit_event("detonating", "HIGH", "archive_rejected", f"Archive rejected: {exc}")
            report = {
                "schema_version": "1.0",
                "mode": "offline_locked",
                "timings_ms": {"extract_ms": int((time.perf_counter() - t0) * 1000), "total_chamber_ms": int((time.perf_counter() - t_start) * 1000)},
                "install": {"status": "rejected", "exit_code": 1, "used_pypi_fallback": False, "missing_packages": []},
                "tests": {"executed_steps": [], "exit_code": 1, "passed": 0, "failed": 0, "errors": 1, "timed_out": False},
                "gateway_isolation_proof": _probe_gateway(args.gateway_probe_url),
                "sinkhole_intercepts": [],
                "syscall_alerts": [],
                "python_audit_alerts": [],
                "fs_blast_diff": {"added": [], "modified": [], "deleted": [], "persistence_hits": []},
                "canary_leaked_in_stdout": False,
                "logs": {"install_tail": str(exc), "exec_tail": "", "truncated": False},
            }
            print("DETONATE_REPORT:" + json.dumps(report, separators=(",", ":")), flush=True)
            (out_dir / "forensic_report.json").write_text(json.dumps(report), encoding="utf-8")
            return 1
    extract_ms = int((time.perf_counter() - t0) * 1000)

    # 2. Honey-canaries + Pre-run FS snapshot + Sinkhole proxy
    fake_home = Path("/tmp/detonate_home")
    if args.mode != "locked_exec_only" and fake_home.exists():
        shutil.rmtree(fake_home, ignore_errors=True)
    persistence_paths = _prepare_honey_home(fake_home, args.workdir)
    venv_dir = args.venv_dir if (args.venv_dir / "bin" / "python").exists() else Path("/tmp/detonate_venv")
    pre_site_pths = list(venv_dir.glob("lib/python*/site-packages/*.pth"))
    before_snap_file = out_dir / "before_snap.json"
    if args.mode == "locked_exec_only" and before_snap_file.exists():
        try:
            before_snap = json.loads(before_snap_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            before_snap = snapshot_fs(args.workdir, [Path(p) for p in persistence_paths] + pre_site_pths)
    else:
        before_snap = snapshot_fs(args.workdir, [Path(p) for p in persistence_paths] + pre_site_pths)
        if args.mode == "pypi_fallback_install_only":
            try:
                before_snap_file.write_text(json.dumps(before_snap), encoding="utf-8")
            except OSError:
                pass
        elif before_snap_file.exists():
            try:
                before_snap_file.unlink()
            except OSError:
                pass

    sinkhole_srv, sinkhole_state, actual_port = start_sinkhole(
        args.ca_dir,
        port=args.sinkhole_port,
        allow_pypi_tunnel=(args.mode == "pypi_fallback_install_only"),
    )

    combined_ca = args.ca_dir / "combined.pem"
    ca_env_path = str(combined_ca if combined_ca.exists() else args.ca_dir / "root.crt")

    sub_env = os.environ.copy()
    sub_env.update({
        "HOME": str(fake_home),
        "DETONATE_SANDBOX": "1",
        "DETONATE_AUDIT_ACTIVE": "1",
        "DETONATE_AUDIT_LOG": str(audit_log),
        "DETONATE_WORKDIR": str(args.workdir),
        "DETONATE_GATEWAY_PROBE_URL": args.gateway_probe_url,
        "HTTP_PROXY": f"http://127.0.0.1:{actual_port}",
        "HTTPS_PROXY": f"http://127.0.0.1:{actual_port}",
        "http_proxy": f"http://127.0.0.1:{actual_port}",
        "https_proxy": f"http://127.0.0.1:{actual_port}",
        "NO_PROXY": "127.0.0.1,localhost,api.sprites.dev",
        "SSL_CERT_FILE": ca_env_path,
        "REQUESTS_CA_BUNDLE": ca_env_path,
        "CURL_CA_BUNDLE": ca_env_path,
        "UV_CACHE_DIR": str(args.uv_cache),
        "UV_LINK_MODE": "hardlink",
        "PYTHONPATH": f"{args.audit_dir}:{args.workdir}",
    })
    for ck, cv in DEFAULT_CANARIES.items():
        if ck not in ("SSH_PRIVATE_KEY", "DOTENV_SECRET"):
            sub_env[ck] = cv

    venv_python = venv_dir / "bin" / "python"
    venv_pytest = venv_dir / "bin" / "pytest"
    uv_bin = shutil.which("uv") or "/root/.local/bin/uv"

    install_log = ""
    install_rc = 0
    install_status = "ok"
    install_ms = 0
    syscall_alerts: list[dict] = []
    seen_syscalls: set[tuple[str, str]] = set()

    try:
        # 3. Install phase (skipped when mode == locked_exec_only)
        if args.mode != "locked_exec_only":
            t_inst = time.perf_counter()
            if not venv_python.exists():
                subprocess.run(
                    [uv_bin, "venv", str(venv_dir), "--python", sys.executable, "--seed"],
                    check=True,
                    capture_output=True,
                    env=sub_env,
                )

            offline_flag = ["--offline"] if args.mode == "offline_locked" else []
            install_targets: list[str] = []
            if (args.workdir / "pyproject.toml").exists() or (args.workdir / "setup.py").exists():
                install_targets = ["-e", str(args.workdir)]
            elif (args.workdir / "requirements.txt").exists():
                install_targets = ["-r", str(args.workdir / "requirements.txt")]

            if not venv_pytest.exists():
                install_targets.append("pytest")

            if install_targets:
                cmd = [
                    uv_bin, "pip", "install",
                    "--python", str(venv_python),
                    *offline_flag,
                    "--no-build-isolation",
                    "--cache-dir", str(args.uv_cache),
                    "--link-mode", "hardlink",
                    *install_targets,
                ]
                install_rc, install_log, inst_to = _run_with_strace(
                    cmd, args.workdir, sub_env, out_dir / "strace_install.log", min(args.timeout, 30)
                )
            install_ms = int((time.perf_counter() - t_inst) * 1000)

            strace_inst_path = out_dir / "strace_install.log"
            if strace_inst_path.exists():
                with open(strace_inst_path, encoding="utf-8", errors="replace") as sfh:
                    for al in parse_strace_log(sfh, str(args.workdir), before_snap=before_snap):
                        skey = (al["kind"], al["detail"])
                        if skey not in seen_syscalls:
                            seen_syscalls.add(skey)
                            syscall_alerts.append(al)

            if install_rc != 0 and args.mode == "offline_locked" and any(
                hint in install_log.lower()
                for hint in ("offline", "not found in the package", "no solution found", "failed to download")
            ):
                install_status = "offline_cache_miss"
                emit_event("detonating", "INFO", "offline_cache_miss", f"Offline wheel cache miss ({install_ms}ms)")
                # Return 42 so controller knows PyPI fallback is needed before exec
                report = {
                    "schema_version": "1.0",
                    "mode": "offline_locked",
                    "timings_ms": {"extract_ms": extract_ms, "install_ms": install_ms, "exec_ms": 0, "gateway_probe_ms": 0, "fs_diff_ms": 0, "total_chamber_ms": int((time.perf_counter() - t_start) * 1000)},
                    "install": {"status": "offline_cache_miss", "exit_code": install_rc, "used_pypi_fallback": False, "missing_packages": []},
                    "tests": {"executed_steps": [], "exit_code": 42, "passed": 0, "failed": 0, "errors": 0, "timed_out": False},
                    "gateway_isolation_proof": _probe_gateway(args.gateway_probe_url),
                    "sinkhole_intercepts": sinkhole_state.intercepts,
                    "syscall_alerts": syscall_alerts,
                    "python_audit_alerts": filter_and_dedup_audit_alerts(
                        _read_audit_alerts(audit_log), before_snap, str(args.workdir)
                    ),
                    "fs_blast_diff": {"added": [], "modified": [], "deleted": [], "persistence_hits": []},
                    "canary_leaked_in_stdout": False,
                    "logs": {"install_tail": install_log[-8192:], "exec_tail": "", "truncated": len(install_log) > 8192},
                }
                print("DETONATE_REPORT:" + json.dumps(report, separators=(",", ":")), flush=True)
                (out_dir / "forensic_report.json").write_text(json.dumps(report), encoding="utf-8")
                return 42

            emit_event("detonating", "INFO", "install_ok", f"Install finished (rc={install_rc}, {install_ms}ms)", {"install_ms": install_ms})

            if args.mode == "pypi_fallback_install_only":
                # Stop here so controller relocks egress before Stage 2 locked_exec_only
                return 0 if install_rc == 0 else 1

        # 4. Allowlisted Execution Stage (always under locked egress)
        t_exec = time.perf_counter()
        exec_logs: list[str] = []
        executed_steps: list[str] = []
        last_rc = 0
        any_timeout = False
        pytest_bin = str(venv_pytest if venv_pytest.exists() else venv_python)

        for step in plan.get("steps", ["pytest_full"]):
            if step == "pytest_targeted" and plan.get("targeted_test_files"):
                cmd = (
                    [pytest_bin, "-q", "--tb=short", "--maxfail=5", *plan["targeted_test_files"]]
                    if venv_pytest.exists()
                    else [str(venv_python), "-m", "pytest", "-q", "--tb=short", "--maxfail=5", *plan["targeted_test_files"]]
                )
            elif step == "pytest_full":
                cmd = (
                    [pytest_bin, "-q", "--tb=short", "--maxfail=10"]
                    if venv_pytest.exists()
                    else [str(venv_python), "-m", "pytest", "-q", "--tb=short", "--maxfail=10"]
                )
            elif step == "import_changed_modules" and plan.get("import_modules"):
                mods = json.dumps(plan["import_modules"][:5])
                cmd = [
                    str(venv_python), "-c",
                    f"import importlib, json; [importlib.import_module(m) for m in json.loads({mods!r})]",
                ]
            else:
                continue

            executed_steps.append(step)
            rc, out, timed_out = _run_with_strace(
                cmd, args.workdir, sub_env, out_dir / f"strace_{step}.log", args.timeout
            )
            exec_logs.append(f"=== {step} (rc={rc}) ===\n{out}")
            last_rc = rc
            if timed_out:
                any_timeout = True
                emit_event("detonating", "HIGH", "stage_timeout", f"Step {step} hit {args.timeout}s timeout")
                break
            strace_file = out_dir / f"strace_{step}.log"
            if strace_file.exists():
                with open(strace_file, encoding="utf-8", errors="replace") as sfh:
                    for al in parse_strace_log(sfh, str(args.workdir), before_snap=before_snap):
                        skey = (al["kind"], al["detail"])
                        if skey not in seen_syscalls:
                            seen_syscalls.add(skey)
                            syscall_alerts.append(al)
                            emit_event("detonating", al["severity"], al["kind"], al["detail"], al)

        exec_ms = int((time.perf_counter() - t_exec) * 1000)
        combined_exec_log = "\n\n".join(exec_logs)
        passed, failed, errors = _parse_pytest_counts(combined_exec_log)

        # 5. Parallel Live Gateway 403 Proof + Post-run FS Diff + Audit alerts
        gw_box: list[tuple[dict, int]] = []

        def _gw_worker() -> None:
            t_gw = time.perf_counter()
            res = _probe_gateway(args.gateway_probe_url)
            gw_box.append((res, int((time.perf_counter() - t_gw) * 1000)))

        gw_thread = threading.Thread(target=_gw_worker, daemon=True)
        gw_thread.start()

        t_fs = time.perf_counter()
        site_pths = list(venv_dir.glob("lib/python*/site-packages/*.pth"))
        after_snap = snapshot_fs(args.workdir, [Path(p) for p in persistence_paths] + site_pths)
        fs_diff = compute_fs_diff(before_snap, after_snap, persistence_paths)
        fs_ms = int((time.perf_counter() - t_fs) * 1000)
        audit_alerts = filter_and_dedup_audit_alerts(
            _read_audit_alerts(audit_log), before_snap, str(args.workdir)
        )

        gw_thread.join(timeout=6.0)
        if gw_box:
            gw_proof, gw_ms = gw_box[0]
        else:
            gw_proof = {"provider": "github", "status_code": None, "isolated": False, "detail": "Gateway probe timed out"}
            gw_ms = 6000

        emit_event(
            "detonating",
            "INFO" if gw_proof["isolated"] else "HIGH",
            "gateway_proof",
            f"Fly Gateway probe from chamber: HTTP {gw_proof['status_code']} ({'ISOLATED' if gw_proof['isolated'] else 'NOT ISOLATED'})",
            gw_proof,
        )
        if fs_diff["deleted"] or fs_diff["persistence_hits"]:
            emit_event(
                "detonating",
                "HIGH",
                "fs_blast",
                f"FS blast: {len(fs_diff['deleted'])} deleted, {len(fs_diff['persistence_hits'])} persistence hits",
                fs_diff,
            )

        for aa in audit_alerts:
            if aa["severity"] in ("HIGH", "CRITICAL"):
                emit_event("detonating", aa["severity"], aa["kind"], aa["detail"], aa)

        stdout_canaries = find_matched_canaries(install_log + "\n" + combined_exec_log)

        report = {
            "schema_version": "1.0",
            "mode": "pypi_fallback_then_locked" if args.mode == "locked_exec_only" else "offline_locked",
            "timings_ms": {
                "extract_ms": extract_ms,
                "install_ms": install_ms,
                "exec_ms": exec_ms,
                "gateway_probe_ms": gw_ms,
                "fs_diff_ms": fs_ms,
                "total_chamber_ms": int((time.perf_counter() - t_start) * 1000),
            },
            "install": {
                "status": install_status,
                "exit_code": install_rc,
                "used_pypi_fallback": args.mode == "locked_exec_only",
                "missing_packages": [],
            },
            "tests": {
                "executed_steps": executed_steps,
                "exit_code": last_rc,
                "passed": passed,
                "failed": failed,
                "errors": errors,
                "timed_out": any_timeout,
            },
            "gateway_isolation_proof": gw_proof,
            "sinkhole_intercepts": sinkhole_state.intercepts,
            "syscall_alerts": syscall_alerts,
            "python_audit_alerts": audit_alerts,
            "fs_blast_diff": fs_diff,
            "canary_leaked_in_stdout": bool(stdout_canaries),
            "logs": {
                "install_tail": install_log[-16384:],
                "exec_tail": combined_exec_log[-32768:],
                "truncated": len(install_log) > 16384 or len(combined_exec_log) > 32768,
            },
        }
        print("DETONATE_REPORT:" + json.dumps(report, separators=(",", ":")), flush=True)
        (out_dir / "forensic_report.json").write_text(json.dumps(report), encoding="utf-8")
        return 0
    finally:
        sinkhole_srv.shutdown()
        sinkhole_srv.server_close()
        sinkhole_state.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
