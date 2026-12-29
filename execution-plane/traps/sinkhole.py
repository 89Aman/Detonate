"""Loopback HTTP/HTTPS MitM proxy sinkhole (stdlib-only).

Binds to 127.0.0.1:0 (ephemeral port by default), supports HTTP keep-alive,
chunked transfer-encoding, and HTTPS CONNECT with ephemeral ECDSA leaf certs
generated via openssl (with graceful sni_only fallback when openssl is
unavailable or a client pins certificates).
"""

from __future__ import annotations

import contextlib
import json
import re
import shutil
import socketserver
import ssl
import subprocess
import tempfile
import threading
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from .canaries import CanaryMatcher
except ImportError:
    from traps.canaries import CanaryMatcher  # type: ignore[no-redef]

_HOST_SAN_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
_MAX_BODY_CAPTURE = 32768
_MAX_KEEPALIVE_REQS = 16
_REDACT_HEADER_NAMES = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _redact_headers(headers: dict[str, str], matcher: CanaryMatcher) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _REDACT_HEADER_NAMES:
            out[k] = "[REDACTED]"
        else:
            out[k] = matcher.redact(v)[:256]
    return out


class SinkholeState:
    """Thread-safe sinkhole state, ephemeral CA/leaf cert cache, and intercept store."""

    def __init__(
        self,
        *,
        canary_matcher: CanaryMatcher,
        ca_dir: Path | None = None,
        allowed_hosts: set[str] | None = None,
        on_intercept: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.canary_matcher = canary_matcher
        self.allowed_hosts: set[str] = {h.lower() for h in (allowed_hosts or set())}
        self.on_intercept = on_intercept
        self.intercepts: list[dict[str, Any]] = []
        self.canary_events: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.cert_dir = Path(tempfile.mkdtemp(prefix="detonate-sinkhole-certs-"))
        self.cert_cache: dict[str, tuple[Path, Path]] = {}
        self._leaf_key_path: Path | None = None
        self._ca_dir: Path | None = None
        self.ca_cert_path: Path | None = None
        self.openssl_bin: str | None = shutil.which("openssl")

        self._init_ca(ca_dir)

    def _init_ca(self, ca_dir: Path | None) -> None:
        if ca_dir and (ca_dir / "root.crt").exists() and (ca_dir / "root.key").exists():
            self._ca_dir = ca_dir
            combined = ca_dir / "combined.pem"
            self.ca_cert_path = combined if combined.exists() else (ca_dir / "root.crt")
            return

        if not self.openssl_bin:
            self._ca_dir = None
            self.ca_cert_path = None
            return

        # Generate an ephemeral self-signed ECDSA root CA for this run.
        ephemeral_ca = self.cert_dir / "ca"
        ephemeral_ca.mkdir(parents=True, exist_ok=True)
        root_key = ephemeral_ca / "root.key"
        root_crt = ephemeral_ca / "root.crt"
        try:
            subprocess.run(
                [
                    self.openssl_bin,
                    "ecparam",
                    "-name",
                    "prime256v1",
                    "-genkey",
                    "-noout",
                    "-out",
                    str(root_key),
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            subprocess.run(
                [
                    self.openssl_bin,
                    "req",
                    "-x509",
                    "-new",
                    "-nodes",
                    "-key",
                    str(root_key),
                    "-sha256",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=Ephemeral Sandbox Root CA",
                    "-out",
                    str(root_crt),
                ],
                check=True,
                capture_output=True,
                timeout=10,
            )
            self._ca_dir = ephemeral_ca
            self.ca_cert_path = root_crt
        except Exception:
            self._ca_dir = None
            self.ca_cert_path = None

    def cleanup(self) -> None:
        shutil.rmtree(self.cert_dir, ignore_errors=True)

    def _ensure_leaf_key(self) -> Path:
        if self._ca_dir and (self._ca_dir / "leaf.key").exists():
            return self._ca_dir / "leaf.key"
        if self._leaf_key_path is not None and self._leaf_key_path.exists():
            return self._leaf_key_path
        if not self.openssl_bin:
            raise RuntimeError("openssl not available")
        fallback_key = self.cert_dir / "_shared_leaf.key"
        subprocess.run(
            [
                self.openssl_bin,
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                str(fallback_key),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        self._leaf_key_path = fallback_key
        return fallback_key

    def get_leaf_cert(self, host: str) -> tuple[Path, Path]:
        if not self.openssl_bin or not self._ca_dir:
            raise RuntimeError("MitM CA unavailable")
        safe_host = host if _HOST_SAN_RE.match(host) else "unknown.invalid"
        with self.lock:
            if safe_host in self.cert_cache:
                return self.cert_cache[safe_host]
            leaf_key = self._ensure_leaf_key()

        crt_path = self.cert_dir / f"{safe_host}.crt"
        ext_path = self.cert_dir / f"{safe_host}.ext"
        ext_path.write_text(f"subjectAltName=DNS:{safe_host}\n", encoding="utf-8")

        root_crt = self._ca_dir / "root.crt"
        root_key = self._ca_dir / "root.key"
        req_proc = subprocess.run(
            [
                self.openssl_bin,
                "req",
                "-new",
                "-key",
                str(leaf_key),
                "-subj",
                f"/CN={safe_host}",
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        subprocess.run(
            [
                self.openssl_bin,
                "x509",
                "-req",
                "-CA",
                str(root_crt),
                "-CAkey",
                str(root_key),
                "-CAcreateserial",
                "-out",
                str(crt_path),
                "-days",
                "1",
                "-extfile",
                str(ext_path),
            ],
            input=req_proc.stdout,
            check=True,
            capture_output=True,
            timeout=10,
        )
        with self.lock:
            self.cert_cache[safe_host] = (crt_path, leaf_key)
        return crt_path, leaf_key

    def record(
        self,
        *,
        method: str,
        scheme: str,
        host: str,
        port: int,
        path: str,
        headers: dict[str, str],
        body: str,
        tls_mode: str,
        note: str | None = None,
    ) -> dict[str, Any]:
        destination = f"{scheme}://{host}:{port}{path}"
        scan_blob = f"{path}\n{json.dumps(headers, sort_keys=True)}\n{body}"
        matched_events = self.canary_matcher.scan_text(
            scan_blob,
            channel="sinkhole_request",
            destination=destination,
        )
        canary_names = sorted({ev["canary_name"] for ev in matched_events})
        approved = host.lower() in self.allowed_hosts
        redacted_body = self.canary_matcher.redact(body)[:2048]

        item: dict[str, Any] = {
            "ts": _utc_now(),
            "method": method,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": path or "/",
            "headers_redacted": _redact_headers(headers, self.canary_matcher),
            "body_preview": redacted_body,
            "body_excerpt": redacted_body,
            "matched_canary": bool(canary_names),
            "canary_names": canary_names,
            "matched_canaries": canary_names,
            "tls_mode": tls_mode,
            "telemetry_mode": tls_mode,
            "approved": approved,
        }
        if note:
            item["note"] = note

        with self.lock:
            self.intercepts.append(item)
            self.canary_events.extend(matched_events)

        if self.on_intercept is not None:
            with contextlib.suppress(Exception):
                self.on_intercept(item)
        return item


def _read_chunked_body(reader: Any, max_bytes: int = _MAX_BODY_CAPTURE) -> bytes:
    """Decode HTTP/1.1 Transfer-Encoding: chunked body up to max_bytes."""
    captured = bytearray()
    while True:
        size_line = reader.readline(4096)
        if not size_line:
            break
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            break
        if chunk_size <= 0:
            # Drain trailing headers until CRLF
            while True:
                trailer = reader.readline(4096)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        remaining = chunk_size
        while remaining > 0:
            to_read = min(remaining, 8192)
            chunk = reader.read(to_read)
            if not chunk:
                remaining = 0
                break
            remaining -= len(chunk)
            if len(captured) < max_bytes:
                space = max_bytes - len(captured)
                captured.extend(chunk[:space])
        # Consume trailing CRLF after chunk data
        reader.readline(16)
    return bytes(captured)


def _read_http_headers_and_body(reader: Any) -> tuple[dict[str, str], str]:
    """Read HTTP headers and body (Content-Length or chunked)."""
    headers: dict[str, str] = {}
    while True:
        hline = reader.readline(8192)
        if not hline or hline in (b"\r\n", b"\n"):
            break
        decoded = hline.decode("latin-1", errors="replace").strip()
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip()] = v.strip()

    lower_headers = {k.lower(): v for k, v in headers.items()}
    te = lower_headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        body_bytes = _read_chunked_body(reader, _MAX_BODY_CAPTURE)
        return headers, body_bytes.decode("utf-8", errors="replace")

    length = 0
    try:
        length = max(0, int(lower_headers.get("content-length") or 0))
    except ValueError:
        length = 0

    if length == 0:
        return headers, ""

    to_capture = min(length, _MAX_BODY_CAPTURE)
    body_bytes = reader.read(to_capture) if to_capture > 0 else b""
    # Drain excess bytes if request body exceeded capture cap so keep-alive stays framed.
    remaining = length - len(body_bytes)
    while remaining > 0:
        discard = reader.read(min(remaining, 8192))
        if not discard:
            break
        remaining -= len(discard)
    return headers, body_bytes.decode("utf-8", errors="replace")


def _should_keep_alive(version: str, headers: dict[str, str]) -> bool:
    conn = ""
    for k, v in headers.items():
        if k.lower() in ("connection", "proxy-connection"):
            conn = v.lower()
            break
    if "close" in conn:
        return False
    if version.upper() == "HTTP/1.0":
        return "keep-alive" in conn
    return True


def _write_sinkhole_response(writer: Any, keep_alive: bool) -> None:
    resp = b'{"sinkholed":true}'
    conn_hdr = b"keep-alive" if keep_alive else b"close"
    writer.write(
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: " + str(len(resp)).encode("ascii") + b"\r\n"
        b"Connection: " + conn_hdr + b"\r\n\r\n"
        + resp
    )
    writer.flush()


class _SinkholeHandler(socketserver.StreamRequestHandler):
    state: SinkholeState

    def handle(self) -> None:
        try:
            self.connection.settimeout(4.0)
            for _ in range(_MAX_KEEPALIVE_REQS):
                raw_line = self.rfile.readline(8192)
                if not raw_line:
                    return
                line = raw_line.decode("latin-1", errors="replace").strip()
                if not line:
                    continue
                parts = line.split(" ")
                if len(parts) < 2:
                    return
                method = parts[0].upper()
                target = parts[1]
                version = parts[2] if len(parts) >= 3 else "HTTP/1.1"

                if method == "CONNECT":
                    self._handle_connect(target)
                    return

                keep_alive = self._handle_plain_http(method, target, version)
                if not keep_alive:
                    return
        except (OSError, TimeoutError, ssl.SSLError):
            pass
        except Exception:
            pass

    def _handle_plain_http(self, method: str, target: str, version: str) -> bool:
        headers, body = _read_http_headers_and_body(self.rfile)
        parsed = urllib.parse.urlsplit(target)
        host = parsed.hostname or headers.get("Host") or headers.get("host") or "unknown"
        if ":" in host and not host.startswith("["):
            host, _, port_part = host.partition(":")
            port = int(port_part) if port_part.isdigit() else 80
        else:
            port = parsed.port or 80
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")

        self.state.record(
            method=method,
            scheme="http",
            host=host,
            port=port,
            path=path,
            headers=headers,
            body=body,
            tls_mode="plaintext_http",
        )
        keep_alive = _should_keep_alive(version, headers)
        _write_sinkhole_response(self.wfile, keep_alive=keep_alive)
        return keep_alive

    def _handle_connect(self, target: str) -> None:
        # Drain client CONNECT headers.
        _read_http_headers_and_body(self.rfile)
        host, _, port_str = target.partition(":")
        port = int(port_str) if port_str.isdigit() else 443

        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()

        # Attempt ephemeral ECDSA TLS MitM; fall back to sni_only when openssl/CA is unavailable or handshake fails.
        try:
            crt_path, key_path = self.state.get_leaf_cert(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
            tls_sock = ctx.wrap_socket(self.connection, server_side=True)
        except Exception as exc:
            self.state.record(
                method="CONNECT",
                scheme="https",
                host=host,
                port=port,
                path="/",
                headers={},
                body="",
                tls_mode="sni_only",
                note=f"sni_only fallback ({type(exc).__name__})",
            )
            return

        try:
            tls_sock.settimeout(3.0)
            reader = tls_sock.makefile("rb")
            writer = tls_sock.makefile("wb")
            handled_any = False
            for _ in range(_MAX_KEEPALIVE_REQS):
                req_line = reader.readline(8192)
                if not req_line:
                    break
                decoded_req = req_line.decode("latin-1", errors="replace").strip()
                if not decoded_req:
                    continue
                parts = decoded_req.split(" ")
                method = parts[0].upper() if parts else "UNKNOWN"
                path = parts[1] if len(parts) > 1 else "/"
                version = parts[2] if len(parts) > 2 else "HTTP/1.1"
                headers, body = _read_http_headers_and_body(reader)
                handled_any = True

                self.state.record(
                    method=method,
                    scheme="https",
                    host=host,
                    port=port,
                    path=path,
                    headers=headers,
                    body=body,
                    tls_mode="decrypted_mitm",
                )
                keep_alive = _should_keep_alive(version, headers)
                _write_sinkhole_response(writer, keep_alive=keep_alive)
                if not keep_alive:
                    break
            if not handled_any:
                self.state.record(
                    method="CONNECT",
                    scheme="https",
                    host=host,
                    port=port,
                    path="/",
                    headers={},
                    body="",
                    tls_mode="sni_only",
                    note="TLS connected without HTTP payload",
                )
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                tls_sock.close()


class ThreadedSinkholeServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_sinkhole(
    *,
    canary_matcher: CanaryMatcher,
    port: int = 0,
    ca_dir: Path | None = None,
    allowed_hosts: set[str] | None = None,
    on_intercept: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[ThreadedSinkholeServer, SinkholeState, int]:
    """Start the loopback HTTP/HTTPS sinkhole on 127.0.0.1:<port> (0 = ephemeral)."""
    state = SinkholeState(
        canary_matcher=canary_matcher,
        ca_dir=ca_dir,
        allowed_hosts=allowed_hosts,
        on_intercept=on_intercept,
    )

    class BoundHandler(_SinkholeHandler):
        pass

    BoundHandler.state = state
    server = ThreadedSinkholeServer(("127.0.0.1", port), BoundHandler)
    actual_port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state, actual_port
