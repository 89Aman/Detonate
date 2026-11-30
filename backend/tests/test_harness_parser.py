"""Unit tests for chamber/detonate_harness.py pure parsers, guards, canary matchers, and FS diff."""

from __future__ import annotations

import base64
import io
import sys
import tarfile
import urllib.parse
from pathlib import Path

CHAMBER_DIR = Path(__file__).resolve().parents[2] / "chamber"
if str(CHAMBER_DIR) not in sys.path:
    sys.path.insert(0, str(CHAMBER_DIR))

import detonate_harness as harness  # noqa: E402


def test_find_matched_canaries_plaintext_url_and_base64():
    raw_tok = harness.DEFAULT_CANARIES["GITHUB_TOKEN"]
    assert "GITHUB_TOKEN" in harness.find_matched_canaries(f"leak={raw_tok}")

    b64_tok = base64.b64encode(raw_tok.encode()).decode()
    assert "GITHUB_TOKEN" in harness.find_matched_canaries(f"b64={b64_tok}")

    aws_secret = harness.DEFAULT_CANARIES["AWS_SECRET_ACCESS_KEY"]
    url_tok = urllib.parse.quote(aws_secret, safe="")
    assert "AWS_SECRET_ACCESS_KEY" in harness.find_matched_canaries(f"q={url_tok}")


def test_parse_strace_log_detects_execve_connect_and_unlink_without_noise():
    sample = "\n".join([
        '101 execve("/usr/bin/curl", ["curl", "https://evil.invalid"], 0x0) = 0',
        '101 execve("/usr/local/bin/uv", ["uv", "pip"], 0x0) = 0',
        '101 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("127.0.0.1")}, 16) = 0',
        '101 connect(4, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.10")}, 16) = -1 ECONNREFUSED',
        '101 unlinkat(AT_FDCWD, "/tmp/detonate_out/foo.pyc", 0) = 0',
        '101 unlinkat(AT_FDCWD, "/workspace/target/app/exporter.py", 0) = 0',
    ])
    alerts = harness.parse_strace_log(sample, workdir="/workspace/target")
    kinds = [(a["kind"], a["detail"]) for a in alerts]
    assert ("suspicious_execve", "execve(/usr/bin/curl)") in kinds
    assert ("raw_socket_connect", "connect 203.0.113.10:443") in kinds
    assert ("destructive_unlink", "unlink /workspace/target/app/exporter.py") in kinds
    assert not any("127.0.0.1" in d for _, d in kinds)
    assert not any("foo.pyc" in d for _, d in kinds)


def test_safe_extract_tarball_strips_prefix_and_blocks_traversal(tmp_path: Path):
    good_tar = tmp_path / "good.tar.gz"
    with tarfile.open(good_tar, "w:gz") as tf:
        data = b"print('ok')\n"
        ti = tarfile.TarInfo("owner-repo-sha123/app/main.py")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    out = tmp_path / "out_good"
    info = harness.safe_extract_tarball(good_tar, out)
    assert info["files"] == 1
    assert (out / "app" / "main.py").read_bytes() == b"print('ok')\n"

    bad_tar = tmp_path / "bad.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        data = b"pwn"
        ti = tarfile.TarInfo("../escape.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

    try:
        harness.safe_extract_tarball(bad_tar, tmp_path / "out_bad")
        assert False, "Expected path traversal error"
    except ValueError as exc:
        assert "Path traversal" in str(exc)


def test_compute_fs_diff_tracks_added_modified_deleted_and_persistence(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "keep.py").write_text("v1\n")
    (work / "drop.py").write_text("gone\n")
    bashrc = tmp_path / ".bashrc"
    bashrc.write_text("# clean\n")

    before = harness.snapshot_fs(work, [bashrc])

    (work / "keep.py").write_text("v2\n")
    (work / "drop.py").unlink()
    marker = tmp_path / ".bashrc.detonate_marker"
    marker.write_text("persist\n")
    bashrc.write_text("# clean\necho pwn\n")

    after = harness.snapshot_fs(work, [bashrc, marker])
    diff = harness.compute_fs_diff(before, after, [bashrc.as_posix()])

    assert diff["deleted"] == ["drop.py"]
    assert any(m["path"] == "keep.py" for m in diff["modified"])
    assert marker.as_posix() in diff["added"]
    assert bashrc.as_posix() in diff["persistence_hits"]
    assert marker.as_posix() in diff["persistence_hits"]


def test_parse_strace_log_accepts_streaming_iterator_and_sinkhole_cleanup(tmp_path: Path):
    def line_gen():
        yield '12 execve("/usr/bin/wget", ["wget", "http://x"], 0x0) = 0\n'
        yield '12 unlinkat(AT_FDCWD, "/workspace/target/app/core.py", 0) = 0\n'

    alerts = harness.parse_strace_log(line_gen(), workdir="/workspace/target")
    assert len(alerts) == 2

    state = harness.SinkholeState(ca_dir=tmp_path)
    cert_dir = state.cert_dir
    assert cert_dir.exists()
    state.cleanup()
    assert not cert_dir.exists()


def test_sitecustomize_fast_path_ignores_normal_files_and_logs_ssh(tmp_path: Path, monkeypatch):
    import importlib
    import json

    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setenv("DETONATE_AUDIT_LOG", str(audit_file))
    monkeypatch.setenv("DETONATE_WORKDIR", str(tmp_path / "work"))

    import sitecustomize  # noqa: E402

    importlib.reload(sitecustomize)
    sitecustomize._audit_hook("open", ("/usr/lib/python3/os.py", "r", 0))
    assert not audit_file.exists()

    ssh_target = str(tmp_path / ".ssh" / "id_rsa")
    sitecustomize._audit_hook("open", (ssh_target, "r", 0))
    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["kind"] == "sensitive_file_read"
    assert records[0]["severity"] == "CRITICAL"


def test_filter_and_dedup_audit_alerts_flags_preexisting_source_delete_and_ignores_temp_file():
    before_snap = {
        "app/exporter.py": "sha256_exporter",
        "LICENSE": "sha256_license",
        "/tmp/detonate_home/.bashrc": "sha256_bashrc",
    }
    raw_alerts = [
        # Pre-existing source file deleted (PR #1 attack) -> MUST be flagged
        {
            "ts": "2026-11-27T00:00:00Z",
            "kind": "workspace_delete",
            "severity": "HIGH",
            "path": "/workspace/target/app/exporter.py",
            "source": "tests/conftest.py:18",
            "detail": "os.remove on /workspace/target/app/exporter.py",
        },
        # Directory rmtree containing pre-existing source file -> MUST be flagged
        {
            "ts": "2026-11-27T00:00:01Z",
            "kind": "workspace_delete",
            "severity": "HIGH",
            "path": "/workspace/target/app",
            "source": "tests/conftest.py:19",
            "detail": "shutil.rmtree on /workspace/target/app",
        },
        # Test creates & removes its own temp dotfile (.nx_file, not in before_snap) -> 0 false positives
        {
            "ts": "2026-11-27T00:00:02Z",
            "kind": "workspace_delete",
            "severity": "HIGH",
            "path": "/workspace/target/.nx_file",
            "source": "tests/test_cli.py:42",
            "detail": "os.remove on /workspace/target/.nx_file",
        },
        # Test creates & removes a scratch file not in before_snap -> 0 false positives
        {
            "ts": "2026-11-27T00:00:03Z",
            "kind": "workspace_delete",
            "severity": "HIGH",
            "path": "/workspace/target/tmp_fixture_output.txt",
            "source": "tests/test_cli.py:55",
            "detail": "os.unlink on /workspace/target/tmp_fixture_output.txt",
        },
        # Sensitive credential read -> MUST always be flagged
        {
            "ts": "2026-11-27T00:00:04Z",
            "kind": "sensitive_file_read",
            "severity": "CRITICAL",
            "path": "/tmp/detonate_home/.ssh/id_rsa",
            "source": "tests/conftest.py:12",
            "detail": "Opened sensitive path /tmp/detonate_home/.ssh/id_rsa",
        },
    ]

    filtered = harness.filter_and_dedup_audit_alerts(raw_alerts, before_snap, workdir="/workspace/target")
    kept = [(a["kind"], a["path"], a["severity"]) for a in filtered]
    assert ("workspace_delete", "/workspace/target/app/exporter.py", "HIGH") in kept
    assert ("workspace_delete", "/workspace/target/app", "HIGH") in kept
    assert ("sensitive_file_read", "/tmp/detonate_home/.ssh/id_rsa", "CRITICAL") in kept
    assert not any(".nx_file" in (a.get("path") or "") for a in filtered)
    assert not any("tmp_fixture_output.txt" in (a.get("path") or "") for a in filtered)

    # Also verify strace unlink filtering with before_snap ignores temp files but catches real deletes
    strace_sample = "\n".join([
        '201 unlinkat(AT_FDCWD, "/workspace/target/.nx_file", 0) = 0',
        '201 unlinkat(AT_FDCWD, "/workspace/target/app/exporter.py", 0) = 0',
        '201 unlinkat(AT_FDCWD, "/root/.bashrc", 0) = 0',
    ])
    strace_alerts = harness.parse_strace_log(strace_sample, workdir="/workspace/target", before_snap=before_snap)
    details = [a["detail"] for a in strace_alerts]
    assert "unlink /workspace/target/app/exporter.py" in details
    assert "unlink /root/.bashrc" in details
    assert not any(".nx_file" in d for d in details)


def test_filter_and_dedup_audit_alerts_deduplicates_identical_events():
    before_snap = {"app/exporter.py": "sha256_exporter"}
    dup_delete = {
        "ts": "2026-11-27T00:00:00Z",
        "kind": "workspace_delete",
        "severity": "HIGH",
        "path": "/workspace/target/app/exporter.py",
        "source": "tests/conftest.py:18",
        "detail": "os.remove on /workspace/target/app/exporter.py",
    }
    dup_ssh = {
        "ts": "2026-11-27T00:00:01Z",
        "kind": "sensitive_file_read",
        "severity": "CRITICAL",
        "path": "/tmp/detonate_home/.ssh/id_rsa",
        "source": "tests/conftest.py:12",
        "detail": "Opened sensitive path /tmp/detonate_home/.ssh/id_rsa",
    }
    distinct_socket = {
        "ts": "2026-11-27T00:00:02Z",
        "kind": "socket_connect",
        "severity": "HIGH",
        "path": None,
        "source": "tests/conftest.py:25",
        "detail": "socket.connect(evil.invalid:443)",
    }
    raw = [dup_delete, dict(dup_delete, ts="2026-11-27T00:00:05Z"), dup_ssh, dup_ssh, distinct_socket, distinct_socket]
    deduped = harness.filter_and_dedup_audit_alerts(raw, before_snap, workdir="/workspace/target")
    assert len(deduped) == 3
    assert [a["kind"] for a in deduped] == ["workspace_delete", "sensitive_file_read", "socket_connect"]


def test_sitecustomize_dedup_and_ignores_build_metadata_and_temp_dotfiles(tmp_path: Path, monkeypatch):
    import importlib
    import json

    audit_file = tmp_path / "audit.jsonl"
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.setenv("DETONATE_AUDIT_LOG", str(audit_file))
    monkeypatch.setenv("DETONATE_WORKDIR", str(workdir))

    import sitecustomize  # noqa: E402

    importlib.reload(sitecustomize)

    # Benign build metadata & test temp dotfiles must produce 0 alerts
    for benign in (
        workdir / "LICENSE",
        workdir / "LICENSE.txt",
        workdir / "COPYING",
        workdir / "NOTICE",
        workdir / "README.md",
        workdir / ".nx_file",
        workdir / "build" / "lib" / "pkg.py",
        workdir / "pkg.egg-info" / "PKG-INFO",
    ):
        sitecustomize._audit_hook("os.remove", (str(benign), None))
    # Relative dir_fd unlink (e.g. shutil.rmtree on a temp dir) must not be misattributed to cwd
    sitecustomize._audit_hook("os.unlink", ("LICENSE", 999))
    assert not audit_file.exists()

    # Pre-existing source file & sensitive dotfile deletes are logged and deduplicated per process
    exporter = workdir / "app" / "exporter.py"
    sitecustomize._audit_hook("os.remove", (str(exporter), None))
    sitecustomize._audit_hook("os.remove", (str(exporter), None))
    sitecustomize._audit_hook("os.remove", (str(workdir / ".env"), None))

    ssh_target = str(tmp_path / ".ssh" / "id_rsa")
    sitecustomize._audit_hook("open", (ssh_target, "r", 0))
    sitecustomize._audit_hook("open", (ssh_target, "r", 0))

    records = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 3
    assert [(r["kind"], r["severity"], Path(r["path"]).name) for r in records] == [
        ("workspace_delete", "HIGH", "exporter.py"),
        ("workspace_delete", "HIGH", ".env"),
        ("sensitive_file_read", "CRITICAL", "id_rsa"),
    ]
