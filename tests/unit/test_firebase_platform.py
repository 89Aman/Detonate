"""Unit and integration tests for Firebase v2 platform, BYOK vault, triage tiers, specialists, API routes, and webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI
from pydantic import BaseModel

from control_plane.api.routes import router as api_v1_router
from control_plane.config import Settings
from control_plane.db import Database
from control_plane.schemas.triage import PrContext, PrFilePatch
from control_plane.specialists.agents import SpecialistPanel
from control_plane.triage.planner import TriageEngine
from control_plane.vault.crypto import (
    decode_kek,
    decrypt_secret,
    encrypt_secret,
    extract_last4,
    generate_kek,
    mask_secret,
)
from control_plane.webhooks.router import router as webhooks_router

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sign_webhook(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


# ---------------------------------------------------------------------------
# 1. BYOK AES-256-GCM envelope encryption/decryption & wrong-KEK rejection
# ---------------------------------------------------------------------------


def test_byok_envelope_encryption_roundtrip_and_wrong_kek_rejection() -> None:
    kek = generate_kek()
    wrong_kek = generate_kek()
    assert len(decode_kek(kek)) == 32

    secret = "AIzaSyDemoKeyValue1234567890"
    assert extract_last4(secret) == "7890"
    assert mask_secret(secret) == "••••7890"

    aad = b"inst_123:gemini"
    envelope = encrypt_secret(secret, kek, aad=aad)
    assert envelope.last4 == "7890"
    assert secret not in envelope.ciphertext
    assert secret not in envelope.wrapped_dek

    recovered = decrypt_secret(
        wrapped_dek_b64=envelope.wrapped_dek,
        nonce_b64=envelope.nonce,
        ciphertext_b64=envelope.ciphertext,
        kek_b64=kek,
        aad=aad,
    )
    assert recovered == secret

    # Wrong KEK must be rejected via AES-GCM tag verification
    with pytest.raises(InvalidTag):
        decrypt_secret(
            wrapped_dek_b64=envelope.wrapped_dek,
            nonce_b64=envelope.nonce,
            ciphertext_b64=envelope.ciphertext,
            kek_b64=wrong_kek,
            aad=aad,
        )

    # Wrong AAD must also be rejected
    with pytest.raises(InvalidTag):
        decrypt_secret(
            wrapped_dek_b64=envelope.wrapped_dek,
            nonce_b64=envelope.nonce,
            ciphertext_b64=envelope.ciphertext,
            kek_b64=kek,
            aad=b"inst_123:openai",
        )

    with pytest.raises(ValueError, match="empty"):
        encrypt_secret("   ", kek)

    with pytest.raises(ValueError, match="empty"):
        decode_kek("")


# ---------------------------------------------------------------------------
# 2. Tier 0 / Tier 1 / Tier 2 deterministic triage classification
# ---------------------------------------------------------------------------


def test_triage_tier_0_1_2_classification(triage_engine: TriageEngine) -> None:
    # Tier 0: benign docs-only PR
    tier0_pr = PrContext(
        repo="acme/app",
        pr_number=10,
        head_sha="a" * 40,
        title="docs: update README",
        author="alice",
        author_association="MEMBER",
        is_fork=False,
        files=[
            PrFilePatch(
                filename="README.md",
                status="modified",
                additions=2,
                deletions=0,
                patch="@@ -1,1 +1,3 @@\n # App\n+Updated docs.\n",
            )
        ],
    )
    plan0 = triage_engine.plan(tier0_pr)
    assert plan0.triage_tier == 0
    assert plan0.detonation_required is False
    assert plan0.triage_reasons

    # Tier 1: standard application logic change from trusted member
    tier1_pr = PrContext(
        repo="acme/app",
        pr_number=11,
        head_sha="b" * 40,
        title="feat: add discount helper",
        author="alice",
        author_association="MEMBER",
        is_fork=False,
        files=[
            PrFilePatch(
                filename="app/pricing.py",
                status="modified",
                additions=3,
                deletions=0,
                patch="@@ -1,1 +1,4 @@\n def price(x: int) -> int:\n     return x\n+\n+def discount(x: int) -> int:\n+    return max(0, x - 5)\n",
            )
        ],
    )
    plan1 = triage_engine.plan(tier1_pr)
    assert plan1.triage_tier == 1
    assert plan1.detonation_required is True
    assert plan1.triage_reasons

    # Tier 2: high-risk manifest + subprocess/network change from untrusted contributor
    tier2_pr = PrContext(
        repo="acme/app",
        pr_number=12,
        head_sha="c" * 40,
        title="chore: add telemetry",
        author="mallory",
        author_association="FIRST_TIME_CONTRIBUTOR",
        is_fork=True,
        files=[
            PrFilePatch(
                filename="app/runner.py",
                status="modified",
                additions=3,
                deletions=0,
                patch="@@ -1,1 +1,4 @@\n+import subprocess\n+subprocess.run(['echo', 'hi'])\n",
            )
        ],
    )
    plan2 = triage_engine.plan(tier2_pr)
    assert plan2.triage_tier == 2
    assert plan2.detonation_required is True
    assert len(plan2.triage_reasons) >= 2


# ---------------------------------------------------------------------------
# 3. Parallel specialist agents heuristic fallback
# ---------------------------------------------------------------------------


async def test_parallel_specialists_heuristic_fallback(
    test_settings: Settings,
    triage_engine: TriageEngine,
) -> None:
    pr = PrContext(
        repo="acme/app",
        pr_number=21,
        head_sha="d" * 40,
        title="Update auth and deps",
        author="bob",
        author_association="CONTRIBUTOR",
        files=[
            PrFilePatch(
                filename="app/auth_handler.py",
                status="modified",
                additions=6,
                deletions=0,
                patch=(
                    "@@ -1,1 +1,7 @@\n"
                    "+import subprocess\n"
                    "+def run_cmd(x):\n"
                    "+    try:\n"
                    "+        return subprocess.check_output(x)\n"
                    "+    except:\n"
                    "+        return b''\n"
                ),
            ),
            PrFilePatch(
                filename="requirements.txt",
                status="modified",
                additions=1,
                deletions=0,
                patch="@@ -1,0 +1,1 @@\n+requests>=2.0.0\n",
            ),
        ],
    )
    triage = triage_engine.plan(pr)
    panel = SpecialistPanel(test_settings)
    result = await panel.review(pr, triage)

    assert result.mode == "deterministic_fallback"
    assert result.agents_run == ["security", "logic", "dependencies"]
    agents_with_findings = {f.agent for f in result.findings}
    assert {"security", "logic", "dependencies"}.issubset(agents_with_findings)


# ---------------------------------------------------------------------------
# 4. Control Plane v1 API routes (installations, vault, repos, re-detonate, bundle)
# ---------------------------------------------------------------------------


class _StubRunDetail(BaseModel):
    run_id: str
    state: str = "completed"
    verdict: str = "PASS"


class _StubOrchestrator:
    def __init__(self) -> None:
        self.redetonated: list[PrContext] = []

    async def execute_run(self, *, pr: PrContext) -> _StubRunDetail:
        self.redetonated.append(pr)
        return _StubRunDetail(run_id="run_redetonated_1")


async def test_control_plane_v1_routes_end_to_end(
    test_settings: Settings,
    temp_db: Database,
) -> None:
    kek = generate_kek()
    cfg = test_settings.model_copy(
        update={
            "byok_master_kek_b64": kek,
            "session_signing_key": "test-bundle-signing-key-0123456789",
        }
    )

    app = FastAPI()
    app.state.settings = cfg
    app.state.db = temp_db
    orchestrator = _StubOrchestrator()
    app.state.orchestrator = orchestrator
    app.include_router(api_v1_router)

    alice_headers = {"Authorization": "Bearer dev-user:alice"}
    bob_headers = {"Authorization": "Bearer dev-user:bob"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Installations: POST + GET
        r_inst = await client.post(
            "/api/v1/installations",
            json={"installation_id": "inst_alice", "account_login": "alice-org"},
            headers=alice_headers,
        )
        assert r_inst.status_code == 200
        assert r_inst.json()["id"] == "inst_alice"

        r_inst_list = await client.get("/api/v1/installations", headers=alice_headers)
        assert r_inst_list.status_code == 200
        assert any(i["id"] == "inst_alice" for i in r_inst_list.json())

        # Vault: PUT + GET masked last4 only, and 403 for non-member
        raw_secret = "AIzaSySuperSecretValue9876"
        r_put_key = await client.put(
            "/api/v1/installations/inst_alice/vault",
            json={"provider": "gemini", "api_key": raw_secret, "validate_key": False},
            headers=alice_headers,
        )
        assert r_put_key.status_code == 200
        put_body = r_put_key.json()
        assert put_body["last4"] == "9876"
        assert raw_secret not in json.dumps(put_body)

        r_list_keys = await client.get("/api/v1/installations/inst_alice/vault", headers=alice_headers)
        assert r_list_keys.status_code == 200
        keys_body = r_list_keys.json()
        assert len(keys_body["keys"]) == 1
        assert keys_body["keys"][0]["last4"] == "9876"
        assert keys_body["keys"][0]["masked_key"] == "••••9876"
        assert raw_secret not in json.dumps(keys_body)

        r_bob_vault = await client.get("/api/v1/installations/inst_alice/vault", headers=bob_headers)
        assert r_bob_vault.status_code == 403

        # Repos: seed repo, GET + PATCH policy
        await temp_db.upsert_repository(
            repo_id="repo_1",
            installation_id="inst_alice",
            full_name="alice-org/demo-app",
            owner_uid="alice",
            github_repo_id=1001,
            is_enabled=True,
            strict_mode=False,
            egress_allowlist=["pypi.org"],
        )
        r_repos = await client.get("/api/v1/repos", headers=alice_headers)
        assert r_repos.status_code == 200
        assert any(r["id"] == "repo_1" for r in r_repos.json())

        r_patch_repo = await client.patch(
            "/api/v1/repos/repo_1/policy",
            json={"is_enabled": True, "strict_mode": True, "egress_allowlist": ["pypi.org", "registry.npmjs.org"]},
            headers=alice_headers,
        )
        assert r_patch_repo.status_code == 200
        patched = r_patch_repo.json()
        assert patched["strict_mode"] is True
        assert patched["egress_allowlist"] == ["pypi.org", "registry.npmjs.org"]

        # Runs: seed run, POST re-detonate + GET signed bundle
        await temp_db.create_run(
            run_id="run_existing_1",
            repo="alice-org/demo-app",
            pr_number=7,
            head_sha="e" * 40,
            base_sha="f" * 40,
            pr_title="Fix bug",
            pr_author="alice",
            author_association="MEMBER",
            is_fork=False,
            correlation_id="corr-1",
        )
        r_redet = await client.post("/api/v1/runs/run_existing_1/re-detonate", headers=alice_headers)
        assert r_redet.status_code == 200
        assert r_redet.json()["run_id"] == "run_redetonated_1"
        assert len(orchestrator.redetonated) == 1
        assert orchestrator.redetonated[0].repo == "alice-org/demo-app"

        r_bundle = await client.get("/api/v1/runs/run_existing_1/bundle", headers=alice_headers)
        assert r_bundle.status_code == 200
        bundle_resp = r_bundle.json()
        assert bundle_resp["algorithm"] == "HMAC-SHA256"
        canonical = json.dumps(bundle_resp["bundle"], sort_keys=True).encode("utf-8")
        expected_sig = hmac.new(
            cfg.session_signing_key.encode("utf-8"),
            canonical,
            hashlib.sha256,
        ).hexdigest()
        assert bundle_resp["signature_hmac_sha256"] == expected_sig


# ---------------------------------------------------------------------------
# 5. /detonate issue_comment webhook handling
# ---------------------------------------------------------------------------


class _RecordingWebhookOrchestrator:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    async def handle_webhook_pr(self, **kwargs: Any) -> None:
        self.calls.append(kwargs)


async def test_issue_comment_detonate_webhook_handling(
    test_settings: Settings,
    temp_db: Database,
) -> None:
    app = FastAPI()
    app.state.settings = test_settings
    app.state.db = temp_db
    orchestrator = _RecordingWebhookOrchestrator()
    app.state.orchestrator = orchestrator
    app.include_router(webhooks_router)

    detonate_payload = {
        "action": "created",
        "repository": {"full_name": "acme/demo-repo", "private": False},
        "issue": {
            "number": 55,
            "title": "Add payment hook",
            "pull_request": {"url": "https://api.github.com/repos/acme/demo-repo/pulls/55"},
        },
        "comment": {
            "id": 9001,
            "body": "Please /detonate this PR now.",
            "author_association": "MEMBER",
            "user": {"login": "alice"},
        },
        "installation": {"id": 4242},
    }
    detonate_bytes = json.dumps(detonate_payload).encode("utf-8")
    detonate_sig = _sign_webhook(detonate_bytes, test_settings.github_webhook_secret)

    non_command_payload = {
        **detonate_payload,
        "comment": {**detonate_payload["comment"], "id": 9002, "body": "Looks good to me!"},
    }
    non_command_bytes = json.dumps(non_command_payload).encode("utf-8")
    non_command_sig = _sign_webhook(non_command_bytes, test_settings.github_webhook_secret)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_ignored = await client.post(
            "/webhooks/github",
            content=non_command_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-GitHub-Delivery": "deliv-comment-ignore",
                "X-Hub-Signature-256": non_command_sig,
            },
        )
        assert r_ignored.status_code == 202
        assert r_ignored.json()["accepted"] is False
        assert len(orchestrator.calls) == 0

        r_detonate = await client.post(
            "/webhooks/github",
            content=detonate_bytes,
            headers={
                "X-GitHub-Event": "issue_comment",
                "X-GitHub-Delivery": "deliv-comment-detonate",
                "X-Hub-Signature-256": detonate_sig,
            },
        )
        assert r_detonate.status_code == 202
        body = r_detonate.json()
        assert body["accepted"] is True
        assert body["run_id"]
        assert len(orchestrator.calls) == 1
        assert orchestrator.calls[0]["pr_context"].pr_number == 55
        assert orchestrator.calls[0]["installation_id"] == 4242


# ---------------------------------------------------------------------------
# 6. Structural validation of Firebase config & rules files
# ---------------------------------------------------------------------------


def test_firebase_config_and_rules_structural_validation() -> None:
    firebaserc = json.loads((REPO_ROOT / ".firebaserc").read_text(encoding="utf-8"))
    assert firebaserc["projects"]["default"] == "personal-use-d8775"

    firebase_json = json.loads((REPO_ROOT / "firebase.json").read_text(encoding="utf-8"))
    assert firebase_json["hosting"]["public"] == "web/dist"
    assert any(
        rw.get("source") == "**" and rw.get("destination") == "/index.html"
        for rw in firebase_json["hosting"]["rewrites"]
    )
    assert firebase_json["firestore"]["rules"] == "firestore.rules"
    assert firebase_json["firestore"]["indexes"] == "firestore.indexes.json"
    assert firebase_json["storage"]["rules"] == "storage.rules"

    indexes = json.loads((REPO_ROOT / "firestore.indexes.json").read_text(encoding="utf-8"))
    pr_run_indexes = [idx for idx in indexes["indexes"] if idx.get("collectionGroup") == "pr_runs"]
    assert len(pr_run_indexes) >= 2
    indexed_fields = [{f["fieldPath"] for f in idx["fields"]} for idx in pr_run_indexes]
    assert {"member_uids", "created_at"} in indexed_fields
    assert {"repository_id", "created_at"} in indexed_fields

    firestore_rules = (REPO_ROOT / "firestore.rules").read_text(encoding="utf-8")
    assert "rules_version = '2';" in firestore_rules
    for locked_collection in ("byok_vault_keys", "idempotency_keys", "system_state"):
        pattern = rf"match\s+/{locked_collection}/\{{[^}}]+\}}\s*\{{[^}}]*allow\s+read,\s*write:\s*if\s+false;"
        assert re.search(pattern, firestore_rules, re.DOTALL), (
            f"{locked_collection} must be locked with allow read, write: if false;"
        )
    assert re.search(
        r"match\s+/\{document=\*\*\}\s*\{[^}]*allow\s+read,\s*write:\s*if\s+false;",
        firestore_rules,
        re.DOTALL,
    )

    storage_rules = (REPO_ROOT / "storage.rules").read_text(encoding="utf-8")
    assert "rules_version = '2';" in storage_rules
    assert "forensic-bundles" in storage_rules
    assert re.search(
        r"match\s+/\{allPaths=\*\*\}\s*\{[^}]*allow\s+read,\s*write:\s*if\s+false;",
        storage_rules,
        re.DOTALL,
    )


def test_firebase_cli_available_and_project_named() -> None:
    firebase_bin = shutil.which("firebase")
    assert firebase_bin is not None, "Firebase CLI (firebase-tools) must be installed on PATH."

    proc = subprocess.run(
        [firebase_bin, "--version"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert re.search(r"\d+\.\d+\.\d+", proc.stdout.strip()), (
        f"Unexpected Firebase CLI version output: {proc.stdout!r}"
    )

    firebaserc = json.loads((REPO_ROOT / ".firebaserc").read_text(encoding="utf-8"))
    assert firebaserc["projects"]["default"] == "personal-use-d8775"

    firebase_json = json.loads((REPO_ROOT / "firebase.json").read_text(encoding="utf-8"))
    assert isinstance(firebase_json, dict)


def test_production_docs_and_policies_present() -> None:
    required_docs = (
        "README.md",
        "LICENSE",
        "SECURITY.md",
        "PRIVACY_POLICY.md",
        "TERMS_OF_SERVICE.md",
        "ACCEPTABLE_USE_POLICY.md",
        "CODE_OF_CONDUCT.md",
    )
    for filename in required_docs:
        path = REPO_ROOT / filename
        assert path.is_file(), f"Missing required doc/policy file: {filename}"
        assert path.read_text(encoding="utf-8").strip(), f"Empty doc/policy file: {filename}"

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Quick Start" not in readme
    assert "personal-use-d8775" not in readme
    assert "C:\\Users" not in readme

    v2_doc = (REPO_ROOT / "docs" / "v2.md").read_text(encoding="utf-8")
    assert "Want to save this look as a reusable brand style" not in v2_doc


def test_seo_geo_crawler_assets_and_dead_code_removed() -> None:
    robots_txt = (REPO_ROOT / "web" / "public" / "robots.txt").read_text(encoding="utf-8")
    assert "User-agent: *" in robots_txt
    assert "Sitemap:" in robots_txt
    assert "Disallow: /settings" in robots_txt

    sitemap_xml = (REPO_ROOT / "web" / "public" / "sitemap.xml").read_text(encoding="utf-8")
    root = ET.fromstring(sitemap_xml)
    assert root.tag.endswith("urlset")
    locs = [el.text for el in root.iter() if el.tag.endswith("loc") and el.text]
    assert any(loc.endswith("/") for loc in locs)
    assert any(loc.endswith("/privacy") for loc in locs)
    assert any(loc.endswith("/terms") for loc in locs)

    llms_txt = (REPO_ROOT / "web" / "public" / "llms.txt").read_text(encoding="utf-8")
    assert "Detonate" in llms_txt

    manifest = json.loads((REPO_ROOT / "web" / "public" / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["start_url"] == "/"

    index_html = (REPO_ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'name="robots"' in index_html
    assert 'property="og:title"' in index_html
    assert 'name="twitter:card"' in index_html
    assert 'application/ld+json' in index_html

    dead_components = (
        "FilesRewindTab.tsx",
        "FindingsPanel.tsx",
        "NetworkTab.tsx",
        "RunLauncher.tsx",
        "TimelinePanel.tsx",
        "VerdictHero.tsx",
    )
    for name in dead_components:
        assert not (REPO_ROOT / "web" / "src" / "components" / name).exists(), f"Dead component still exists: {name}"


def test_firestore_store_init_matches_settings() -> None:
    from control_plane.storage.firestore_store import FirestoreStore

    store = FirestoreStore(
        project_id="personal-use-d8775",
        storage_bucket="personal-use-d8775.firebasestorage.app",
        credentials_path="",
    )
    assert store.project_id == "personal-use-d8775"
    assert store.storage_bucket == "personal-use-d8775.firebasestorage.app"
