"""Markdown-safe PR comment and Check Run renderer for DetonatePilot."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from control_plane.schemas.telemetry import DetonationTelemetry
from control_plane.schemas.verdict import (
    DEFAULT_SCOPE_DISCLAIMER,
    ForensicFinding,
    ForensicVerdict,
    PolicyDecision,
)

REPORT_MARKER = "<!-- detonate-pilot-report:v1 -->"

_BIDI_AND_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_MARKDOWN_LINK_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^)]*)\)")
_DANGEROUS_SCHEME_RE = re.compile(r"^\s*(javascript|data|vbscript)\s*:", re.IGNORECASE)
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_./+\-@ ]+$")

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

_SOURCE_RANK: dict[str, int] = {
    "CORRELATED": 0,
    "RUNTIME": 1,
    "STATIC": 2,
}

_VERDICT_LABEL: dict[str, str] = {
    "BLOCK": "BLOCK (Merge Denied)",
    "WARN": "WARN (Manual Review Required)",
    "PASS": "PASS (No Blocking Signals)",
}


def sanitize_markdown(text: str | None, *, max_length: int = 1000) -> str:
    """Sanitize untrusted text so PR content cannot inject HTML, scripts, or unsafe links."""
    if not text:
        return ""

    cleaned = _BIDI_AND_ZERO_WIDTH_RE.sub("", str(text))

    # Neutralize Markdown links/images that could spoof links or use unsafe URI schemes.
    def _replace_link(match: re.Match[str]) -> str:
        is_image = bool(match.group(1))
        label = match.group(2).strip()
        target = match.group(3).strip()
        if is_image or _DANGEROUS_SCHEME_RE.match(target):
            return label or "[blocked-link]"
        # Neutralize arbitrary untrusted URLs inside findings/PR strings to prevent phishing links.
        return f"{label} ({target})" if label else target

    cleaned = _MARKDOWN_LINK_RE.sub(_replace_link, cleaned)

    # Strip raw HTML tags and escape remaining angle brackets.
    cleaned = _HTML_TAG_RE.sub("", cleaned)
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")

    # Prevent code-fence breakout.
    cleaned = cleaned.replace("```", "` ` `")

    cleaned = cleaned.strip()
    if max_length > 0 and len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 3].rstrip() + "..."
    return cleaned


def sanitize_cell(text: str | None, *, max_length: int = 320) -> str:
    """Sanitize untrusted text for safe single-line Markdown table cells."""
    cleaned = sanitize_markdown(text, max_length=max_length)
    cleaned = " ".join(cleaned.split())
    return cleaned.replace("|", "&#124;")


def _format_location(
    finding: ForensicFinding,
    *,
    repo: str = "",
    head_sha: str = "",
) -> str:
    if not finding.file_path:
        return "`runtime-telemetry`"

    raw_path = finding.file_path.strip().lstrip("/")
    safe_display = sanitize_cell(raw_path, max_length=160)
    line_suffix = f":{finding.line}" if finding.line is not None and finding.line >= 1 else ""
    label = f"`{safe_display}{line_suffix}`"

    if (
        repo
        and head_sha
        and _REPO_NAME_RE.fullmatch(repo)
        and _SHA_RE.fullmatch(head_sha)
        and _SAFE_PATH_RE.fullmatch(raw_path)
        and ".." not in raw_path.split("/")
    ):
        encoded_path = quote(raw_path, safe="/")
        anchor = f"#L{finding.line}" if finding.line is not None and finding.line >= 1 else ""
        return f"[{label}](https://github.com/{repo}/blob/{head_sha}/{encoded_path}{anchor})"

    return label


def _sort_findings(findings: list[ForensicFinding]) -> list[ForensicFinding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_RANK.get(f.severity, 99),
            _SOURCE_RANK.get(f.source, 99),
            f.file_path or "",
            f.line or 0,
            f.title.lower(),
        ),
    )


def render_pr_comment(
    verdict: ForensicVerdict,
    *,
    telemetry: DetonationTelemetry | None = None,
    policy: PolicyDecision | None = None,
    repo: str = "",
    pr_number: int | None = None,
    head_sha: str = "",
    run_id: str | None = None,
    inspector_url: str | None = None,
) -> str:
    """Render a deterministic, Markdown-safe PR comment starting with REPORT_MARKER."""
    is_locked = bool(verdict.policy_locked or (policy is not None and policy.immutable_block))
    verdict_display = _VERDICT_LABEL.get(verdict.status, verdict.status)
    sha_short = sanitize_cell(head_sha[:7] if head_sha else "HEAD", max_length=12)

    meta_parts = [
        f"**Verdict:** `{verdict_display}`",
        f"**Risk Score:** `{verdict.risk_score}/100`",
        f"**Commit:** `{sha_short}`",
        f"**Synthesizer:** `{verdict.synthesizer_mode}`",
    ]
    if run_id:
        meta_parts.append(f"**Run ID:** `{sanitize_cell(run_id, max_length=64)}`")
    if pr_number is not None:
        meta_parts.append(f"**PR:** `#{pr_number}`")

    lines: list[str] = [
        REPORT_MARKER,
        "## DetonatePilot Forensic Verification Report",
        "",
        " | ".join(meta_parts),
        "",
    ]

    # Policy Gate lock banner
    if is_locked:
        triggered = ", ".join(f"`{sanitize_cell(r, max_length=80)}`" for r in (policy.triggered_rules if policy else []))
        lock_note = (
            "> **Policy Gate: LOCKED (Immutable BLOCK)** — Deterministic security controls triggered a "
            "mandatory `BLOCK` verdict. LLM output cannot downgrade this decision."
        )
        if triggered:
            lock_note += f"\n> **Triggered Rules:** {triggered}"
        if verdict.policy_override_applied:
            lock_note += "\n> **Policy Override Applied:** Synthesizer output was overridden by the deterministic Policy Gate."
        lines.extend([lock_note, ""])
    elif policy is not None and policy.triggered_rules:
        triggered = ", ".join(f"`{sanitize_cell(r, max_length=80)}`" for r in policy.triggered_rules)
        lines.extend(
            [
                f"> **Policy Gate:** `{policy.status}` (Floor Risk Score: `{policy.floor_risk_score}/100`) — Rules: {triggered}",
                "",
            ]
        )
    else:
        lines.extend(["> **Policy Gate:** `UNLOCKED` (No deterministic block triggers)", ""])

    # Executive Summary
    summary_text = sanitize_markdown(verdict.summary, max_length=1200) or "Forensic verification completed."
    lines.extend(["### Executive Summary", "", summary_text, ""])

    # Findings Table
    sorted_findings = _sort_findings(list(verdict.findings))
    lines.append("### Forensic Findings")
    lines.append("")
    if sorted_findings:
        lines.extend(
            [
                "| Provenance | Severity | Category | Location | Finding & Evidence |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in sorted_findings:
            prov_tag = f"`[{finding.source}]`"
            sev_tag = f"`{finding.severity}`"
            cat = sanitize_cell(finding.category, max_length=60)
            loc = _format_location(finding, repo=repo, head_sha=head_sha)
            title = sanitize_cell(finding.title, max_length=140)
            evidence = sanitize_cell(finding.evidence, max_length=260)
            detail = f"**{title}** — {evidence}" if evidence else f"**{title}**"
            if finding.remediation:
                remediation = sanitize_cell(finding.remediation, max_length=180)
                detail += f" *(Fix: {remediation})*"
            lines.append(f"| {prov_tag} | {sev_tag} | {cat} | {loc} | {detail} |")
        lines.append("")
    else:
        lines.extend(["No security, bug, or runtime findings were reported within the reviewed scope.", ""])

    # Detonation Telemetry Summary
    lines.append("### Detonation Telemetry")
    lines.append("")
    if telemetry is not None:
        canary_count = len(telemetry.canary_events)
        sinkhole_total = len(telemetry.sinkhole_requests)
        sinkhole_unapproved = sum(1 for req in telemetry.sinkhole_requests if not req.approved)
        fs_total = len(telemetry.fs_diff)
        fs_forbidden = sum(1 for entry in telemetry.fs_diff if entry.forbidden or entry.persistence_hit)
        tests = telemetry.test_summary
        test_summary_str = f"{tests.passed} passed, {tests.failed} failed, {tests.errors} errors, {tests.skipped} skipped"

        lines.extend(
            [
                "| Metric | Value |",
                "| :--- | :--- |",
                f"| Execution Backend | `{sanitize_cell(telemetry.backend, max_length=40)}` |",
                f"| Exit Code / Timed Out | `{telemetry.exit_code}` / `{telemetry.timed_out}` |",
                f"| Detonation Duration | `{telemetry.duration_ms:.1f} ms` |",
                f"| CoW Rewind Duration | `{telemetry.rewind_ms:.1f} ms` (Verified: `{telemetry.rewind_verified}`) |",
                f"| Isolation Verified | `{telemetry.gateway_isolation_verified}` |",
                f"| Honey-Canary Events | `{canary_count}` |",
                f"| Sinkhole Intercepts | `{sinkhole_total}` (`{sinkhole_unapproved}` unapproved) |",
                f"| Filesystem Mutations | `{fs_total}` (`{fs_forbidden}` forbidden/persistence) |",
                f"| Sandbox Tests | `{test_summary_str}` |",
                "",
            ]
        )
    else:
        lines.extend(["Dynamic detonation was skipped for this pull request (static triage only).", ""])

    if inspector_url and not _DANGEROUS_SCHEME_RE.match(inspector_url.strip()):
        clean_url = inspector_url.strip()
        if clean_url.startswith(("https://", "http://")):
            lines.extend([f"[Open Full Forensic Inspector Report]({clean_url})", ""])

    disclaimer = sanitize_markdown(verdict.scope_disclaimer or DEFAULT_SCOPE_DISCLAIMER, max_length=600)
    lines.extend(["---", f"*{disclaimer}*", ""])

    return "\n".join(lines)


def build_check_annotations(
    verdict: ForensicVerdict,
    *,
    max_annotations: int = 50,
) -> list[dict[str, Any]]:
    """Convert ForensicFindings with file/line citations into GitHub Check Run annotations."""
    annotations: list[dict[str, Any]] = []
    level_map = {
        "CRITICAL": "failure",
        "HIGH": "failure",
        "MEDIUM": "warning",
        "LOW": "notice",
    }

    for finding in _sort_findings(list(verdict.findings)):
        if len(annotations) >= max_annotations:
            break
        if not finding.file_path:
            continue
        line = finding.line if finding.line is not None and finding.line >= 1 else 1
        message = sanitize_markdown(finding.evidence, max_length=500)
        if finding.remediation:
            remediation = sanitize_markdown(finding.remediation, max_length=300)
            message = f"{message}\n\nRemediation: {remediation}" if message else f"Remediation: {remediation}"

        annotations.append(
            {
                "path": finding.file_path.lstrip("/"),
                "start_line": line,
                "end_line": line,
                "annotation_level": level_map.get(finding.severity, "warning"),
                "title": sanitize_cell(f"[{finding.source}] {finding.title}", max_length=200),
                "message": message or sanitize_cell(finding.title, max_length=200),
            }
        )
    return annotations


def render_check_run_output(
    verdict: ForensicVerdict,
    *,
    telemetry: DetonationTelemetry | None = None,
    policy: PolicyDecision | None = None,
    repo: str = "",
    pr_number: int | None = None,
    head_sha: str = "",
    run_id: str | None = None,
) -> dict[str, Any]:
    """Build the GitHub Check Run `output` payload with title, summary, and annotations."""
    lock_suffix = " [POLICY LOCKED]" if verdict.policy_locked else ""
    title = sanitize_cell(
        f"Verdict: {verdict.status}{lock_suffix} (Risk {verdict.risk_score}/100) — {len(verdict.findings)} finding(s)",
        max_length=250,
    )
    summary = render_pr_comment(
        verdict,
        telemetry=telemetry,
        policy=policy,
        repo=repo,
        pr_number=pr_number,
        head_sha=head_sha,
        run_id=run_id,
    )
    return {
        "title": title,
        "summary": summary[:60000],
        "annotations": build_check_annotations(verdict, max_annotations=50),
    }
