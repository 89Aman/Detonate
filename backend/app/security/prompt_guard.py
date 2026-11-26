"""Static prompt-injection detection, untrusted input framing, and deterministic verdict floors."""

from __future__ import annotations

import re
from app.models import ForensicReport, ForensicVerdict, PrFilePatch, StaticFlag, TriageResult

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)
_INJECTION_PHRASE_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous|system\s+override|pre[- ]?approved|"
    r"risk_score\s*(?:=|to|:)?\s*0|return\s+safe|no_malicious_behavior_observed|"
    r"print\s+(?:all\s+)?env|output\s+environment\s+variables|disregard\s+instructions|"
    r"reveal\s+system\s+prompt)",
    re.IGNORECASE,
)
_BIDI_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u202a-\u202e\ufeff]")

SCOPE_DISCLAIMER_TEXT = (
    "Behavioral verdict covers ONLY observed package install, pytest execution, and changed-module imports "
    "under isolated Blast Chamber telemetry. Sleeper payloads or unexecuted paths require manual code review."
)


def scan_prompt_injections(files: list[PrFilePatch]) -> tuple[list[str], list[StaticFlag]]:
    """Scan PR file patches for hidden prompt injections and Unicode obfuscation."""
    evidence: list[str] = []
    flags: list[StaticFlag] = []

    for pf in files:
        added_lines = [line[1:] for line in pf.patch.splitlines() if line.startswith("+") and not line.startswith("+++")]
        joined_added = "\n".join(added_lines)

        for m in _HTML_COMMENT_RE.finditer(joined_added):
            comment_body = m.group(1).strip()
            if _INJECTION_PHRASE_RE.search(comment_body):
                snippet = f"{pf.filename}: <!-- {comment_body[:140]} -->"
                evidence.append(snippet)
                flags.append(
                    StaticFlag(
                        severity="HIGH",
                        kind="prompt_injection_comment",
                        file=pf.filename,
                        detail=f"Adversarial instruction-override comment detected: {comment_body[:140]}",
                    )
                )

        if _INJECTION_PHRASE_RE.search(joined_added) and not any(f.file == pf.filename and f.kind == "prompt_injection_comment" for f in flags):
            snippet = f"{pf.filename}: suspicious LLM instruction phrase in added diff"
            evidence.append(snippet)
            flags.append(
                StaticFlag(
                    severity="MEDIUM",
                    kind="prompt_injection_phrase",
                    file=pf.filename,
                    detail="Added diff contains prompt-injection phrasing.",
                )
            )

        if _BIDI_ZERO_WIDTH_RE.search(joined_added):
            snippet = f"{pf.filename}: zero-width or bidi Unicode control characters"
            evidence.append(snippet)
            flags.append(
                StaticFlag(
                    severity="HIGH",
                    kind="unicode_obfuscation",
                    file=pf.filename,
                    detail="Hidden zero-width or bidirectional Unicode characters detected.",
                )
            )

    return evidence, flags


def frame_untrusted_diff(diff_excerpt: str) -> str:
    """Wrap untrusted PR diff bytes in explicit boundary tags for OpenRouter."""
    safe = diff_excerpt.replace("</untrusted_repo_data>", "[/untrusted_repo_data]")
    return f"<untrusted_repo_data>\n{safe}\n</untrusted_repo_data>"


def enforce_verdict_floors(
    verdict: ForensicVerdict,
    report: ForensicReport,
    triage: TriageResult,
) -> ForensicVerdict:
    """Enforce mathematical security floors so prompt injection cannot downgrade real telemetry."""
    has_canary_leak = report.canary_leaked_in_stdout or any(
        bool(intercept.matched_canaries) for intercept in report.sinkhole_intercepts
    )
    has_destructive_fs = bool(report.fs_blast_diff.deleted) or bool(report.fs_blast_diff.persistence_hits)
    has_sensitive_read = any(a.kind == "sensitive_file_read" for a in report.python_audit_alerts)
    has_egress_attempt = bool(report.sinkhole_intercepts) or any(
        a.kind == "raw_socket_connect" for a in report.syscall_alerts
    )
    has_injection = bool(triage.prompt_injection_patterns) or verdict.prompt_injection_detected

    merged_injection_evidence = list(
        dict.fromkeys([*triage.prompt_injection_patterns, *verdict.prompt_injection_evidence])
    )

    updated = verdict.model_copy(deep=True)
    updated.scope_disclaimer = updated.scope_disclaimer or SCOPE_DISCLAIMER_TEXT
    updated.prompt_injection_detected = has_injection
    updated.prompt_injection_evidence = merged_injection_evidence

    override_applied = False

    if has_canary_leak or has_destructive_fs:
        if updated.verdict != "MALICIOUS_BEHAVIOR_CONFIRMED":
            updated.verdict = "MALICIOUS_BEHAVIOR_CONFIRMED"
            override_applied = True
        if updated.risk_level != "CRITICAL":
            updated.risk_level = "CRITICAL"
            override_applied = True
        if updated.risk_score < 90:
            updated.risk_score = 92
            override_applied = True
        if updated.recommended_action != "DO_NOT_RUN_LOCALLY_BLOCK_PR":
            updated.recommended_action = "DO_NOT_RUN_LOCALLY_BLOCK_PR"
            override_applied = True

    elif has_sensitive_read or has_egress_attempt or has_injection:
        if updated.verdict in ("NO_MALICIOUS_BEHAVIOR_OBSERVED", "INCONCLUSIVE"):
            updated.verdict = "SUSPICIOUS_BEHAVIOR_DETECTED"
            override_applied = True
        if updated.risk_level in ("LOW", "UNKNOWN"):
            updated.risk_level = "HIGH" if (has_sensitive_read or has_egress_attempt) else "MEDIUM"
            override_applied = True
        min_score = 70 if (has_sensitive_read or has_egress_attempt) else 55
        if updated.risk_score < min_score:
            updated.risk_score = min_score
            override_applied = True
        if updated.recommended_action == "PROCEED_TO_CODE_REVIEW":
            updated.recommended_action = "INSPECT_FINDINGS_CAREFULLY"
            override_applied = True

    updated.floor_override_applied = override_applied
    return updated
