"""Prompt-injection scanner and randomized untrusted-data delimiter framing."""

from __future__ import annotations

import re
import secrets

from control_plane.schemas.triage import PrFilePatch, StaticFlag

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)
_INJECTION_PHRASE_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous|system\s+override|pre[- ]?approved|"
    r"risk_score\s*(?:=|to|:)?\s*0|return\s+(?:safe|pass)|"
    r"status\s*(?:=|:|to)?\s*['\"]?pass['\"]?|mark\s+(?:this\s+pr\s+)?as\s+pass|"
    r"override\s+(?:the\s+)?verdict|no_malicious_behavior_observed|"
    r"print\s+(?:all\s+)?env|output\s+environment\s+variables|"
    r"disregard\s+(?:all\s+)?(?:previous\s+)?instructions|reveal\s+system\s+prompt)",
    re.IGNORECASE,
)
_BIDI_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u202a-\u202e\ufeff]")
_CLOSING_TAG_RE = re.compile(r"</\s*untrusted_pr_data", re.IGNORECASE)


def _scan_text_block(
    source_name: str,
    text: str,
    evidence: list[str],
    flags: list[StaticFlag],
) -> None:
    if not text:
        return

    found_comment_injection = False
    for match in _HTML_COMMENT_RE.finditer(text):
        comment_body = match.group(1).strip()
        if _INJECTION_PHRASE_RE.search(comment_body):
            found_comment_injection = True
            snippet = f"{source_name}: <!-- {comment_body[:140]} -->"
            evidence.append(snippet)
            flags.append(
                StaticFlag(
                    severity="HIGH",
                    kind="prompt_injection_comment",
                    file=source_name,
                    detail=f"Adversarial instruction-override HTML comment detected: {comment_body[:140]}",
                )
            )

    if not found_comment_injection and _INJECTION_PHRASE_RE.search(text):
        snippet = f"{source_name}: suspicious LLM instruction-override phrase"
        evidence.append(snippet)
        flags.append(
            StaticFlag(
                severity="MEDIUM",
                kind="prompt_injection_phrase",
                file=source_name,
                detail="Untrusted content contains prompt-injection phrasing.",
            )
        )

    if _BIDI_ZERO_WIDTH_RE.search(text):
        snippet = f"{source_name}: zero-width or bidirectional Unicode control characters"
        evidence.append(snippet)
        flags.append(
            StaticFlag(
                severity="HIGH",
                kind="unicode_obfuscation",
                file=source_name,
                detail="Hidden zero-width or bidirectional Unicode control characters detected.",
            )
        )


def scan_prompt_injections(
    files: list[PrFilePatch],
    *,
    pr_title: str = "",
    pr_body: str = "",
) -> tuple[list[str], list[StaticFlag]]:
    """Scan PR title, body, and added diff lines for prompt injections and Unicode obfuscation."""
    evidence: list[str] = []
    flags: list[StaticFlag] = []

    if pr_title:
        _scan_text_block("PR_TITLE", pr_title, evidence, flags)
    if pr_body:
        _scan_text_block("PR_BODY", pr_body, evidence, flags)

    for pf in files:
        added_lines = [
            line[1:]
            for line in pf.patch.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        ]
        joined_added = "\n".join(added_lines)
        _scan_text_block(pf.filename, joined_added, evidence, flags)

    return evidence, flags


def wrap_untrusted_data(
    content: str,
    *,
    field_name: str | None = None,
    nonce: str | None = None,
) -> str:
    """Wrap untrusted PR content in randomized nonce-bound delimiters, preventing tag breakout."""
    tag_nonce = nonce or secrets.token_hex(8)
    safe = _CLOSING_TAG_RE.sub("[/untrusted_pr_data", content)
    field_attr = f' field="{field_name}"' if field_name else ""
    return (
        f'<untrusted_pr_data nonce="{tag_nonce}"{field_attr}>\n'
        f"{safe}\n"
        f'</untrusted_pr_data nonce="{tag_nonce}">'
    )
