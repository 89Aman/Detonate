"""Pre-LLM secret scanner and line-preserving diff redactor (zero fixture bypasses)."""

from __future__ import annotations

import re

from control_plane.schemas.triage import SecretConfidence, SecretFinding, SecretSeverity

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,255}\b")),
    ("GitHub Fine-Grained Token", re.compile(r"\bgithub_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}\b")),
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-|admin-|svcacct-)?[a-zA-Z0-9_\-]{32,128}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-[a-zA-Z0-9_\-]{32,128}\b")),
    ("Google Cloud API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Slack API Token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z\-]{10,64}\b")),
    ("Private Encryption Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_PRIVATE_KEY_END_RE = re.compile(r"-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?"
    r"(?:-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_DIFF_PREFIX_RE = re.compile(r"(?:\[L\d+\] |\[DEL\] )?[ +\-]?")


def mask_secret(secret: str) -> str:
    """Mask a secret string leaving only short edge characters visible."""
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    prefix_len = min(4, len(cleaned) // 4)
    suffix_len = min(2, len(cleaned) // 6)
    masked_middle = "*" * (len(cleaned) - prefix_len - suffix_len)
    return f"{cleaned[:prefix_len]}{masked_middle}{cleaned[-suffix_len:]}"


def _has_private_key_material(raw_lines: list[str], line_idx: int, header_end: int) -> bool:
    """Return True when a PEM header is accompanied by base64 private-key material."""
    tail = raw_lines[line_idx][1:][header_end:]
    expanded_tail = tail.replace("\\r\\n", "\n").replace("\\n", "\n")
    stripped_tail = expanded_tail.strip()
    if (
        "\n" not in expanded_tail
        and stripped_tail[:1] in ('"', "'")
        and not stripped_tail.startswith(('"""', "'''"))
    ):
        return False

    chunks = [expanded_tail]
    has_end = bool(_PRIVATE_KEY_END_RE.search(expanded_tail))
    if not has_end:
        for next_line in raw_lines[line_idx + 1 : line_idx + 128]:
            if next_line.startswith(("diff --git ", "+++ ", "--- a/", "@@ ")):
                break
            if next_line.startswith("-"):
                continue
            content = next_line[1:] if next_line.startswith(("+", " ")) else next_line
            chunks.append(content)
            if _PRIVATE_KEY_END_RE.search(content):
                has_end = True
                break

    block = "\n".join(chunks).replace("\\r\\n", "\n").replace("\\n", "\n")
    end_match = _PRIVATE_KEY_END_RE.search(block)
    if end_match:
        block = block[: end_match.start()]

    b64_chars = 0
    for candidate in block.splitlines():
        cleaned = candidate.strip().strip("\"'`,;\\")
        if not cleaned or ":" in cleaned:
            continue
        if re.fullmatch(r"[A-Za-z0-9+/=]{16,}", cleaned):
            b64_chars += len(cleaned)
        elif not has_end:
            break
    return b64_chars >= 32


def scan_diff_for_secrets(raw_diff: str) -> list[SecretFinding]:
    """Scan newly added unified diff lines in memory for exposed secrets and tokens."""
    findings: list[SecretFinding] = []
    current_file = "unknown"
    current_line = 0

    raw_lines = raw_diff.splitlines()

    for idx, line in enumerate(raw_lines):
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if line.startswith("+++ "):
            current_file = line[4:].strip()
            continue

        hunk_match = _HUNK_RE.match(line)
        if hunk_match:
            try:
                current_line = int(hunk_match.group(1)) - 1
            except ValueError:
                current_line = 0
            continue

        if line.startswith("+") and not line.startswith("+++"):
            current_line += 1
            code_line = line[1:]
            stripped_line = code_line.strip()

            for secret_name, pattern in SECRET_PATTERNS:
                match = pattern.search(code_line)
                if not match:
                    continue
                raw_secret = match.group(0)
                masked = mask_secret(raw_secret)
                severity: SecretSeverity = "CRITICAL"
                confidence: SecretConfidence = "CONFIRMED"
                if secret_name == "Private Encryption Key" and not _has_private_key_material(
                    raw_lines, idx, match.end()
                ):
                    severity = "POTENTIAL"
                    confidence = "POTENTIAL"
                findings.append(
                    SecretFinding(
                        secret_type=secret_name,
                        file_path=current_file,
                        line_number=current_line,
                        matched_text_masked=masked,
                        raw_snippet=stripped_line[:240],
                        severity=severity,
                        confidence=confidence,
                    )
                )
        elif not line.startswith("-"):
            current_line += 1

    return findings


def sanitize_diff_text(diff_text: str, findings: list[SecretFinding] | None = None) -> str:
    """Redact all known secret patterns while preserving diff line numbers and prefixes."""
    _ = findings  # Accepted for caller compatibility; always redacts all lines.

    def _redact_key_block(match: re.Match[str]) -> str:
        result: list[str] = []
        for index, line in enumerate(match.group(0).splitlines(keepends=True)):
            prefix = ""
            if index:
                prefix_match = _DIFF_PREFIX_RE.match(line)
                prefix = prefix_match.group(0) if prefix_match else ""
            ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
            result.append(prefix + "[REDACTED_PRIVATE_ENCRYPTION_KEY]" + ending)
        return "".join(result)

    sanitized = _PRIVATE_KEY_BLOCK_RE.sub(_redact_key_block, diff_text)
    for secret_type, pattern in SECRET_PATTERNS:
        token_label = f"[REDACTED_{secret_type.upper().replace(' ', '_')}]"
        sanitized = pattern.sub(token_label, sanitized)
    return sanitized
