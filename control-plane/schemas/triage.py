"""Stage 1 Triage Pydantic v2 schemas."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

PrSizeTier = Literal["XS", "S", "M", "L", "XL"]
StaticFlagSeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SecretSeverity = Literal["CRITICAL", "POTENTIAL"]
SecretConfidence = Literal["CONFIRMED", "POTENTIAL"]


class PrFilePatch(BaseModel):
    """Single changed file inside a Pull Request."""

    model_config = ConfigDict(extra="forbid")

    filename: str
    status: str = "modified"
    additions: int = Field(default=0, ge=0)
    deletions: int = Field(default=0, ge=0)
    patch: str = ""


class PrContext(BaseModel):
    """Normalized Pull Request input for Stage 1 Triage."""

    model_config = ConfigDict(extra="forbid")

    repo: str
    pr_number: int = Field(ge=1)
    head_sha: str
    base_sha: str = ""
    title: str = ""
    body: str = ""
    author: str = ""
    author_association: str = "NONE"
    is_fork: bool = False
    is_private: bool = False
    files: list[PrFilePatch] = Field(default_factory=list)
    raw_diff: str = ""


class StaticFlag(BaseModel):
    """Deterministic static risk or prompt-injection indicator."""

    model_config = ConfigDict(extra="forbid")

    severity: StaticFlagSeverity
    kind: str
    file: str
    line: int | None = None
    detail: str


class SecretFinding(BaseModel):
    """Pre-LLM secret detection finding with masked value."""

    model_config = ConfigDict(extra="forbid")

    secret_type: str
    file_path: str
    line_number: int | None = None
    matched_text_masked: str
    raw_snippet: str = ""
    severity: SecretSeverity = "CRITICAL"
    confidence: SecretConfidence = "CONFIRMED"


class TriagePlan(BaseModel):
    """Output contract of Stage 1 deterministic triage."""

    model_config = ConfigDict(extra="forbid")

    detonation_required: bool
    triage_tier: Literal[0, 1, 2] = 1
    triage_reasons: list[str] = Field(default_factory=list)
    risk_signals: list[str] = Field(default_factory=list)
    targeted_commands: list[str] = Field(default_factory=list)
    watch_targets: list[str] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    pr_size: PrSizeTier = "XS"
    prompt_injection_signals: list[str] = Field(default_factory=list)
    secret_findings: list[SecretFinding] = Field(default_factory=list)
    static_flags: list[StaticFlag] = Field(default_factory=list)
    redacted_diff: str = ""
    valid_diff_lines: dict[str, list[int]] = Field(default_factory=dict)
    skip_reason: str | None = None
    triage_ms: float = Field(default=0.0, ge=0.0)
