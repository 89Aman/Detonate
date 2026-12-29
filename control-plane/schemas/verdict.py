"""Stage 3 Policy Gate & Forensic Verdict Pydantic v2 schemas."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

VerdictStatus = Literal["PASS", "WARN", "BLOCK"]
FindingSource = Literal["STATIC", "RUNTIME", "CORRELATED"]
FindingSeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SynthesizerMode = Literal["llm", "deterministic_fallback"]

DEFAULT_SCOPE_DISCLAIMER = (
    "Forensic verification covers ONLY observed static diff analysis and executed allow-listed "
    "commands inside the isolated sandbox. Unexecuted sleeper paths or runtime-gated branches "
    "require manual maintainer review."
)


class PolicyDecision(BaseModel):
    """Deterministic Stage 3A Policy Gate decision evaluated BEFORE LLM synthesis."""

    model_config = ConfigDict(extra="forbid")

    status: VerdictStatus
    immutable_block: bool = False
    floor_risk_score: int = Field(default=0, ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)
    triggered_rules: list[str] = Field(default_factory=list)


class ForensicFinding(BaseModel):
    """Evidence-grounded finding tagged with explicit provenance."""

    model_config = ConfigDict(extra="forbid")

    source: FindingSource
    severity: FindingSeverity
    category: str
    title: str
    evidence: str
    file_path: str | None = None
    line: int | None = None
    remediation: str = ""


class ForensicVerdict(BaseModel):
    """Final Stage 3B verdict returned by the Forensic Synthesizer (policy-floor enforced)."""

    model_config = ConfigDict(extra="forbid")

    status: VerdictStatus
    policy_locked: bool = False
    risk_score: int = Field(default=0, ge=0, le=100)
    summary_headline: str = ""
    summary: str
    findings: list[ForensicFinding] = Field(default_factory=list)
    scope_disclaimer: str = DEFAULT_SCOPE_DISCLAIMER
    synthesizer_mode: SynthesizerMode = "deterministic_fallback"
    policy_override_applied: bool = False
