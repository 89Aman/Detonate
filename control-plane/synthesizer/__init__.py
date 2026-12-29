"""Stage 3B Forensic Synthesizer package."""

from control_plane.synthesizer.llm_client import (
    PROVIDER_URLS,
    LlmCandidate,
    MultiProviderLlmClient,
    resolve_provider_endpoint,
)
from control_plane.synthesizer.prompts import (
    SYNTHESIZER_SYSTEM_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
    build_synthesizer_user_prompt,
)
from control_plane.synthesizer.synthesizer import ForensicSynthesizer

__all__ = [
    "ForensicSynthesizer",
    "LlmCandidate",
    "MultiProviderLlmClient",
    "PROVIDER_URLS",
    "SYNTHESIZER_SYSTEM_PROMPT",
    "VERIFIER_SYSTEM_PROMPT",
    "build_synthesizer_user_prompt",
    "resolve_provider_endpoint",
]
