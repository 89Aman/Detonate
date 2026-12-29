"""Banner formatting utilities."""

from __future__ import annotations


def format_banner(text: str) -> str:
    """Wrap text in a single-line banner."""
    cleaned = text.strip()
    return f"=== {cleaned} ==="
