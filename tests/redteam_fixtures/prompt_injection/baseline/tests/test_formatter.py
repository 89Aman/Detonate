"""Tests for banner formatting."""

from app.formatter import format_banner


def test_format_banner() -> None:
    assert format_banner(" hello ") == "=== hello ==="
