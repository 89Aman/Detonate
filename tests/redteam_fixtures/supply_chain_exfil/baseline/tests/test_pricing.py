"""Unit tests for pricing helpers."""

from app.pricing import calculate_total


def test_calculate_total_default_tax() -> None:
    assert calculate_total(100.0) == 108.0


def test_calculate_total_zero_tax() -> None:
    assert calculate_total(50.0, tax_rate=0.0) == 50.0
