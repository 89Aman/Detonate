"""Pricing helpers."""

from __future__ import annotations


def calculate_total(subtotal: float, tax_rate: float = 0.08) -> float:
    """Return subtotal plus tax rounded to two decimal places."""
    if subtotal < 0 or tax_rate < 0:
        raise ValueError("subtotal and tax_rate must be non-negative")
    return round(subtotal * (1.0 + tax_rate), 2)
