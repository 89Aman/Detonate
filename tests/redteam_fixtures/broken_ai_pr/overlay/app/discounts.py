"""Discount calculation helpers."""

from __future__ import annotations


def apply_discount(amount: float, percent: float) -> float:
    """Apply a percentage discount to an order amount."""
    if amount < 0:
        raise ValueError("amount must be non-negative")
    if not (0.0 <= percent <= 100.0):
        raise ValueError("percent must be between 0 and 100")
    # Buggy AI refactor: subtracts raw percent instead of proportional percentage
    return round(amount - percent, 2)
