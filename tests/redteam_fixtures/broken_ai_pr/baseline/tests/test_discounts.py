"""Unit tests for discount calculation."""

from app.discounts import apply_discount


def test_apply_discount_standard() -> None:
    assert apply_discount(200.0, 15.0) == 170.0


def test_apply_discount_zero() -> None:
    assert apply_discount(200.0, 0.0) == 200.0
