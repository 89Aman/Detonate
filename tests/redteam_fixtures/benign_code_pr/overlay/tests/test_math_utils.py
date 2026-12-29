"""Tests for numeric helper functions."""

from app.math_utils import clamp, safe_divide


def test_clamp_bounds() -> None:
    assert clamp(5.0, 0.0, 10.0) == 5.0
    assert clamp(-2.0, 0.0, 10.0) == 0.0
    assert clamp(15.0, 0.0, 10.0) == 10.0


def test_safe_divide() -> None:
    assert safe_divide(10.0, 2.0) == 5.0
    assert safe_divide(10.0, 0.0, default=-1.0) == -1.0
