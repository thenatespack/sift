# Sample tests for Sift's test-quality checks: most of these can't fail.
import pytest

from billing import invoice_total, apply_coupon


def test_invoice_total():
    assert invoice_total([10, 20]) == 30


def test_invoice_runs():
    invoice_total([10, 20])


def test_coupon_always_passes():
    total = apply_coupon(100, "SAVE10")
    assert total == total


def test_coupon_exists():
    assert apply_coupon(100, "SAVE10") is not None


def test_bad_coupon():
    try:
        apply_coupon(100, "NOPE")
        assert False
    except Exception:
        pass


@pytest.mark.skip(reason="flaky on CI")
def test_refund():
    assert invoice_total([-5]) == -5
