"""Unit tests for centralized branding and forbidden verdict term detection."""

import pytest

from trustlens.core.branding import (
    APP_NAME,
    APP_TITLE,
    APP_VERSION,
    DEFAULT_BRAND,
    FORBIDDEN_VERDICT_TERMS,
    PERMANENT_DISCLAIMER,
    contains_forbidden_verdict_term,
)


def test_branding_defaults():
    assert APP_NAME == "TrustLens"
    assert "TrustLens" in APP_TITLE
    assert APP_VERSION
    assert DEFAULT_BRAND.app_name == APP_NAME
    assert (
        PERMANENT_DISCLAIMER
        == "This tool is a second opinion, not a guarantee. It checks for known threats and risky traits only."
    )
    assert set(FORBIDDEN_VERDICT_TERMS) == {"safe", "clean", "guaranteed secure"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("This file is safe", "safe"),
        ("CLEAN binary!", "clean"),
        ("Guaranteed Secure build", "guaranteed secure"),
        ("Status: SAFE.", "safe"),
        ("No known threats detected", None),
        ("Verified source signature passed", None),
        ("Unsafe configuration", None),
        ("Cleanup utility", None),
    ],
)
def test_contains_forbidden_verdict_term(text: str, expected: str | None):
    assert contains_forbidden_verdict_term(text) == expected
