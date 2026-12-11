"""Centralized branding and epistemic terminology constants.

All user-facing brand strings live here so the project codename can be
renamed cleanly without hunting across engines, APIs, UI, or exports.
"""

from __future__ import annotations

from dataclasses import dataclass

APP_NAME: str = "TrustLens"
APP_SLUG: str = "trustlens"
APP_TITLE: str = "TrustLens — Offline Endpoint Security Workstation"
APP_TAGLINE: str = "Offline-First, Read-Only Security & Investigation Workstation"
APP_VERSION: str = "1.0.0"

PERMANENT_DISCLAIMER: str = (
    "This tool is a second opinion, not a guarantee. "
    "It checks for known threats and risky traits only."
)

FORBIDDEN_VERDICT_TERMS: tuple[str, ...] = (
    "safe",
    "clean",
    "guaranteed secure",
)


@dataclass(frozen=True)
class BrandProfile:
    """Immutable snapshot of application branding strings."""

    app_name: str = APP_NAME
    app_slug: str = APP_SLUG
    app_title: str = APP_TITLE
    app_tagline: str = APP_TAGLINE
    app_version: str = APP_VERSION
    permanent_disclaimer: str = PERMANENT_DISCLAIMER


DEFAULT_BRAND = BrandProfile()


def contains_forbidden_verdict_term(text: str) -> str | None:
    """Return the matched forbidden verdict term (lowercased) or None."""
    normalized = " ".join(text.lower().split())
    for term in FORBIDDEN_VERDICT_TERMS:
        if term in normalized:
            # Check whole-word / phrase boundaries for short terms like "safe" / "clean"
            padded = f" {normalized} "
            # Strip basic punctuation around words for accurate detection
            cleaned = "".join(
                ch if ch.isalnum() or ch.isspace() else " " for ch in padded
            )
            cleaned = " ".join(cleaned.split())
            if f" {term} " in f" {cleaned} ":
                return term
    return None
