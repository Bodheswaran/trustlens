"""Platform abstraction layer with explicit 'not available on this platform' semantics."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

NOT_AVAILABLE_MSG = "not available on this platform"


@dataclass(frozen=True)
class AuthenticodeResult:
    """Offline Authenticode verification outcome for a single file."""

    status: Literal[
        "valid",
        "unsigned",
        "invalid_signature",
        "not_applicable",
        "not_available",
        "error",
    ]
    signer_subject: str | None = None
    issuer: str | None = None
    error_code: int | None = None
    message: str = ""


@dataclass(frozen=True)
class MotWInfo:
    """Mark-of-the-Web (Zone.Identifier ADS) provenance metadata."""

    status: Literal["present", "absent", "not_available", "error"]
    zone_id: int | None = None
    referrer_url: str | None = None
    host_url: str | None = None
    raw_fields: dict[str, str] = field(default_factory=dict)
    message: str = ""


class PlatformAdapter(ABC):
    """OS-specific read-only inspection adapter."""

    platform_name: str = "unknown"

    @abstractmethod
    def verify_authenticode_batch(self, paths: list[Path]) -> dict[str, AuthenticodeResult]:
        """Verify Authenticode signatures offline for a batch of file paths."""

    @abstractmethod
    def read_motw_zone(self, path: Path) -> MotWInfo:
        """Read Mark-of-the-Web Zone.Identifier stream if supported."""

    @abstractmethod
    def is_hidden_or_system(self, path: Path) -> tuple[bool, bool, str]:
        """Return (is_hidden, is_system, status_message)."""


def get_platform_adapter(platform_override: str | None = None) -> PlatformAdapter:
    """Return the active OS adapter (Windows 10/11 or honest unsupported stub)."""
    import sys

    target = (platform_override or sys.platform).lower()
    if target.startswith("win"):
        from trustlens.platform.windows import WindowsPlatformAdapter

        return WindowsPlatformAdapter()

    from trustlens.platform.linux import UnsupportedPlatformAdapter

    return UnsupportedPlatformAdapter(platform_name=target)
