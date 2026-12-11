"""Unsupported / Linux platform stub reporting explicit availability status."""

from __future__ import annotations

from pathlib import Path

from trustlens.platform.base import (
    NOT_AVAILABLE_MSG,
    AuthenticodeResult,
    MotWInfo,
    PlatformAdapter,
)


class UnsupportedPlatformAdapter(PlatformAdapter):
    """Explicit stub for non-Windows platforms."""

    def __init__(self, platform_name: str = "linux") -> None:
        self.platform_name = platform_name

    def verify_authenticode_batch(self, paths: list[Path]) -> dict[str, AuthenticodeResult]:
        return {
            str(p): AuthenticodeResult(
                status="not_available",
                message=NOT_AVAILABLE_MSG,
            )
            for p in paths
        }

    def read_motw_zone(self, path: Path) -> MotWInfo:
        return MotWInfo(status="not_available", message=NOT_AVAILABLE_MSG)

    def is_hidden_or_system(self, path: Path) -> tuple[bool, bool, str]:
        return (False, False, NOT_AVAILABLE_MSG)
