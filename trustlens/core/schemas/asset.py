"""Asset schema shared across v1, v2, and v3 engines."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import Field, field_validator

from trustlens.core.schemas.common import (
    SCHEMA_VERSION,
    TrustLensBaseModel,
    new_uuid,
    utc_now,
)


class AssetType(str, Enum):
    """Supported asset categories across v1-v3."""

    FILE = "file"
    FOLDER = "folder"
    ARCHIVE_ENTRY = "archive_entry"
    PROCESS = "process"
    SERVICE = "service"
    STARTUP_ENTRY = "startup_entry"
    SCHEDULED_TASK = "scheduled_task"
    SOCKET = "socket"
    PUBLISHER = "publisher"
    DOMAIN_URL = "domain_url"
    SOFTWARE_PACKAGE = "software_package"
    SBOM_COMPONENT = "sbom_component"
    ENDPOINT_HOST = "endpoint_host"


class AssetHashes(TrustLensBaseModel):
    """Cryptographic hashes for file or component assets."""

    sha256: str | None = Field(default=None, min_length=64, max_length=64)
    md5: str | None = Field(default=None, min_length=32, max_length=32)
    sha1: str | None = Field(default=None, min_length=40, max_length=40)

    @field_validator("sha256", "md5", "sha1")
    @classmethod
    def _validate_hex(cls, value: str | None) -> str | None:
        if value is None:
            return None
        lowered = value.lower()
        if not all(ch in "0123456789abcdef" for ch in lowered):
            raise ValueError("Hash must contain only hexadecimal characters")
        return lowered


class Asset(TrustLensBaseModel):
    """Canonical representation of an inspected artifact, host entity, or component."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    asset_type: AssetType
    name: str = Field(min_length=1, max_length=512)
    path: str | None = Field(default=None, max_length=4096)
    hashes: AssetHashes = Field(default_factory=AssetHashes)
    platform: str = Field(default="windows", min_length=1, max_length=64)
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    collection_source: str = Field(min_length=1, max_length=128)
    pid: int | None = Field(default=None, ge=0)
    process_start_time: datetime | None = Field(default=None)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("last_seen")
    @classmethod
    def _last_not_before_first(cls, value: datetime, info) -> datetime:
        first = info.data.get("first_seen")
        if first is not None and value < first:
            raise ValueError("last_seen cannot be earlier than first_seen")
        return value
