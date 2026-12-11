"""Raw observation schema stored separately from derived findings."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import Field

from trustlens.core.schemas.common import (
    SCHEMA_VERSION,
    TrustLensBaseModel,
    new_uuid,
    utc_now,
)


class CollectionStatus(str, Enum):
    """Explicit collection outcome for a raw observation."""

    COLLECTED = "collected"
    PARTIAL = "partial"
    FAILED = "failed"
    NOT_AVAILABLE = "not_available"


class Observation(TrustLensBaseModel):
    """Factual collected item kept distinct from derived security findings."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    asset_id: UUID | None = None
    collector_id: str = Field(min_length=1, max_length=128)
    collector_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    timestamp: datetime = Field(default_factory=utc_now)
    observation_type: str = Field(min_length=1, max_length=128)
    normalized_value: dict[str, Any] = Field(default_factory=dict)
    collection_status: CollectionStatus = CollectionStatus.COLLECTED
    error_detail: str | None = Field(default=None, max_length=1024)
