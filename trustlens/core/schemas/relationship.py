"""Relationship schema with mandatory epistemic provenance labels."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import Field

from trustlens.core.schemas.common import (
    SCHEMA_VERSION,
    Confidence,
    EpistemicLabel,
    TrustLensBaseModel,
    new_uuid,
    utc_now,
)


class Relationship(TrustLensBaseModel):
    """Directed edge between two assets with explicit epistemic classification."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    source_asset_id: UUID
    target_asset_id: UUID
    relationship_type: str = Field(min_length=1, max_length=128)
    evidence_ref: str = Field(min_length=1, max_length=512)
    timestamp: datetime = Field(default_factory=utc_now)
    epistemic_label: EpistemicLabel
    confidence: Confidence = Confidence.MEDIUM
    notes: str | None = Field(default=None, max_length=1024)
