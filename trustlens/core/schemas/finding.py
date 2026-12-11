"""Finding, GateResult, and Story schemas."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import Field, field_validator

from trustlens.core.schemas.common import (
    SCHEMA_VERSION,
    Confidence,
    GateId,
    GateStatus,
    ImpactZone,
    Severity,
    TrustLensBaseModel,
    assert_no_forbidden_verdict_terms,
    new_uuid,
)


class WhyItMatters(TrustLensBaseModel):
    """Three-audience explanation for progressive disclosure UX."""

    user: str = Field(min_length=1, max_length=1024)
    manager: str = Field(min_length=1, max_length=1024)
    technical: str = Field(min_length=1, max_length=2048)


class EvidenceRef(TrustLensBaseModel):
    """Traceable evidence pointer for a finding."""

    source: str = Field(min_length=1, max_length=256)
    offset: int | None = Field(default=None, ge=0)
    length: int | None = Field(default=None, ge=0)
    snippet: str | None = Field(default=None, max_length=512)
    detail: dict[str, Any] = Field(default_factory=dict)


class Finding(TrustLensBaseModel):
    """Derived deterministic finding with dual scores and traceable evidence."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    rule_id: str = Field(min_length=1, max_length=64)
    rule_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    lens: str = Field(min_length=1, max_length=64)
    engine: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    found: str = Field(min_length=1, max_length=1024)
    where: str = Field(min_length=1, max_length=1024)
    why_it_matters: WhyItMatters
    impact_zones: list[ImpactZone] = Field(min_length=1)
    modified_score: int = Field(default=0, ge=0, le=100)
    malicious_score: int = Field(default=0, ge=0, le=100)
    confidence: Confidence
    severity: Severity
    what_to_do: str = Field(min_length=1, max_length=1024)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    attack_ids: list[str] = Field(default_factory=list)
    gate_failed: GateId | None = None
    asset_id: UUID | None = None
    observation_ids: list[UUID] = Field(default_factory=list)

    @field_validator("title", "found")
    @classmethod
    def _reject_forbidden_terms(cls, value: str, info) -> str:
        return assert_no_forbidden_verdict_terms(value, field_name=info.field_name)


class GateResult(TrustLensBaseModel):
    """Outcome of a single verification gate (G1-G6)."""

    schema_version: str = Field(default=SCHEMA_VERSION)
    gate_id: GateId
    name: str = Field(min_length=1, max_length=128)
    status: GateStatus
    summary: str = Field(min_length=1, max_length=512)
    reason: str | None = Field(default=None, max_length=1024)
    finding_ids: list[UUID] = Field(default_factory=list)

    @field_validator("summary")
    @classmethod
    def _reject_forbidden_terms(cls, value: str) -> str:
        return assert_no_forbidden_verdict_terms(value, field_name="gate_summary")


class Story(TrustLensBaseModel):
    """Correlated multi-finding narrative (max 3 per scan in Simple/Technical UX)."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    title: str = Field(min_length=1, max_length=256)
    narrative: str = Field(min_length=1, max_length=2048)
    severity: Severity
    confidence: Confidence
    attack_ids: list[str] = Field(default_factory=list)
    finding_ids: list[UUID] = Field(min_length=1)
    asset_ids: list[UUID] = Field(default_factory=list)
    what_to_do: str = Field(min_length=1, max_length=1024)

    @field_validator("title", "narrative")
    @classmethod
    def _reject_forbidden_terms(cls, value: str, info) -> str:
        return assert_no_forbidden_verdict_terms(value, field_name=info.field_name)
