"""Assessment and Case schemas tying together assets, observations, gates, and findings."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import Field, field_validator

from trustlens.core.branding import APP_VERSION, PERMANENT_DISCLAIMER
from trustlens.core.schemas.asset import Asset
from trustlens.core.schemas.common import (
    SCHEMA_VERSION,
    Confidence,
    CoverageInfo,
    Severity,
    TrustLensBaseModel,
    Verdict,
    assert_no_forbidden_verdict_terms,
    new_uuid,
    utc_now,
)
from trustlens.core.schemas.finding import Finding, GateResult, Story
from trustlens.core.schemas.observation import Observation
from trustlens.core.schemas.relationship import Relationship


class TimelineLink(TrustLensBaseModel):
    """Cross-scan link referencing related historical assessments."""

    assessment_id: UUID
    relation: str = Field(min_length=1, max_length=64)
    timestamp: datetime = Field(default_factory=utc_now)


class Assessment(TrustLensBaseModel):
    """Complete immutable output of a single inspection or posture assessment."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    scope: str = Field(min_length=1, max_length=128)
    target: str = Field(min_length=1, max_length=4096)
    verdict: Verdict
    severity: Severity
    confidence: Confidence
    modified_score: int = Field(default=0, ge=0, le=100)
    malicious_score: int = Field(default=0, ge=0, le=100)
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    tool_version: str = Field(default=APP_VERSION, min_length=1, max_length=32)
    ruleset_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    pack_versions: dict[str, str] = Field(default_factory=dict)
    data_age_days: int = Field(default=0, ge=0)
    coverage: CoverageInfo = Field(default_factory=CoverageInfo)
    not_checked: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    assets: list[Asset] = Field(default_factory=list)
    observations: list[Observation] = Field(default_factory=list)
    gate_results: list[GateResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stories: list[Story] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    timeline_links: list[TimelineLink] = Field(default_factory=list)
    disclaimer: str = Field(default=PERMANENT_DISCLAIMER, min_length=1)
    summary: str | None = Field(default=None, max_length=2048)

    @field_validator("completed_at")
    @classmethod
    def _completed_not_before_started(cls, value: datetime, info) -> datetime:
        started = info.data.get("started_at")
        if started is not None and value < started:
            raise ValueError("completed_at cannot be earlier than started_at")
        return value

    @field_validator("disclaimer")
    @classmethod
    def _must_keep_permanent_disclaimer(cls, value: str) -> str:
        assert_no_forbidden_verdict_terms(value, field_name="disclaimer")
        if PERMANENT_DISCLAIMER not in value:
            raise ValueError("disclaimer must include the permanent TrustLens disclaimer")
        return value

    @field_validator("summary")
    @classmethod
    def _summary_no_forbidden_terms(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return assert_no_forbidden_verdict_terms(value, field_name="summary")


class AnalystNote(TrustLensBaseModel):
    """Immutable timestamped analyst note inside an investigation case."""

    id: UUID = Field(default_factory=new_uuid)
    author: str = Field(default="local_analyst", min_length=1, max_length=128)
    created_at: datetime = Field(default_factory=utc_now)
    body: str = Field(min_length=1, max_length=8192)


class Case(TrustLensBaseModel):
    """Investigation workspace grouping assessments, notes, and timeline comparisons."""

    id: UUID = Field(default_factory=new_uuid)
    schema_version: str = Field(default=SCHEMA_VERSION)
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4096)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    assessment_ids: list[UUID] = Field(default_factory=list)
    analyst_notes: list[AnalystNote] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    timeline_summary: dict[str, Any] = Field(default_factory=dict)

    @field_validator("updated_at")
    @classmethod
    def _updated_not_before_created(cls, value: datetime, info) -> datetime:
        created = info.data.get("created_at")
        if created is not None and value < created:
            raise ValueError("updated_at cannot be earlier than created_at")
        return value
