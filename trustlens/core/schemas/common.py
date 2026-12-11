"""Shared Pydantic v2 enums, constants, and epistemic validators."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from trustlens.core.branding import contains_forbidden_verdict_term

SCHEMA_VERSION: str = "1.0.0"

VerdictLiteral = Literal[
    "cannot_inspect",
    "verified_source",
    "no_known_threats",
    "unverified",
]


class Verdict(str, Enum):
    """Exactly four mutually exclusive top-level verdicts."""

    CANNOT_INSPECT = "cannot_inspect"
    VERIFIED_SOURCE = "verified_source"
    NO_KNOWN_THREATS = "no_known_threats"
    UNVERIFIED = "unverified"


class Severity(str, Enum):
    """Urgency level tracked independently from verdict."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    """Confidence in a finding or assessment."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ImpactZone(str, Enum):
    """Seven standardized impact zones for findings and UI impact map."""

    IDENTITY_PROVENANCE = "identity_provenance"
    FILE_INTEGRITY = "file_integrity"
    EXECUTION_CODE = "execution_code"
    PERSISTENCE_STARTUP = "persistence_startup"
    CREDENTIALS_SECRETS = "credentials_secrets"
    NETWORK_EXFILTRATION = "network_exfiltration"
    SYSTEM_POSTURE = "system_posture"


class EpistemicLabel(str, Enum):
    """Mandatory epistemic provenance label for graph relationships."""

    OBSERVED = "observed"
    DERIVED = "derived"
    HYPOTHESIZED = "hypothesized"


class GateStatus(str, Enum):
    """Outcome status for verification gates G1-G6."""

    PASSED = "passed"
    FAILED = "failed"
    NOT_APPLICABLE = "not_applicable"
    NOT_CHECKED = "not_checked"
    ERROR = "error"


class GateId(str, Enum):
    """Verification gates G1-G6."""

    G1 = "G1"  # Identity
    G2 = "G2"  # Integrity
    G3 = "G3"  # Provenance
    G4 = "G4"  # Structure
    G5 = "G5"  # Capability Fit
    G6 = "G6"  # Policy


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> UUID:
    """Generate a new UUID4 identifier."""
    return uuid4()


def assert_no_forbidden_verdict_terms(value: str, field_name: str = "value") -> str:
    """Reject forbidden absolute safety claims in verdict/summary fields."""
    matched = contains_forbidden_verdict_term(value)
    if matched is not None:
        raise ValueError(
            f"{field_name} must not contain forbidden safety claim '{matched}'"
        )
    return value


class TrustLensBaseModel(BaseModel):
    """Strict base model for all versioned TrustLens data contracts."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        validate_assignment=True,
        use_enum_values=False,
    )


class CoverageInfo(TrustLensBaseModel):
    """Explicit breakdown of performed vs. unperformed checks."""

    checks_passed: list[str] = Field(default_factory=list)
    checks_failed: list[str] = Field(default_factory=list)
    checks_not_performed: list[str] = Field(default_factory=list)
    not_checked_reasons: dict[str, str] = Field(default_factory=dict)

    @property
    def total_checks(self) -> int:
        return (
            len(self.checks_passed)
            + len(self.checks_failed)
            + len(self.checks_not_performed)
        )

    @property
    def performed_checks(self) -> int:
        return len(self.checks_passed) + len(self.checks_failed)

    @property
    def coverage_ratio(self) -> float:
        if self.total_checks == 0:
            return 0.0
        return round(self.performed_checks / self.total_checks, 4)

    @field_validator("checks_passed", "checks_failed", "checks_not_performed")
    @classmethod
    def _no_empty_entries(cls, items: list[str]) -> list[str]:
        return [item for item in items if item]
