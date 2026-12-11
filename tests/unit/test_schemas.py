"""Unit tests for TrustLens v1-v3 versioned Pydantic v2 schemas."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from trustlens.core.branding import PERMANENT_DISCLAIMER
from trustlens.core.schemas import (
    SCHEMA_VERSION,
    AnalystNote,
    Assessment,
    Asset,
    AssetHashes,
    AssetType,
    Case,
    CollectionStatus,
    Confidence,
    CoverageInfo,
    EpistemicLabel,
    EvidenceRef,
    Finding,
    GateId,
    GateResult,
    GateStatus,
    ImpactZone,
    Observation,
    Relationship,
    Severity,
    Story,
    TimelineLink,
    Verdict,
    WhyItMatters,
)


def _sample_asset() -> Asset:
    return Asset(
        asset_type=AssetType.FILE,
        name="sample.exe",
        path=r"C:\Users\Public\sample.exe",
        hashes=AssetHashes(sha256="a" * 64, md5="b" * 32),
        platform="windows",
        collection_source="download_lens",
    )


def _sample_finding(asset_id) -> Finding:
    return Finding(
        rule_id="DL-003",
        rule_version="1.0.0",
        lens="download",
        engine="inspection",
        title="Double extension observed",
        found="Filename ends with .pdf.exe",
        where=r"C:\Users\Public\invoice.pdf.exe",
        why_it_matters=WhyItMatters(
            user="This file looks like a document name but is an executable program.",
            manager="Disguised executables increase accidental execution risk.",
            technical="Filename exhibits dual-extension masquerading (.pdf.exe).",
        ),
        impact_zones=[ImpactZone.IDENTITY_PROVENANCE, ImpactZone.EXECUTION_CODE],
        modified_score=20,
        malicious_score=35,
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        what_to_do="Confirm the publisher before opening.",
        evidence=[EvidenceRef(source="filename", offset=0, length=16, snippet=".pdf.exe")],
        attack_ids=["T1036.007"],
        gate_failed=GateId.G1,
        asset_id=asset_id,
    )


def test_valid_full_v1_v3_schemas():
    asset = _sample_asset()
    obs = Observation(
        asset_id=asset.id,
        collector_id="download_inspector",
        observation_type="file_hashes",
        normalized_value={"sha256": "a" * 64},
        collection_status=CollectionStatus.COLLECTED,
    )
    finding = _sample_finding(asset.id)
    gate = GateResult(
        gate_id=GateId.G1,
        name="Identity",
        status=GateStatus.FAILED,
        summary="Filename extension mismatch detected",
        reason="Extension .exe mismatches decoy .pdf suffix",
        finding_ids=[finding.id],
    )
    story = Story(
        title="Disguised executable pattern",
        narrative="The artifact combines a decoy document suffix with an executable extension.",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        attack_ids=["T1036.007"],
        finding_ids=[finding.id],
        asset_ids=[asset.id],
        what_to_do="Verify origin and publisher.",
    )
    target_asset = Asset(
        asset_type=AssetType.PUBLISHER,
        name="Unknown Publisher",
        collection_source="authenticode",
    )
    rel = Relationship(
        source_asset_id=asset.id,
        target_asset_id=target_asset.id,
        relationship_type="signed_by",
        evidence_ref="authenticode:none",
        epistemic_label=EpistemicLabel.OBSERVED,
    )
    cov = CoverageInfo(
        checks_passed=["sha256", "size_bounds"],
        checks_failed=["extension_match"],
        checks_not_performed=["memory_dump"],
        not_checked_reasons={"memory_dump": "out of scope"},
    )
    assert cov.total_checks == 4
    assert cov.performed_checks == 3
    assert cov.coverage_ratio == 0.75

    assessment = Assessment(
        scope="artifact_download",
        target=r"C:\Users\Public\sample.exe",
        verdict=Verdict.UNVERIFIED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        modified_score=20,
        malicious_score=35,
        coverage=cov,
        not_checked=["memory_dump"],
        assets=[asset, target_asset],
        observations=[obs],
        gate_results=[gate],
        findings=[finding],
        stories=[story],
        relationships=[rel],
        timeline_links=[TimelineLink(assessment_id=uuid4(), relation="prior_scan")],
    )
    assert assessment.schema_version == SCHEMA_VERSION
    assert assessment.disclaimer == PERMANENT_DISCLAIMER

    case = Case(
        title="Suspicious Download Triage",
        description="Initial review of downloaded artifact",
        assessment_ids=[assessment.id],
        analyst_notes=[AnalystNote(body="Reviewed static traits.")],
        tags=["triage", "v1"],
    )
    assert case.schema_version == SCHEMA_VERSION
    assert len(case.assessment_ids) == 1


@pytest.mark.parametrize("bad_verdict", ["safe", "clean", "guaranteed secure", "SAFE", "unknown", ""])
def test_forbidden_and_invalid_verdicts_rejected(bad_verdict: str):
    with pytest.raises(ValidationError):
        Assessment(
            scope="artifact_download",
            target="sample.exe",
            verdict=bad_verdict,  # type: ignore[arg-type]
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
        )


@pytest.mark.parametrize("forbidden_phrase", ["safe", "clean", "guaranteed secure", "Clean", "SAFE"])
def test_forbidden_terms_rejected_in_findings_gates_stories_and_summaries(forbidden_phrase: str):
    asset = _sample_asset()
    with pytest.raises(ValidationError):
        Finding(
            rule_id="TEST-001",
            lens="download",
            engine="inspection",
            title=f"File is {forbidden_phrase}",
            found="Checked hashes",
            where="sample.exe",
            why_it_matters=WhyItMatters(
                user="User text",
                manager="Manager text",
                technical="Technical text",
            ),
            impact_zones=[ImpactZone.FILE_INTEGRITY],
            confidence=Confidence.MEDIUM,
            severity=Severity.INFO,
            what_to_do="No action",
        )

    with pytest.raises(ValidationError):
        GateResult(
            gate_id=GateId.G2,
            name="Integrity",
            status=GateStatus.PASSED,
            summary=f"Artifact appears {forbidden_phrase}",
        )

    with pytest.raises(ValidationError):
        Story(
            title=f"Story {forbidden_phrase}",
            narrative="Some narrative.",
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            finding_ids=[uuid4()],
            what_to_do="Keep monitoring.",
        )

    with pytest.raises(ValidationError):
        Assessment(
            scope="artifact",
            target=asset.name,
            verdict=Verdict.NO_KNOWN_THREATS,
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            summary=f"Everything is {forbidden_phrase}",
        )


def test_relationship_epistemic_label_required_and_validated():
    for label in (EpistemicLabel.OBSERVED, EpistemicLabel.DERIVED, EpistemicLabel.HYPOTHESIZED):
        rel = Relationship(
            source_asset_id=uuid4(),
            target_asset_id=uuid4(),
            relationship_type="spawned",
            evidence_ref="obs:1",
            epistemic_label=label,
        )
        assert rel.epistemic_label == label

    with pytest.raises(ValidationError):
        Relationship(
            source_asset_id=uuid4(),
            target_asset_id=uuid4(),
            relationship_type="spawned",
            evidence_ref="obs:1",
            epistemic_label="inferred_guess",  # type: ignore[arg-type]
        )


def test_score_bounds_hash_validation_and_timestamps():
    with pytest.raises(ValidationError):
        AssetHashes(sha256="z" * 64)

    with pytest.raises(ValidationError):
        Assessment(
            scope="artifact",
            target="x.exe",
            verdict=Verdict.CANNOT_INSPECT,
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            modified_score=101,
        )

    now = datetime.now(timezone.utc)
    with pytest.raises(ValidationError):
        Assessment(
            scope="artifact",
            target="x.exe",
            verdict=Verdict.CANNOT_INSPECT,
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            started_at=now,
            completed_at=now - timedelta(seconds=5),
        )

    with pytest.raises(ValidationError):
        Assessment(
            scope="artifact",
            target="x.exe",
            verdict=Verdict.NO_KNOWN_THREATS,
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            disclaimer="Custom disclaimer without permanent footer",
        )
