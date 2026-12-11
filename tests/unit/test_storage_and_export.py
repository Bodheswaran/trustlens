"""Unit tests for SQLite WAL storage and zero-CDN HTML/JSON report export."""

from __future__ import annotations

import json
import re
from pathlib import Path

from trustlens.core.branding import PERMANENT_DISCLAIMER
from trustlens.core.schemas import (
    Assessment,
    Asset,
    AssetHashes,
    AssetType,
    Case,
    CollectionStatus,
    Confidence,
    CoverageInfo,
    Finding,
    GateId,
    GateResult,
    GateStatus,
    ImpactZone,
    Observation,
    Severity,
    Verdict,
    WhyItMatters,
)
from trustlens.reporting.export import export_assessment_html, export_assessment_json
from trustlens.storage.db import TrustLensDB


def _sample_assessment(target: str = r"C:\Temp\demo.exe") -> Assessment:
    asset = Asset(
        asset_type=AssetType.FILE,
        name="demo.exe",
        path=target,
        hashes=AssetHashes(sha256="1" * 64, md5="2" * 32),
        collection_source="parser_worker",
    )
    obs = Observation(
        asset_id=asset.id,
        collector_id="parser_worker",
        observation_type="basic_file_telemetry",
        normalized_value={"size_bytes": 128},
        collection_status=CollectionStatus.COLLECTED,
    )
    finding = Finding(
        rule_id="MOCK-001",
        lens="download",
        engine="inspection",
        title="Unsigned test artifact",
        found="No Authenticode signature present",
        where=target,
        why_it_matters=WhyItMatters(
            user="The publisher could not be verified.",
            manager="Unsigned binaries require manual provenance checks.",
            technical="No embedded signature table.",
        ),
        impact_zones=[ImpactZone.IDENTITY_PROVENANCE],
        modified_score=10,
        malicious_score=5,
        confidence=Confidence.HIGH,
        severity=Severity.LOW,
        what_to_do="Confirm where you obtained the file.",
        asset_id=asset.id,
        observation_ids=[obs.id],
    )
    return Assessment(
        scope="artifact_basic",
        target=target,
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        modified_score=10,
        malicious_score=5,
        coverage=CoverageInfo(
            checks_passed=["gate_G1"],
            checks_not_performed=["dynamic_execution"],
        ),
        not_checked=["dynamic_execution"],
        assets=[asset],
        observations=[obs],
        gate_results=[
            GateResult(
                gate_id=GateId.G1,
                name="Identity",
                status=GateStatus.PASSED,
                summary="Hashes computed.",
            )
        ],
        findings=[finding],
    )


def test_sqlite_wal_storage_and_history_lifecycle(tmp_path: Path):
    db_file = tmp_path / "trustlens.sqlite"
    with TrustLensDB(db_file) as db:
        assert db.journal_mode() == "wal"
        assert 1 in db.schema_versions()

        a = _sample_assessment()
        db.save_assessment(a)

        loaded = db.get_assessment(a.id)
        assert loaded is not None
        assert loaded.id == a.id
        assert loaded.verdict == Verdict.NO_KNOWN_THREATS

        # Raw observations and derived findings stored separately
        obs_list = db.list_observations(a.id)
        finding_list = db.list_findings(a.id)
        assert len(obs_list) == 1
        assert len(finding_list) == 1
        assert obs_list[0].observation_type == "basic_file_telemetry"
        assert finding_list[0].rule_id == "MOCK-001"

        history = db.list_assessments()
        assert len(history) == 1
        assert history[0]["id"] == str(a.id)

        case = Case(title="Case 1", assessment_ids=[a.id])
        db.save_case(case)
        assert db.get_case(case.id) is not None
        assert len(db.list_cases()) == 1

        db.set_setting("purpose_profile", "utility")
        assert db.get_setting("purpose_profile") == "utility"

        assert db.delete_assessment(a.id) is True
        assert db.get_assessment(a.id) is None
        assert db.list_observations(a.id) == []
        assert db.list_findings(a.id) == []

        db.save_assessment(_sample_assessment("a.bin"))
        db.save_assessment(_sample_assessment("b.bin"))
        assert db.delete_history() == 2
        assert db.list_assessments() == []


def test_html_and_json_export_offline_and_xss_safe():
    assessment = _sample_assessment(target="<script>alert('xss')</script>.exe")
    raw_json = export_assessment_json(assessment)
    parsed = json.loads(raw_json)
    assert parsed["verdict"] == "no_known_threats"
    assert parsed["disclaimer"] == PERMANENT_DISCLAIMER

    html_doc = export_assessment_html(assessment)
    assert PERMANENT_DISCLAIMER in html_doc
    assert "<script>alert('xss')</script>" not in html_doc
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_doc
    # Zero external http:// or https:// asset references
    assert not re.search(r"https?://", html_doc, flags=re.IGNORECASE)
