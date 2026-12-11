"""Integration tests for Milestone 6 bounded relationship graph, timeline diffs, and case dossiers."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from trustlens.api.main import create_app
from trustlens.core.branding import PERMANENT_DISCLAIMER
from trustlens.core.schemas import (
    Assessment,
    Asset,
    AssetHashes,
    AssetType,
    CollectionStatus,
    Confidence,
    EpistemicLabel,
    Finding,
    ImpactZone,
    Observation,
    Relationship,
    Severity,
    Verdict,
    WhyItMatters,
)
from trustlens.engines.investigation.cases import CaseManager, diff_assessments_timeline
from trustlens.engines.relationship_graph.graph import (
    MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES,
    build_relationship_graph,
)
from trustlens.reporting.export import export_case_dossier_html, export_case_dossier_json
from trustlens.storage.db import TrustLensDB


def test_bounded_graph_caps_and_epistemic_labels():
    # Build >150 assets and >250 relationships including derived/hypothesized edges
    assets = [
        Asset(
            asset_type=AssetType.FILE,
            name=f"file_{i}.exe",
            hashes=AssetHashes(sha256=f"{i:064x}"),
            collection_source="test",
        )
        for i in range(150)
    ]
    rels = [
        Relationship(
            source_asset_id=assets[0].id,
            target_asset_id=assets[i].id,
            relationship_type="related_candidate",
            evidence_ref="heuristic:name",
            epistemic_label=EpistemicLabel.HYPOTHESIZED if i % 2 == 0 else EpistemicLabel.DERIVED,
        )
        for i in range(1, 150)
    ]

    # Also test PID reuse observation produces HYPOTHESIZED (never OBSERVED)
    t0 = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
    obs = Observation(
        collector_id="process_context",
        observation_type="process_and_service_snapshot",
        normalized_value={
            "processes": [
                {
                    "pid": 100,
                    "ppid": 200,
                    "name": "child.exe",
                    "start_time": t0.isoformat(),
                    "identity_key": f"100:{t0.isoformat()}",
                    "sockets": [{"laddr": "127.0.0.1:8080"}],
                },
                {
                    "pid": 200,
                    "ppid": 4,
                    "name": "reused.exe",
                    "start_time": (t0 + timedelta(minutes=5)).isoformat(),
                    "identity_key": f"200:{(t0 + timedelta(minutes=5)).isoformat()}",
                    "sockets": [],
                },
            ]
        },
        collection_status=CollectionStatus.COLLECTED,
    )

    a = Assessment(
        scope="process_context",
        target="host",
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        assets=assets,
        observations=[obs],
        relationships=rels,
    )

    graph = build_relationship_graph([a])
    assert len(graph.nodes) <= MAX_GRAPH_NODES
    assert len(graph.edges) <= MAX_GRAPH_EDGES
    assert graph.truncated_nodes > 0

    # Verify hypothesized/derived edges never got promoted to observed
    small_graph = build_relationship_graph(
        [
            Assessment(
                scope="process_context",
                target="host",
                verdict=Verdict.NO_KNOWN_THREATS,
                severity=Severity.INFO,
                confidence=Confidence.MEDIUM,
                observations=[obs],
                relationships=[rels[0]],
            )
        ]
    )
    hyp_edges = [e for e in small_graph.edges if e.relationship_type in ("related_candidate", "reused_ppid_candidate")]
    assert hyp_edges
    assert all(e.epistemic_label != EpistemicLabel.OBSERVED for e in hyp_edges)


def test_incomplete_scan_timeline_diff_never_claims_confirmed_removed():
    t0 = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
    f1 = Finding(
        rule_id="POS-001",
        lens="endpoint_posture",
        engine="endpoint_posture",
        title="Firewall disabled",
        found="Public firewall disabled",
        where="localhost",
        why_it_matters=WhyItMatters(user="u", manager="m", technical="t"),
        impact_zones=[ImpactZone.SYSTEM_POSTURE],
        confidence=Confidence.HIGH,
        severity=Severity.HIGH,
        what_to_do="Enable firewall.",
    )
    prev = Assessment(
        scope="endpoint_posture",
        target="localhost",
        verdict=Verdict.UNVERIFIED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        started_at=t0,
        completed_at=t0 + timedelta(seconds=2),
        findings=[f1],
    )
    curr_partial = Assessment(
        scope="endpoint_posture",
        target="localhost",
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        started_at=t0 + timedelta(minutes=10),
        completed_at=t0 + timedelta(minutes=10, seconds=2),
        errors=["Firewall registry read denied"],
        observations=[
            Observation(
                collector_id="posture_firewall",
                observation_type="posture_firewall",
                collection_status=CollectionStatus.FAILED,
                error_detail="Access denied",
            )
        ],
        findings=[],
    )

    diff = diff_assessments_timeline(prev, curr_partial)
    assert diff["collection_complete"] is False
    assert len(diff["absent_from_current_scan"]) == 1
    item = diff["absent_from_current_scan"][0]
    assert item["status"] == "not_present_in_partial_scan"
    assert "confirmed removed" not in json.dumps(diff).lower()


def test_case_workspace_and_offline_dossier_export(tmp_path: Path):
    db_path = tmp_path / "cases.sqlite"
    token = "case-token"
    app = create_app(db_path=db_path, session_token=token, pool_size=2)
    sample = tmp_path / "doc.txt"
    sample.write_text("Case dossier test payload\n", encoding="utf-8")

    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        hdrs = {"X-TrustLens-Token": token}
        r_scan = client.post("/api/scan/download", json={"path": str(sample)}, headers=hdrs)
        assert r_scan.status_code == 200
        a_id = r_scan.json()["assessment"]["id"]

        r_case = client.post(
            "/api/cases",
            json={"title": "Investigation Alpha", "description": "Testing dossier", "assessment_ids": [a_id]},
            headers=hdrs,
        )
        assert r_case.status_code == 200
        case_id = r_case.json()["case"]["id"]

        r_note = client.post(
            f"/api/cases/{case_id}/notes",
            json={"body": "Verified file origin offline."},
            headers=hdrs,
        )
        assert r_note.status_code == 200
        assert len(r_note.json()["case"]["analyst_notes"]) == 1

        r_html = client.get(f"/api/cases/{case_id}/dossier?format=html", headers=hdrs)
        assert r_html.status_code == 200
        assert PERMANENT_DISCLAIMER in r_html.text
        assert not re.search(r"https?://", r_html.text, flags=re.IGNORECASE)

        r_json = client.get(f"/api/cases/{case_id}/dossier?format=json", headers=hdrs)
        assert r_json.status_code == 200
        parsed = json.loads(r_json.text)
        assert parsed["case"]["title"] == "Investigation Alpha"
        assert parsed["disclaimer"] == PERMANENT_DISCLAIMER


def test_case_json_graph_matches_live_graph_for_sbom_relationships(tmp_path: Path):
    token = "sbom-case-graph-token"
    app = create_app(db_path=tmp_path / "sbom-case.sqlite", session_token=token, pool_size=1)
    sbom_path = tmp_path / "case-graph.cdx.json"
    sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"type": "application", "name": "trustlens", "version": "1.0.0", "bom-ref": "root-ref"}},
                "components": [
                    {"type": "library", "name": "dep-one", "version": "1.0.0", "bom-ref": "dep-one-ref"},
                    {"type": "library", "name": "dep-two", "version": "2.0.0", "bom-ref": "dep-two-ref"},
                ],
                "dependencies": [
                    {"ref": "root-ref", "dependsOn": ["dep-one-ref"]},
                    {"ref": "dep-one-ref", "dependsOn": ["dep-two-ref"]},
                    {"ref": "dep-two-ref", "dependsOn": []},
                ],
            }
        ),
        encoding="utf-8",
    )
    original_hash = hashlib.sha256(sbom_path.read_bytes()).hexdigest()

    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        headers = {"X-TrustLens-Token": token}
        scan = client.post("/api/scan/sbom", json={"path": str(sbom_path)}, headers=headers)
        assert scan.status_code == 200
        assessment_id = scan.json()["assessment"]["id"]
        case_response = client.post(
            "/api/cases",
            json={"title": "SBOM Graph", "assessment_ids": [assessment_id]},
            headers=headers,
        )
        assert case_response.status_code == 200
        case_id = case_response.json()["case"]["id"]

        live = client.get(f"/api/cases/{case_id}", headers=headers)
        dossier_response = client.get(f"/api/cases/{case_id}/dossier?format=json", headers=headers)
        assert live.status_code == dossier_response.status_code == 200
        exported = json.loads(dossier_response.text)
        live_edges = live.json()["graph"]["edges"]
        exported_edges = exported["relationship_graph"]["edges"]
        assert len(exported_edges) == len(live_edges)
        assert {edge["relationship_type"] for edge in exported_edges} >= {"has_sha256", "contains_component", "depends_on"}
        assert any(
            node["metadata"].get("graph_role") == "sbom_root_component"
            for node in live.json()["graph"]["nodes"]
        )

    assert hashlib.sha256(sbom_path.read_bytes()).hexdigest() == original_hash


def test_sbom_graph_emits_contains_component_edges_with_zero_orphan_components():
    """SBOM graphs connect root artifact -> components -> dependencies/CVEs with observed/derived labels."""
    root_asset = Asset(
        asset_type=AssetType.FILE,
        name="demo_vulnerable.cdx.json",
        path="demo_vulnerable.cdx.json",
        hashes=AssetHashes(sha256="a" * 64),
        collection_source="sbom_analyzer",
    )
    comp_app = Asset(
        asset_type=AssetType.SBOM_COMPONENT,
        name="demo-app",
        collection_source="sbom_analyzer",
        metadata={"version": "1.0.0"},
    )
    comp_widget = Asset(
        asset_type=AssetType.SBOM_COMPONENT,
        name="widget-lib",
        collection_source="sbom_analyzer",
        metadata={"version": "1.4.2", "purl": "pkg:pypi/widget-lib@1.4.2"},
    )
    comp_clean = Asset(
        asset_type=AssetType.SBOM_COMPONENT,
        name="urllib3",
        collection_source="sbom_analyzer",
        metadata={"version": "2.2.2"},
    )
    obs = Observation(
        asset_id=root_asset.id,
        collector_id="sbom_worker",
        observation_type="sbom_parsed",
        normalized_value={
            "sbom_format": "CycloneDX",
            "components": [
                {"ref_id": "demo-app@1.0.0", "name": "demo-app"},
                {"ref_id": "widget-lib@1.4.2", "name": "widget-lib"},
                {"ref_id": "urllib3@2.2.2", "name": "urllib3"},
            ],
            "edges": {
                "demo-app@1.0.0": ["widget-lib@1.4.2", "urllib3@2.2.2"],
            },
            "cve_matches": [
                {
                    "cve_id": "CVE-2026-9001",
                    "component": "widget-lib",
                    "version": "1.4.2",
                    "quality": "exact",
                }
            ],
        },
        collection_status=CollectionStatus.COLLECTED,
    )
    sbom_assessment = Assessment(
        scope="sbom_supply_chain",
        target="demo_vulnerable.cdx.json",
        verdict=Verdict.UNVERIFIED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        assets=[root_asset, comp_app, comp_widget, comp_clean],
        observations=[obs],
    )

    graph = build_relationship_graph([sbom_assessment])
    contains_edges = [e for e in graph.edges if e.relationship_type == "contains_component"]
    assert len(contains_edges) == 3
    assert all(e.epistemic_label == EpistemicLabel.OBSERVED for e in contains_edges)
    assert all(e.source == f"asset:{root_asset.id}" for e in contains_edges)

    dep_edges = [e for e in graph.edges if e.relationship_type == "depends_on"]
    assert len(dep_edges) == 2
    assert all(e.epistemic_label == EpistemicLabel.OBSERVED for e in dep_edges)

    cve_edges = [e for e in graph.edges if e.relationship_type == "matched_cve"]
    assert len(cve_edges) == 1
    assert cve_edges[0].epistemic_label == EpistemicLabel.DERIVED
    assert cve_edges[0].target == "cve:CVE-2026-9001"

    connected_nodes = {e.source for e in graph.edges} | {e.target for e in graph.edges}
    component_nodes = [n for n in graph.nodes if n.node_type == AssetType.SBOM_COMPONENT.value]
    assert component_nodes
    assert all(n.id in connected_nodes for n in component_nodes)
