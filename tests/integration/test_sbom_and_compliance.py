"""Integration tests for Milestone 8 SBOM Analysis & Compliance Evidence Mapping."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from trustlens.api.main import create_app
from trustlens.core.schemas import (
    Assessment,
    CollectionStatus,
    Confidence,
    Finding,
    ImpactZone,
    Observation,
    Severity,
    Verdict,
    WhyItMatters,
)
from trustlens.engines.compliance.mapper import (
    COMPLIANCE_DISCLAIMER,
    ComplianceMapper,
    ComplianceStatus,
)
from trustlens.engines.sbom.analyzer import (
    SbomAnalyzer,
    export_cyclonedx_json,
    export_spdx_json,
)
from trustlens.engines.vulnerability.matcher import OfflineCveMatcher
from trustlens.workers.pool import WorkerPool


def test_sbom_spdx_cyclonedx_import_export_and_dep_path_tracing(tmp_path: Path):
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo-app",
        "documentDescribes": ["SPDXRef-App"],
        "packages": [
            {"SPDXID": "SPDXRef-App", "name": "demo-app", "versionInfo": "1.0.0"},
            {"SPDXID": "SPDXRef-Mid", "name": "http-wrapper", "versionInfo": "0.5.0", "licenseConcluded": "MIT"},
            {
                "SPDXID": "SPDXRef-Leaf",
                "name": "widget-lib",
                "versionInfo": "1.4.0",
                "licenseConcluded": "Apache-2.0",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/widget-lib@1.4.0",
                    }
                ],
                "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}],
            },
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Mid"},
            {"spdxElementId": "SPDXRef-Mid", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Leaf"},
        ],
    }
    spdx_file = tmp_path / "app.spdx.json"
    spdx_file.write_text(json.dumps(spdx), encoding="utf-8")

    matcher = OfflineCveMatcher(
        cve_records=[
            {
                "cve_id": "CVE-2026-0001",
                "vendor": "acme",
                "product": "widget-lib",
                "purl_prefix": "pkg:pypi/widget-lib",
                "min_version": "1.0.0",
                "max_version_exclusive": "2.0.0",
                "severity": "high",
                "source_record": "NVD-001",
            }
        ],
        pack_id="cve-test",
        pack_version="1.0.0",
    )

    with WorkerPool(pool_size=2, timeout_seconds=10.0) as pool:
        analyzer = SbomAnalyzer(worker_pool=pool, cve_matcher=matcher)
        res = analyzer.inspect_sbom(spdx_file)

    assert res.verdict == Verdict.UNVERIFIED
    assert res.severity == Severity.HIGH
    assert len(res.findings) == 1
    assert res.findings[0].rule_id == "SBOM-001"
    paths = res.observations[0].normalized_value["cve_matches"][0]["dependency_paths"]
    assert paths == [["SPDXRef-App", "SPDXRef-Mid", "SPDXRef-Leaf"]]

    # Export to CycloneDX and re-import through worker
    comps = res.observations[0].normalized_value["components"]
    edges = res.observations[0].normalized_value["edges"]
    cdx_json = export_cyclonedx_json(document_name="demo-app", components=comps, edges=edges)
    cdx_file = tmp_path / "app.cdx.json"
    cdx_file.write_text(cdx_json, encoding="utf-8")

    with WorkerPool(pool_size=2, timeout_seconds=10.0) as pool:
        analyzer2 = SbomAnalyzer(worker_pool=pool, cve_matcher=matcher)
        res2 = analyzer2.inspect_sbom(cdx_file)
    assert res2.observations[0].normalized_value["sbom_format"] == "CycloneDX"
    assert len(res2.findings) == 1

    spdx_out = export_spdx_json(document_name="demo-app", components=comps, edges=edges)
    assert '"spdxVersion": "SPDX-2.3"' in spdx_out


def test_malformed_deep_and_oversized_sbom_rejected(tmp_path: Path):
    malformed = tmp_path / "bad.sbom.json"
    malformed.write_text("{not valid json", encoding="utf-8")

    # Deeply nested JSON (>64 levels)
    deep_obj: dict = {"spdxVersion": "SPDX-2.3"}
    cur = deep_obj
    for i in range(80):
        cur["nested"] = {}
        cur = cur["nested"]
    deep_file = tmp_path / "deep.sbom.json"
    deep_file.write_text(json.dumps(deep_obj), encoding="utf-8")

    # Oversized SBOM (>20 MB)
    huge_file = tmp_path / "huge.sbom.json"
    huge_file.write_bytes(b'{"spdxVersion":"SPDX-2.3","pad":"' + b"A" * (21 * 1024 * 1024) + b'"}')

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        analyzer = SbomAnalyzer(worker_pool=pool)
        for bad_file in (malformed, deep_file, huge_file):
            res = analyzer.inspect_sbom(bad_file)
            assert res.verdict == Verdict.CANNOT_INSPECT


def test_compliance_mapper_all_five_honest_statuses_and_api_dossier(tmp_path: Path):
    # Endpoint posture with POS-001 (Gap observed), partial Defender (Needs review),
    # clean UAC & services; plus clean process_context so PR.AA-05 has ALL required scopes -> Supported.
    # No vulnerability/sbom scan and 0 CVE packs -> CIS-7.1/ID.RA-01/A.8.8 Not assessed; ISO A.8.14 -> Not applicable.
    posture = Assessment(
        scope="endpoint_posture",
        target="host",
        verdict=Verdict.UNVERIFIED,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        observations=[
            Observation(
                collector_id="posture_firewall",
                observation_type="posture_firewall",
                collection_status=CollectionStatus.COLLECTED,
            ),
            Observation(
                collector_id="posture_defender",
                observation_type="posture_defender",
                collection_status=CollectionStatus.PARTIAL,
            ),
            Observation(
                collector_id="posture_uac",
                observation_type="posture_uac",
                collection_status=CollectionStatus.COLLECTED,
            ),
            Observation(
                collector_id="posture_services",
                observation_type="posture_services",
                collection_status=CollectionStatus.COLLECTED,
            ),
        ],
        findings=[
            Finding(
                rule_id="POS-001",
                lens="endpoint_posture",
                engine="endpoint_posture",
                title="Firewall disabled",
                found="Public firewall off",
                where="host",
                why_it_matters=WhyItMatters(user="u", manager="m", technical="t"),
                impact_zones=[ImpactZone.SYSTEM_POSTURE],
                confidence=Confidence.HIGH,
                severity=Severity.HIGH,
                what_to_do="Enable firewall.",
            )
        ],
    )
    proc_clean = Assessment(
        scope="process_context",
        target="host",
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        observations=[],
        findings=[],
    )

    mapper = ComplianceMapper()
    mapped = mapper.map_assessments([posture, proc_clean], pack_status={"installed_packs": []})
    assert mapped["disclaimer"] == COMPLIANCE_DISCLAIMER
    all_statuses = {
        ctrl["status"]
        for fw in mapped["frameworks"].values()
        for ctrl in fw["controls"]
    }
    assert all_statuses == {
        ComplianceStatus.SUPPORTED.value,
        ComplianceStatus.GAP_OBSERVED.value,
        ComplianceStatus.NOT_ASSESSED.value,
        ComplianceStatus.NOT_APPLICABLE.value,
        ComplianceStatus.NEEDS_REVIEW.value,
    }

    # Test API endpoints, SBOM structured inventory with 0 CVE packs, Compliance dossier, and Pack import
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from trustlens.updates.pack_manager import build_signed_pack

    priv = Ed25519PrivateKey.generate()
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    (keys_dir / "release.pem").write_bytes(
        priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    token = "m8-token"
    app = create_app(
        db_path=tmp_path / "m8.sqlite",
        packs_root=tmp_path / "packs",
        trusted_keys_dir=keys_dir,
        session_token=token,
        pool_size=2,
    )
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "library",
                "name": "widget-lib",
                "version": "1.2.0",
                "purl": "pkg:pypi/widget-lib@1.2.0",
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
            }
        ],
    }
    sbom_path = tmp_path / "bom.json"
    sbom_path.write_text(json.dumps(cdx), encoding="utf-8")

    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        hdrs = {"X-TrustLens-Token": token}
        r_sbom = client.post("/api/scan/sbom", json={"path": str(sbom_path)}, headers=hdrs)
        assert r_sbom.status_code == 200
        sbom_body = r_sbom.json()
        a_id = sbom_body["assessment"]["id"]
        assert "offline_cve_matching" in sbom_body["assessment"]["not_checked"]
        obs_val = sbom_body["assessment"]["observations"][0]["normalized_value"]
        assert obs_val["cve_packs_loaded"] == 0
        assert obs_val["structured_components"][0]["name"] == "widget-lib"
        assert obs_val["structured_components"][0]["license"] == "MIT"
        assert "not_checked" in obs_val["structured_components"][0]["match_status"]

        r_comp = client.post("/api/compliance/map", json={"assessment_ids": [a_id]}, headers=hdrs)
        assert r_comp.status_code == 200
        assert r_comp.json()["disclaimer"] == COMPLIANCE_DISCLAIMER

        r_comp_dos = client.get("/api/compliance/dossier?format=html", headers=hdrs)
        assert r_comp_dos.status_code == 200
        assert "Compliance Evidence Mapping" in r_comp_dos.text
        assert not re.search(r"https?://", r_comp_dos.text, flags=re.IGNORECASE)

        # Import a signed CVE pack via /api/packs/import and verify SBOM matches it
        cve_feed = json.dumps(
            {
                "cves": [
                    {
                        "cve_id": "CVE-2026-4242",
                        "vendor": "acme",
                        "product": "widget-lib",
                        "purl_prefix": "pkg:pypi/widget-lib",
                        "min_version": "1.0.0",
                        "max_version_exclusive": "2.0.0",
                        "severity": "high",
                        "source_record": "NVD-4242",
                    }
                ]
            }
        ).encode("utf-8")
        pack_zip = tmp_path / "offline-cve.zip"
        build_signed_pack(
            output_zip=pack_zip,
            pack_id="offline-cve",
            pack_version="1.0.0",
            payload_files={"cve_feed.json": cve_feed},
            private_key=priv,
            key_id="release",
        )
        r_imp = client.post("/api/packs/import", json={"path": str(pack_zip)}, headers=hdrs)
        assert r_imp.status_code == 200
        assert r_imp.json()["imported"] is True

        r_sbom2 = client.post("/api/scan/sbom", json={"path": str(sbom_path)}, headers=hdrs)
        assert r_sbom2.status_code == 200
        obs2 = r_sbom2.json()["assessment"]["observations"][0]["normalized_value"]
        assert obs2["cve_packs_loaded"] == 1
        assert "CVE-2026-4242" in obs2["structured_components"][0]["match_status"]

        r_case = client.post("/api/cases", json={"title": "SBOM Case", "assessment_ids": [a_id]}, headers=hdrs)
        cid = r_case.json()["case"]["id"]
        r_dos = client.get(f"/api/cases/{cid}/dossier?format=html", headers=hdrs)
        assert r_dos.status_code == 200
        assert "Compliance Evidence Mapping" in r_dos.text
        assert not re.search(r"https?://", r_dos.text, flags=re.IGNORECASE)


def test_compliance_epistemic_guardrails_zero_cve_packs_and_partial_scopes():
    mapper = ComplianceMapper()

    # (a) Even with clean vulnerability_cve + sbom_supply_chain assessments,
    # 0 installed CVE packs must NEVER mark CIS-7.1, ID.RA-01, or A.8.8 Supported.
    vuln_clean = Assessment(
        scope="vulnerability_cve",
        target="inv",
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.INFO,
        confidence=Confidence.LOW,
    )
    sbom_clean = Assessment(
        scope="sbom_supply_chain",
        target="bom.json",
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.INFO,
        confidence=Confidence.LOW,
    )
    mapped_no_pack = mapper.map_assessments(
        [vuln_clean, sbom_clean], pack_status={"installed_packs": []}
    )
    vuln_controls = {
        c["control_id"]: c
        for fw in mapped_no_pack["frameworks"].values()
        for c in fw["controls"]
        if c["control_id"] in {"CIS-7.1", "ID.RA-01", "A.8.8"}
    }
    assert len(vuln_controls) == 3
    for cid, ctrl in vuln_controls.items():
        assert ctrl["status"] == ComplianceStatus.NOT_ASSESSED.value, cid
        assert "no offline cve" in ctrl["rationale"].lower()

    # (b) Unrun lenses return Not assessed; partial scopes return Needs review (never Supported).
    posture_only = Assessment(
        scope="endpoint_posture",
        target="host",
        verdict=Verdict.NO_KNOWN_THREATS,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        observations=[
            Observation(
                collector_id="posture_uac",
                observation_type="posture_uac",
                collection_status=CollectionStatus.COLLECTED,
            ),
            Observation(
                collector_id="posture_services",
                observation_type="posture_services",
                collection_status=CollectionStatus.COLLECTED,
            ),
        ],
    )
    mapped_partial = mapper.map_assessments([posture_only], pack_status={"installed_packs": []})
    all_ctrls = {
        c["control_id"]: c
        for fw in mapped_partial["frameworks"].values()
        for c in fw["controls"]
    }
    # PR.AA-05 requires [endpoint_posture, process_context]; only endpoint_posture ran -> Needs review
    assert all_ctrls["PR.AA-05"]["status"] == ComplianceStatus.NEEDS_REVIEW.value
    # CIS-2.3 requires [download_lens, folder_lens, process_context]; none ran -> Not assessed
    assert all_ctrls["CIS-2.3"]["status"] == ComplianceStatus.NOT_ASSESSED.value
    # CIS-10.1 requires ONLY [endpoint_posture], which ran cleanly -> Supported
    assert all_ctrls["CIS-10.1"]["status"] == ComplianceStatus.SUPPORTED.value


def test_sbom_with_active_cve_pack_transitions_vuln_controls_out_of_needs_review(tmp_path: Path):
    """Running an SBOM scan with an active valid CVE pack satisfies offline CVE matching coverage."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from trustlens.updates.pack_manager import build_signed_pack

    priv = Ed25519PrivateKey.generate()
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    (keys_dir / "cve-k1.pem").write_bytes(
        priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    cve_feed = json.dumps(
        {
            "cves": [
                {
                    "cve_id": "CVE-2026-9001",
                    "vendor": "acme",
                    "product": "widget-lib",
                    "purl_prefix": "pkg:pypi/widget-lib",
                    "min_version": "1.0.0",
                    "max_version_exclusive": "2.0.0",
                    "severity": "high",
                    "source_record": "DEMO-2026-9001",
                }
            ]
        }
    ).encode("utf-8")
    pack_zip = tmp_path / "demo-offline-cve.zip"
    build_signed_pack(
        output_zip=pack_zip,
        pack_id="demo-offline-cve",
        pack_version="1.0.0",
        payload_files={"cve_feed.json": cve_feed},
        private_key=priv,
        key_id="cve-k1",
    )

    clean_sbom = tmp_path / "clean.cdx.json"
    clean_sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "urllib3",
                        "version": "2.2.2",
                        "purl": "pkg:pypi/urllib3@2.2.2",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    vuln_sbom = tmp_path / "vuln.cdx.json"
    vuln_sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "widget-lib",
                        "version": "1.4.2",
                        "purl": "pkg:pypi/widget-lib@1.4.2",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    token = "comp-cve-token"
    app = create_app(
        db_path=tmp_path / "comp_cve.sqlite",
        packs_root=tmp_path / "packs",
        trusted_keys_dir=keys_dir,
        session_token=token,
        pool_size=1,
    )
    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        hdrs = {"X-TrustLens-Token": token}
        assert client.post("/api/packs/import", json={"path": str(pack_zip)}, headers=hdrs).status_code == 200

        # Case 1: Clean SBOM with active CVE pack -> Supported (never Needs review)
        r_clean = client.post("/api/scan/sbom", json={"path": str(clean_sbom)}, headers=hdrs)
        assert r_clean.status_code == 200
        a_clean = r_clean.json()["assessment"]
        assert "offline_cve_matching" in a_clean["coverage"]["checks_passed"]
        assert a_clean["pack_versions"] == {"demo-offline-cve": "1.0.0"}

        comp_clean = client.post(
            "/api/compliance/map",
            json={"assessment_ids": [a_clean["id"]]},
            headers=hdrs,
        ).json()
        ctrls_clean = {
            c["control_id"]: c
            for fw in comp_clean["frameworks"].values()
            for c in fw["controls"]
            if c["control_id"] in {"CIS-7.1", "ID.RA-01", "A.8.8"}
        }
        for cid, ctrl in ctrls_clean.items():
            assert ctrl["status"] == ComplianceStatus.SUPPORTED.value, cid
            assert "demo-offline-cve" in ctrl["rationale"]

        dossier_response = client.get("/api/compliance/dossier?format=json", headers=hdrs)
        assert dossier_response.status_code == 200
        dossier = json.loads(dossier_response.text)
        dossier_controls = {
            control["control_id"]: control
            for framework in dossier["frameworks"].values()
            for control in framework["controls"]
            if control["control_id"] in {"CIS-7.1", "ID.RA-01", "A.8.8"}
        }
        assert set(dossier_controls) == {"CIS-7.1", "ID.RA-01", "A.8.8"}
        for control_id, control in dossier_controls.items():
            assert control["status"] == ComplianceStatus.SUPPORTED.value, control_id
            assert "demo-offline-cve" in control["rationale"]
            assert "1.0.0" in control["rationale"]

        # Case 2: Vulnerable SBOM with CVE hit -> Gap observed (not Needs review)
        r_vuln = client.post("/api/scan/sbom", json={"path": str(vuln_sbom)}, headers=hdrs)
        assert r_vuln.status_code == 200
        a_vuln_id = r_vuln.json()["assessment"]["id"]
        comp_vuln = client.post(
            "/api/compliance/map",
            json={"assessment_ids": [a_vuln_id]},
            headers=hdrs,
        ).json()
        ctrls_vuln = {
            c["control_id"]: c
            for fw in comp_vuln["frameworks"].values()
            for c in fw["controls"]
            if c["control_id"] in {"CIS-7.1", "ID.RA-01", "A.8.8"}
        }
        for cid, ctrl in ctrls_vuln.items():
            assert ctrl["status"] == ComplianceStatus.GAP_OBSERVED.value, cid
            assert "demo-offline-cve" in ctrl["rationale"]

        dossier_response = client.get("/api/compliance/dossier?format=json", headers=hdrs)
        assert dossier_response.status_code == 200
        dossier = json.loads(dossier_response.text)
        assert set(dossier["assessment_ids"]) == {a_clean["id"], a_vuln_id}
        generated_at = datetime.fromisoformat(dossier["generated_at"].replace("Z", "+00:00"))
        assert generated_at.tzinfo is not None and generated_at.utcoffset() == timezone.utc.utcoffset(generated_at)
