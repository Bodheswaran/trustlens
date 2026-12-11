"""Tests for SBOM generator/UI polish and signed demo CVE pack generator."""

from __future__ import annotations

import json
import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from scripts.generate_demo_pack import generate_demo_packs
from scripts.generate_sbom import generate_project_sbom
from trustlens.api.main import create_app


def test_generated_project_sbom_has_root_metadata_and_licenses(tmp_path: Path):
    out_sbom = tmp_path / "trustlens.cdx.json"
    generate_project_sbom(output_path=out_sbom)
    doc = json.loads(out_sbom.read_text(encoding="utf-8"))

    root_comp = doc["metadata"]["component"]
    assert root_comp["name"] == "trustlens"
    assert root_comp["version"] == "0.1.0"
    assert root_comp["purl"] == "pkg:pypi/trustlens@0.1.0"

    by_name = {c["name"]: c for c in doc["components"]}
    assert "fastapi" in by_name
    assert by_name["fastapi"]["licenses"]

    # Also verify committed root trustlens.cdx.json matches
    root_doc = json.loads(Path("trustlens.cdx.json").read_text(encoding="utf-8"))
    assert root_doc["metadata"]["component"]["purl"] == "pkg:pypi/trustlens@0.1.0"


def test_demo_pack_import_flips_compliance_and_rejects_tampered(tmp_path: Path, monkeypatch):
    keys_dir = tmp_path / "trusted_keys"
    demo_dir = tmp_path / "demo_packs"
    paths = generate_demo_packs(output_dir=demo_dir, trusted_keys_dir=keys_dir)

    assert paths["public_key"].exists()
    assert paths["valid_pack"].exists()
    assert paths["tampered_pack"].exists()

    # Ensure shipped demo files also exist at expected workspace locations
    assert Path("data/packs/trusted_keys/demo-key.pem").exists()
    assert Path("data/packs/demo/demo_cve_pack.zip").exists()
    assert Path("data/packs/demo/tampered_demo_pack.json").exists()

    sbom_file = tmp_path / "sample.cdx.json"
    sbom_file.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "widget-lib",
                        "version": "1.2.0",
                        "purl": "pkg:pypi/widget-lib@1.2.0",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    token = "demo-pack-token"
    app = create_app(
        db_path=tmp_path / "demo.sqlite",
        packs_root=tmp_path / "packs_state",
        trusted_keys_dir=keys_dir,
        session_token=token,
        pool_size=2,
    )

    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        hdrs = {"X-TrustLens-Token": token}
        valid_pack_hash = hashlib.sha256(paths["valid_pack"].read_bytes()).hexdigest()
        monkeypatch.setattr(
            app.state.pack_manager,
            "_read_pack_bundle",
            lambda *_args, **_kwargs: pytest.fail("API must not parse the imported archive"),
        )

        # Before importing CVE pack, SBOM scan leaves vulnerability controls Not assessed
        r_sbom1 = client.post("/api/scan/sbom", json={"path": str(sbom_file)}, headers=hdrs)
        assert r_sbom1.status_code == 200
        comp_before = client.post("/api/compliance/map", json={"assessment_ids": []}, headers=hdrs).json()
        vuln_before = {
            c["control_id"]: c["status"]
            for fw in comp_before["frameworks"].values()
            for c in fw["controls"]
            if c["control_id"] in {"CIS-7.1", "ID.RA-01", "A.8.8"}
        }
        assert set(vuln_before.values()) == {"Not assessed"}

        # Tampered pack copy must be rejected with 400
        r_bad = client.post(
            "/api/packs/import",
            json={"path": str(paths["tampered_pack"])},
            headers=hdrs,
        )
        assert r_bad.status_code == 400
        assert "hash mismatch" in r_bad.json()["detail"].lower()

        # Valid demo pack imports cleanly and flips vulnerability controls out of Not assessed
        r_ok = client.post(
            "/api/packs/import",
            json={"path": str(paths["valid_pack"])},
            headers=hdrs,
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["imported"] is True
        assert hashlib.sha256(paths["valid_pack"].read_bytes()).hexdigest() == valid_pack_hash

        r_sbom2 = client.post("/api/scan/sbom", json={"path": str(sbom_file)}, headers=hdrs)
        assert r_sbom2.status_code == 200
        obs2 = r_sbom2.json()["assessment"]["observations"][0]["normalized_value"]
        assert obs2["cve_packs_loaded"] == 1
        assert "CVE-2026-9001" in obs2["structured_components"][0]["match_status"]

        comp_after = client.post("/api/compliance/map", json={"assessment_ids": []}, headers=hdrs).json()
        vuln_after = {
            c["control_id"]: c["status"]
            for fw in comp_after["frameworks"].values()
            for c in fw["controls"]
            if c["control_id"] in {"CIS-7.1", "ID.RA-01", "A.8.8"}
        }
        assert all(st != "Not assessed" for st in vuln_after.values())
        assert set(vuln_after.values()) == {"Gap observed"}


def test_sbom_ui_warning_suppression_humanization_and_settings_link(tmp_path: Path):
    token = "sbom-ui-check"
    app = create_app(db_path=tmp_path / "ui.sqlite", session_token=token, pool_size=1)
    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        index_html = client.get("/").text
        app_js = client.get("/static/app.js").text

        assert 'id="sbom-goto-settings-link"' in index_html
        assert "parseFailed" in app_js
        assert "items.length === 0" in app_js
        assert "humanizeSbomMatchStatus" in app_js
        assert "formatSbomStatusLine" in app_js
        assert "Not checked (no CVE pack loaded)" in app_js
        assert 'switchTab("settings")' in app_js
