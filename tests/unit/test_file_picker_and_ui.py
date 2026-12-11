"""Tests for native file/folder browse endpoint, double-click launcher, and animated UI assets."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from trustlens.api.file_picker import PICKER_FILTERS
from trustlens.api.main import create_app


def test_browse_dialog_endpoint_security_and_mock_picker(tmp_path: Path):
    token = "picker-test-token"
    app = create_app(db_path=tmp_path / "picker.sqlite", session_token=token, pool_size=1)
    calls: list[tuple[str, str]] = []

    def fake_picker(*, kind: str, lens: str = "all") -> dict[str, object]:
        calls.append((kind, lens))
        return {"cancelled": False, "path": r"C:\Users\Public\sample.exe"}

    app.state.picker_fn = fake_picker

    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        # Unauthenticated rejected
        assert client.post("/api/dialog/browse", json={"kind": "file", "lens": "download"}).status_code == 401

        hdrs = {"X-TrustLens-Token": token, "Origin": "http://127.0.0.1:8745"}
        r_file = client.post("/api/dialog/browse", json={"kind": "file", "lens": "download"}, headers=hdrs)
        assert r_file.status_code == 200
        assert r_file.json() == {"cancelled": False, "path": r"C:\Users\Public\sample.exe"}

        r_folder = client.post("/api/dialog/browse", json={"kind": "folder", "lens": "folder"}, headers=hdrs)
        assert r_folder.status_code == 200

        # Invalid kind rejected cleanly
        assert client.post("/api/dialog/browse", json={"kind": "registry", "lens": "download"}, headers=hdrs).status_code == 422

        # Verify updated UI still loads cleanly offline with zero external CDNs
        for ui_path in ("/", "/static/style.css", "/static/impact_map.js", "/static/graph_view.js", "/static/app.js"):
            resp = client.get(ui_path)
            assert resp.status_code == 200
            cleaned = resp.text.replace("http://www.w3.org/2000/svg", "")
            assert not re.search(r"https?://", cleaned, flags=re.IGNORECASE)

    assert calls == [("file", "download"), ("folder", "folder")]
    assert "download" in PICKER_FILTERS and "document" in PICKER_FILTERS and "sbom" in PICKER_FILTERS
    assert Path("Start_TrustLens.bat").exists()


def test_simple_view_grouping_labels_host_copy_and_severity_borders(tmp_path: Path):
    token = "ui-polish-token"
    app = create_app(db_path=tmp_path / "ui_polish.sqlite", session_token=token, pool_size=1)
    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        hdrs = {"X-TrustLens-Token": token, "Origin": "http://127.0.0.1:8745"}

        # /api/ui/labels exposes plain-English not_checked dictionary
        labels_resp = client.get("/api/ui/labels", headers=hdrs)
        assert labels_resp.status_code == 200
        labels_dict = labels_resp.json()["not_checked_labels"]
        assert "packet_payload_capture" in labels_dict
        assert "process_memory_forensics" in labels_dict
        assert "kernel_threads" in labels_dict

        # Scan endpoints return humanized not_checked_labels while keeping raw assessment.not_checked
        net_resp = client.post("/api/scan/network", headers=hdrs)
        assert net_resp.status_code == 200
        net_data = net_resp.json()
        assert "packet_payload_capture" in net_data["assessment"]["not_checked"]
        assert net_data["not_checked_labels"]["packet_payload_capture"] == labels_dict["packet_payload_capture"]

        # Verify UI JS & CSS contain grouping, host-lens profile hiding, lens-aware copy, and severity border rules
        app_js = client.get("/static/app.js").text
        style_css = client.get("/static/style.css").text
        index_html = client.get("/").text

        assert "groupFindingsForSimpleView" in app_js
        assert "count-badge" in app_js
        assert "VERDICT_COPY_HOST" in app_js
        assert "HOST_LENSES" in app_js
        assert "renderSettingsCards" in app_js
        assert "renderHistoryRows" in app_js
        assert "renderSbomInventory" in app_js
        assert 'id="profile-wrap"' in index_html
        assert 'id="settings-status-cards"' in index_html
        assert 'id="settings-tech-json-wrap"' in index_html
        assert 'id="import-pack-btn"' in index_html
        assert 'id="history-filter-input"' in index_html
        assert 'id="export-compliance-html-btn"' in index_html
        assert 'id="sbom-cve-warning"' in index_html
        assert 'id="sbom-pack-provenance"' in index_html
        assert 'id="cases-empty-guide"' in index_html
        assert ".verdict-card.sev-medium { border-left-color: var(--warn); }" in style_css
        assert ".verdict-card.sev-high,\n.verdict-card.sev-critical { border-left-color: var(--danger); }" in style_css or ".verdict-card.sev-critical { border-left-color: var(--danger); }" in style_css

        graph_js = client.get("/static/graph_view.js").text
        assert "computeThreeColumnLayout" in graph_js
        assert "endpoint_host" in graph_js
        assert "wrapLabelLines" in graph_js
        assert "graph-inspector" in graph_js
        assert "node-cat-" in graph_js
        assert "graph-edge-pill" in graph_js
        assert "graph-legend-header" in graph_js
        assert ".graph-inspector {" in style_css
        assert ".graph-edge-pill-bg {" in style_css
        assert ".node-cat-rule .graph-node" in style_css
        assert "sbom-pack-provenance" in app_js
