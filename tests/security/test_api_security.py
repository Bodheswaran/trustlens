"""Security and API integration tests for localhost API hardening and offline UI assets."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustlens.api.auth import validate_bind_host
from trustlens.api.main import create_app


def test_bind_host_rejects_non_loopback():
    assert validate_bind_host("127.0.0.1") == "127.0.0.1"
    assert validate_bind_host("localhost") == "localhost"
    for bad in ("0.0.0.0", "::", "192.168.1.10", "example.com"):
        with pytest.raises(ValueError):
            validate_bind_host(bad)


def test_api_token_origin_host_hardening_and_offline_ui(tmp_path: Path):
    token = "test-session-token-123456"
    app = create_app(
        db_path=tmp_path / "api_test.sqlite",
        session_token=token,
        pool_size=2,
    )
    sample = tmp_path / "benign.txt"
    sample.write_text("Hello API test\n", encoding="utf-8")

    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        # 1. Unauthenticated /healthz works, but all /api/* require token
        assert client.get("/healthz").status_code == 200
        assert client.get("/api/health").status_code == 401
        assert client.get("/api/history").status_code == 401
        assert client.post("/api/scan/network").status_code == 401
        assert (
            client.get("/api/health", headers={"X-TrustLens-Token": "wrong"}).status_code
            == 401
        )

        # 2. Bad Host header (DNS rebinding defense) -> 403
        assert (
            client.get(
                "/api/health",
                headers={"Host": "evil.attacker.com", "X-TrustLens-Token": token},
            ).status_code
            == 403
        )

        # 3. Bad Origin header (CSRF defense) -> 403
        assert (
            client.post(
                "/api/scan/network",
                headers={"Origin": "https://evil.example", "X-TrustLens-Token": token},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/scan/network",
                headers={"Origin": "null", "X-TrustLens-Token": token},
            ).status_code
            == 403
        )

        # 4. Valid local token + local Origin succeeds
        hdrs = {
            "X-TrustLens-Token": token,
            "Origin": "http://127.0.0.1:8745",
        }
        health = client.get("/api/health", headers=hdrs)
        assert health.status_code == 200
        assert health.json()["workers_active"] == 2

        scan_resp = client.post(
            "/api/scan/download",
            json={"path": str(sample), "purpose_profile": "utility"},
            headers=hdrs,
        )
        assert scan_resp.status_code == 200
        payload = scan_resp.json()
        assessment_id = payload["assessment"]["id"]
        assert len(payload["trace_cards"]) == 3

        # History, HTML/JSON reports, Settings
        hist = client.get("/api/history", headers=hdrs).json()
        assert len(hist["items"]) == 1

        html_rep = client.get(f"/api/report/{assessment_id}?format=html", headers=hdrs)
        assert html_rep.status_code == 200
        assert not re.search(r"https?://", html_rep.text, flags=re.IGNORECASE)

        json_rep = client.get(f"/api/report/{assessment_id}?format=json", headers=hdrs)
        assert json_rep.status_code == 200

        put_set = client.put("/api/settings", json={"purpose_profile": "game"}, headers=hdrs)
        assert put_set.status_code == 200
        assert put_set.json()["purpose_profile"] == "game"

        assert client.delete(f"/api/history/{assessment_id}", headers=hdrs).status_code == 200
        assert client.delete("/api/history", headers=hdrs).status_code == 200

        # 5. All UI static assets load cleanly offline with zero external http/https CDNs
        for ui_path in (
            "/",
            "/static/style.css",
            "/static/impact_map.js",
            "/static/graph_view.js",
            "/static/app.js",
        ):
            r = client.get(ui_path)
            assert r.status_code == 200
            cleaned = r.text.replace("http://www.w3.org/2000/svg", "")
            assert not re.search(r"https?://", cleaned, flags=re.IGNORECASE)
