"""Integration tests for Milestone 7 signed intelligence packs and offline CVE matching."""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from trustlens.core.schemas import Severity, Verdict
from trustlens.engines.vulnerability.matcher import (
    MatchQuality,
    OfflineCveMatcher,
)
from trustlens.updates.pack_manager import (
    PackError,
    PackManager,
    build_signed_pack,
)


def _sample_cve_feed_bytes(version_note: str = "v1") -> bytes:
    payload = {
        "feed_version": version_note,
        "cves": [
            {
                "cve_id": "CVE-2026-0001",
                "vendor": "acme",
                "product": "widget-lib",
                "purl_prefix": "pkg:pypi/widget-lib",
                "min_version": "1.0.0",
                "max_version_exclusive": "2.0.0",
                "severity": "high",
                "source_record": f"NVD-LOCAL-{version_note}-001",
                "summary": "Deserialization bug in widget-lib prior to 2.0.0.",
            },
            {
                "cve_id": "CVE-2026-0002",
                "product": "fastzip",
                "min_version": "0.1.0",
                "max_version_exclusive": "1.5.0",
                "severity": "medium",
                "source_record": f"NVD-LOCAL-{version_note}-002",
                "summary": "Path handling issue in fastzip prior to 1.5.0.",
            },
        ],
    }
    return json.dumps(payload).encode("utf-8")


def test_signed_pack_lifecycle_tamper_expiry_downgrade_and_rollback(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    keys_dir = tmp_path / "trusted_keys"
    keys_dir.mkdir()
    (keys_dir / "release-key.pem").write_bytes(
        pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    packs_root = tmp_path / "packs"
    mgr = PackManager.from_key_dir(packs_root=packs_root, trusted_keys_dir=keys_dir)

    # 1. Valid v1.0.0 import
    v1_zip = tmp_path / "cve_v1.zip"
    build_signed_pack(
        output_zip=v1_zip,
        pack_id="offline-cve",
        pack_version="1.0.0",
        payload_files={"cve_feed.json": _sample_cve_feed_bytes("v1")},
        private_key=priv,
        key_id="release-key",
    )
    info1 = mgr.import_pack(v1_zip)
    assert info1.pack_version == "1.0.0"

    # 2. Tampered payload (1 byte flipped in v1.0.1 payload) rejected with hash mismatch
    v101_zip = tmp_path / "cve_v101.zip"
    build_signed_pack(
        output_zip=v101_zip,
        pack_id="offline-cve",
        pack_version="1.0.1",
        payload_files={"cve_feed.json": _sample_cve_feed_bytes("v101")},
        private_key=priv,
        key_id="release-key",
    )
    tampered_zip = tmp_path / "tampered.zip"
    with zipfile.ZipFile(v101_zip, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "cve_feed.json":
                data = data.replace(b"CVE-2026-0001", b"CVE-2026-9999")
            zout.writestr(item.filename, data)
    with pytest.raises(PackError, match="hash mismatch"):
        mgr.import_pack(tampered_zip)

    # 2b. Tampered manifest rejected with Ed25519 signature failure
    tampered_manifest_zip = tmp_path / "tampered_manifest.zip"
    with zipfile.ZipFile(v101_zip, "r") as zin, zipfile.ZipFile(tampered_manifest_zip, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "manifest.json":
                data = data.replace(b"1.0.1", b"1.0.9")
            zout.writestr(item.filename, data)
    with pytest.raises(PackError, match="signature verification failed"):
        mgr.import_pack(tampered_manifest_zip)

    # 3. Expired pack rejected
    expired_zip = tmp_path / "expired.zip"
    build_signed_pack(
        output_zip=expired_zip,
        pack_id="offline-cve",
        pack_version="1.0.5",
        payload_files={"cve_feed.json": _sample_cve_feed_bytes("v105")},
        private_key=priv,
        key_id="release-key",
        expires_at=datetime.now(timezone.utc) - timedelta(days=1),
    )
    with pytest.raises(PackError, match="expired"):
        mgr.import_pack(expired_zip)

    # 4. Pack attempting to bundle a public key / trust anchor rejected
    sneaky_zip = tmp_path / "sneaky.zip"
    build_signed_pack(
        output_zip=sneaky_zip,
        pack_id="offline-cve",
        pack_version="1.0.6",
        payload_files={
            "cve_feed.json": _sample_cve_feed_bytes("v106"),
            "evil.pem": b"FAKE KEY",
        },
        private_key=priv,
        key_id="release-key",
    )
    with pytest.raises(PackError, match="trust anchor"):
        mgr.import_pack(sneaky_zip)

    # 5. Valid upgrade to v1.1.0, downgrade to v1.0.0 rejected, rollback restores v1.0.0
    v2_zip = tmp_path / "cve_v2.zip"
    build_signed_pack(
        output_zip=v2_zip,
        pack_id="offline-cve",
        pack_version="1.1.0",
        payload_files={"cve_feed.json": _sample_cve_feed_bytes("v2")},
        private_key=priv,
        key_id="release-key",
    )
    info2 = mgr.import_pack(v2_zip)
    assert info2.pack_version == "1.1.0"

    with pytest.raises(PackError, match="monotonicity"):
        mgr.import_pack(v1_zip)

    rb = mgr.rollback("offline-cve")
    assert rb.pack_version == "1.0.0"
    active_dir, active_ver = mgr.get_active_pack_dir("offline-cve")  # type: ignore[misc]
    assert active_ver == "1.0.0"
    assert "NVD-LOCAL-v1-001" in (active_dir / "cve_feed.json").read_text(encoding="utf-8")


def test_offline_cve_matcher_quality_tiers_and_non_exploitability(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    packs_root = tmp_path / "packs"
    mgr = PackManager(packs_root=packs_root, trusted_public_keys={"k1": pub})
    pack_zip = tmp_path / "cve.zip"
    build_signed_pack(
        output_zip=pack_zip,
        pack_id="cve-pack",
        pack_version="2.0.0",
        payload_files={"cve_feed.json": _sample_cve_feed_bytes("2.0")},
        private_key=priv,
        key_id="k1",
    )
    info = mgr.import_pack(pack_zip)

    matcher = OfflineCveMatcher.from_pack_dir(
        info.active_dir, pack_id=info.pack_id, pack_version=info.pack_version
    )
    components = [
        {"name": "widget-lib", "vendor": "acme", "version": "1.4.2", "purl": "pkg:pypi/widget-lib@1.4.2"},
        {"name": "fastzip", "version": "1.2.0"},
        {"name": "fastzip-cli", "version": "1.2.0"},
        {"name": "mystery-app"},
    ]
    matches = matcher.match_components(components)
    by_comp = {m.component_name: m for m in matches}

    assert by_comp["widget-lib"].match_quality == MatchQuality.EXACT
    assert by_comp["fastzip"].match_quality == MatchQuality.PROBABLE
    assert by_comp["fastzip-cli"].match_quality == MatchQuality.AMBIGUOUS
    assert by_comp["mystery-app"].match_quality == MatchQuality.INSUFFICIENT_DATA

    assessment = matcher.assess_components(components)
    assert assessment.verdict == Verdict.UNVERIFIED
    assert assessment.severity == Severity.HIGH
    assert assessment.pack_versions == {"cve-pack": "2.0.0"}
    assert all(
        "does not confirm runtime exploitability" in f.why_it_matters.technical.lower()
        for f in assessment.findings
    )


def test_pack_provenance_fields_and_demo_update_bundle(tmp_path: Path):
    from scripts.generate_demo_pack import generate_demo_packs

    paths = generate_demo_packs(
        output_dir=tmp_path / "demo",
        trusted_keys_dir=tmp_path / "trusted_keys",
    )
    assert paths["valid_pack"].exists()
    assert paths["update_pack"].name == "demo_cve_pack_v1_0_1.zip"
    assert paths["update_pack"].exists()
    assert paths["tampered_pack"].exists()
    assert paths["vulnerable_sbom"].name == "demo_vulnerable.cdx.json"
    assert paths["vulnerable_sbom"].exists()

    mgr = PackManager.from_key_dir(
        packs_root=tmp_path / "packs",
        trusted_keys_dir=tmp_path / "trusted_keys",
    )
    mgr.import_pack(paths["valid_pack"])
    mgr.import_pack(paths["update_pack"])

    status = mgr.get_status_report()
    installed = status["installed_packs"]
    assert len(installed) == 1
    entry = installed[0]
    assert entry["pack_id"] == "demo-offline-cve"
    assert entry["pack_version"] == "1.0.1"
    assert entry["previous_version"] == "1.0.0"
    assert entry["rollback_dir"] is not None
    assert entry["signer_key_id"] == "demo-key"
    assert entry["source"] == "demo_cve_pack_v1_0_1.zip"

    # Synthetic vulnerable demo SBOM triggers exact CVE match against demo pack
    matcher = OfflineCveMatcher.from_pack_dir(
        Path(entry["active_dir"]),
        pack_id=entry["pack_id"],
        pack_version=entry["pack_version"],
    )
    sbom_doc = json.loads(paths["vulnerable_sbom"].read_text(encoding="utf-8"))
    hits = [h for h in matcher.match_components(sbom_doc["components"]) if h.match_quality == MatchQuality.EXACT]
    assert any(h.cve_id == "CVE-2026-9001" and h.component_name == "widget-lib" for h in hits)
