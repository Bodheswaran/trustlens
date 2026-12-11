"""Generate Ed25519-signed demo offline CVE packs, tampered pack, and synthetic test SBOM.

Creates:
- External trust-anchor public key: data/packs/trusted_keys/demo-key.pem
- Valid signed demo pack v1.0.0 (.zip): data/packs/demo/demo_cve_pack.zip
- Valid signed demo update v1.0.1 (.zip): data/packs/demo/demo_cve_pack_v1_0_1.zip
- Deliberately tampered copy (.json): data/packs/demo/tampered_demo_pack.json
- Synthetic vulnerable CycloneDX SBOM (.json): data/packs/demo/demo_vulnerable.cdx.json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from trustlens.updates.pack_manager import build_signed_json_pack, build_signed_pack


def generate_demo_packs(
    *,
    output_dir: Path = ROOT / "data" / "packs" / "demo",
    trusted_keys_dir: Path = ROOT / "data" / "packs" / "trusted_keys",
) -> dict[str, Path]:
    """Generate signed v1.0.0 & v1.0.1 demo CVE packs, tampered copy, public key, and demo SBOM."""
    output_dir.mkdir(parents=True, exist_ok=True)
    trusted_keys_dir.mkdir(parents=True, exist_ok=True)

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_key_path = trusted_keys_dir / "demo-key.pem"
    pub_key_path.write_bytes(
        pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    demo_cves = [
        {
            "cve_id": "CVE-2026-9001",
            "vendor": "acme",
            "product": "widget-lib",
            "purl_prefix": "pkg:pypi/widget-lib",
            "min_version": "1.0.0",
            "max_version_exclusive": "2.0.0",
            "severity": "high",
            "source_record": "DEMO-SYNTH-2026-9001",
            "summary": "Synthetic test CVE for demo SBOM component widget-lib (< 2.0.0).",
        },
        {
            "cve_id": "CVE-2023-36464",
            "vendor": "py-pdf",
            "product": "pypdf",
            "purl_prefix": "pkg:pypi/pypdf",
            "min_version": "1.0.0",
            "max_version_exclusive": "3.17.0",
            "severity": "medium",
            "source_record": "DEMO-HIST-2023-36464",
            "summary": "Historical pypdf resource-exhaustion reference entry (< 3.17.0).",
        },
    ]

    demo_feed_v100 = {
        "feed_name": "TrustLens Synthetic & Historical Demo CVE Pack",
        "feed_version": "1.0.0",
        "disclaimer": "Demo offline intelligence pack for local testing only.",
        "cves": demo_cves,
    }
    demo_feed_v101 = {
        "feed_name": "TrustLens Synthetic & Historical Demo CVE Pack (Update 1.0.1)",
        "feed_version": "1.0.1",
        "disclaimer": "Demo offline intelligence pack update for local verification and rollback testing.",
        "cves": demo_cves,
    }
    feed_v100_bytes = json.dumps(demo_feed_v100, indent=2).encode("utf-8")
    feed_v101_bytes = json.dumps(demo_feed_v101, indent=2).encode("utf-8")
    expires = datetime.now(timezone.utc) + timedelta(days=365)

    valid_zip = output_dir / "demo_cve_pack.zip"
    build_signed_pack(
        output_zip=valid_zip,
        pack_id="demo-offline-cve",
        pack_version="1.0.0",
        payload_files={"cve_feed.json": feed_v100_bytes},
        private_key=priv,
        key_id="demo-key",
        expires_at=expires,
    )

    update_zip = output_dir / "demo_cve_pack_v1_0_1.zip"
    build_signed_pack(
        output_zip=update_zip,
        pack_id="demo-offline-cve",
        pack_version="1.0.1",
        payload_files={"cve_feed.json": feed_v101_bytes},
        private_key=priv,
        key_id="demo-key",
        expires_at=expires,
    )

    # Create signed JSON bundle and deliberately tamper with the payload after signing
    tampered_json = output_dir / "tampered_demo_pack.json"
    build_signed_json_pack(
        output_json=tampered_json,
        pack_id="demo-offline-cve",
        pack_version="1.0.0",
        payload_files={"cve_feed.json": feed_v100_bytes},
        private_key=priv,
        key_id="demo-key",
        expires_at=expires,
    )
    bundle = json.loads(tampered_json.read_text(encoding="utf-8"))
    bundle["files"]["cve_feed.json"] = bundle["files"]["cve_feed.json"].replace(
        "CVE-2026-9001", "CVE-2026-TAMPERED"
    )
    tampered_json.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    # Safe synthetic CycloneDX 1.5 SBOM triggering exact CVE-2026-9001 match on widget-lib@1.4.2
    demo_sbom = output_dir / "demo_vulnerable.cdx.json"
    sbom_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "bom-ref": "demo-app@1.0.0",
                "name": "demo-app",
                "version": "1.0.0",
                "purl": "pkg:generic/demo-app@1.0.0",
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "widget-lib@1.4.2",
                "name": "widget-lib",
                "version": "1.4.2",
                "publisher": "acme",
                "purl": "pkg:pypi/widget-lib@1.4.2",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "bom-ref": "urllib3@2.2.2",
                "name": "urllib3",
                "version": "2.2.2",
                "purl": "pkg:pypi/urllib3@2.2.2",
                "licenses": [{"license": {"id": "MIT"}}],
            },
        ],
        "dependencies": [
            {"ref": "demo-app@1.0.0", "dependsOn": ["widget-lib@1.4.2", "urllib3@2.2.2"]},
            {"ref": "widget-lib@1.4.2", "dependsOn": []},
            {"ref": "urllib3@2.2.2", "dependsOn": []},
        ],
    }
    demo_sbom.write_text(json.dumps(sbom_payload, indent=2), encoding="utf-8")

    return {
        "public_key": pub_key_path,
        "valid_pack": valid_zip,
        "update_pack": update_zip,
        "tampered_pack": tampered_json,
        "vulnerable_sbom": demo_sbom,
    }


if __name__ == "__main__":
    paths = generate_demo_packs()
    print(json.dumps({k: str(v) for k, v in paths.items()}, indent=2))
