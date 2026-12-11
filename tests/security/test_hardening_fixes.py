"""Security and reliability regression tests for the six hardening fixes."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from trustlens.api.main import create_app
from trustlens.core.schemas import Assessment, Confidence, Severity, Verdict, utc_now
from trustlens.engines.inspection.download import DownloadLens
from trustlens.engines.sbom.analyzer import SbomAnalyzer
from trustlens.storage.db import TrustLensDB
from trustlens.updates.pack_manager import (
    PackError,
    PackManager,
    build_signed_pack,
    canonical_manifest_bytes,
)
from trustlens.workers import sandboxing
from trustlens.workers.pool import WorkerError, WorkerPool
from trustlens.workers.safe_io import safe_read_readonly


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_keypair(keys_dir: Path, key_id: str = "test-key") -> Ed25519PrivateKey:
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    (keys_dir / f"{key_id}.pem").write_bytes(pub_pem)
    return priv


def test_worker_isolation_status_matches_launch_mode_and_health(tmp_path: Path):
    """Worker isolation status truthfully reports restricted vs fallback modes and /api/health."""
    if sys.platform == "win32":
        with WorkerPool(pool_size=1, prefer_restricted_token=True, timeout_seconds=10.0) as pool:
            statuses = pool.isolation_statuses()
            assert len(statuses) == 1
            st = statuses[0]
            assert st.job_object_active is True
            assert st.ui_restrictions_active is True
            assert st.restricted_token_mode == "restricted_low_integrity"
            assert pool.execute("ping")["pong"] is True

        with WorkerPool(pool_size=1, prefer_restricted_token=False, timeout_seconds=10.0) as pool:
            st = pool.isolation_statuses()[0]
            assert st.restricted_token_mode == "fallback_standard"
            assert st.job_object_active is True
            assert "disabled" in st.notes.lower()

        with patch(
            "trustlens.workers.sandboxing._try_spawn_restricted_low_integrity",
            return_value=(None, "fallback_standard", "simulated CreateProcessAsUserW failure"),
        ):
            with WorkerPool(pool_size=1, prefer_restricted_token=True, timeout_seconds=10.0) as pool:
                st = pool.isolation_statuses()[0]
                assert st.restricted_token_mode == "fallback_standard"
                assert st.job_object_active is True
                assert st.notes == "simulated CreateProcessAsUserW failure"

    app = create_app(
        db_path=tmp_path / "health.sqlite",
        packs_root=tmp_path / "packs",
        trusted_keys_dir=tmp_path / "trusted_keys",
        session_token="test-token-123",
        pool_size=1,
    )
    with TestClient(app, base_url="http://127.0.0.1") as client:
        resp = client.get("/api/health", headers={"x-trustlens-token": "test-token-123"})
        assert resp.status_code == 200
        body = resp.json()
        workers = body["worker_isolation"]
        assert isinstance(workers, list)
        assert len(workers) == 1
        assert "isolation" in workers[0]
        if sys.platform == "win32":
            assert workers[0]["isolation"]["restricted_token_mode"] == "restricted_low_integrity"


def test_worker_large_stderr_drains_without_deadlock():
    """Heavy worker stderr output is drained continuously without hanging or unbounded buffering."""
    with WorkerPool(
        pool_size=1,
        timeout_seconds=10.0,
        extra_env={"TRUSTLENS_ALLOW_TEST_ACTIONS": "1"},
    ) as pool:
        resp = pool.execute("stderr_flood_for_test", {"lines": 600, "line_bytes": 512})
        assert resp["ok"] is True
        assert resp["wrote_lines"] == 600

        diag = pool.worker_diagnostics()
        slot_diag = diag[0]
        assert slot_diag["stderr_buffered_lines"] <= 64
        assert slot_diag["stderr_dropped_lines"] > 0

        # Pool remains responsive after heavy stderr flood
        assert pool.execute("ping")["pong"] is True


def test_large_valid_sbom_returns_bounded_assessment_and_handles_worker_error(tmp_path: Path):
    """A valid 5000-component SBOM stays within worker pipe limits and marks truncation cleanly."""
    components = [
        {
            "type": "library",
            "bom-ref": f"pkg-{i}",
            "name": f"component-{i}",
            "version": "1.2.3",
            "publisher": "A" * 180,
            "purl": f"pkg:pypi/component-{i}@1.2.3",
            "licenses": [{"license": {"id": "MIT"}}],
            "hashes": [{"alg": "SHA-256", "content": f"{i:064x}"}],
        }
        for i in range(5000)
    ]
    dependencies = [
        {"ref": "root-app", "dependsOn": [f"pkg-{i}" for i in range(100)]},
    ] + [{"ref": f"pkg-{i}", "dependsOn": []} for i in range(1500)]
    sbom_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"type": "application", "bom-ref": "root-app", "name": "root-app", "version": "1.0.0"}},
        "components": components,
        "dependencies": dependencies,
    }
    sbom_path = tmp_path / "large_valid.cdx.json"
    sbom_path.write_text(json.dumps(sbom_payload), encoding="utf-8")
    before_hash = _sha256(sbom_path)

    with WorkerPool(pool_size=1, timeout_seconds=15.0) as pool:
        analyzer = SbomAnalyzer(worker_pool=pool, cve_matcher=None, cve_packs_loaded=0)
        assessment = analyzer.inspect_sbom(sbom_path)

    assert _sha256(sbom_path) == before_hash
    assert assessment.verdict != Verdict.CANNOT_INSPECT
    assert "truncated_sbom_components" in assessment.not_checked
    assert "truncated" in assessment.summary.lower()

    obs = assessment.observations[0].normalized_value
    assert obs["total_components"] == 5001  # metadata root-app + 5000 components
    assert obs["returned_components"] <= 500
    assert obs["truncated"] is True
    assert obs["truncation_reason"]

    class _FailingPool:
        def execute(self, action: str, payload: dict | None = None):
            raise WorkerError("simulated pipe failure")

    fallback_assessment = SbomAnalyzer(worker_pool=_FailingPool()).inspect_sbom(sbom_path)  # type: ignore[arg-type]
    assert fallback_assessment.verdict == Verdict.CANNOT_INSPECT
    assert "simulated pipe failure" in fallback_assessment.errors[0]


def test_safe_io_symlink_reparse_and_mid_read_file_change(tmp_path: Path):
    """Single-handle read-only IO rejects symlinks/reparse points and detects mid-read changes."""
    target = tmp_path / "target_sample.bin"
    target.write_bytes(b"Hello safe read-only world!\n" * 100)
    before_hash = _sha256(target)

    # Regular file reads and hashes consistently with source unchanged
    res = safe_read_readonly(target, max_deep_parse_bytes=1024 * 1024, max_hash_bytes=1024 * 1024)
    assert res.ok is True
    assert res.cannot_inspect is False
    assert res.sha256 == before_hash
    assert res.file_changed_during_read is False

    # Symlink rejection (when OS permits symlink creation) + DownloadLens end-to-end check
    link = tmp_path / "symlink_sample.bin"
    try:
        os.symlink(target, link)
    except OSError:
        link_created = False
    else:
        link_created = True

    if link_created:
        sym_res = safe_read_readonly(link, max_deep_parse_bytes=1024 * 1024, max_hash_bytes=1024 * 1024)
        assert sym_res.ok is False
        assert "symlink" in (sym_res.error or "").lower() or "reparse" in (sym_res.error or "").lower()

        with WorkerPool(pool_size=1, timeout_seconds=10.0) as pool:
            lens = DownloadLens(worker_pool=pool)
            sym_assessment = lens.inspect(link)
            assert sym_assessment.verdict == Verdict.CANNOT_INSPECT

    # Deterministic Win32 reparse-point check via BY_HANDLE_FILE_INFORMATION simulation
    if sys.platform == "win32":
        import trustlens.workers.safe_io as safe_io_mod

        orig_get_info = safe_io_mod._kernel32.GetFileInformationByHandle

        def _fake_reparse_info(handle, info_ptr):
            ok = orig_get_info(handle, info_ptr)
            if ok:
                info_ptr._obj.dwFileAttributes |= safe_io_mod.FILE_ATTRIBUTE_REPARSE_POINT
            return ok

        with patch.object(safe_io_mod._kernel32, "GetFileInformationByHandle", side_effect=_fake_reparse_info):
            rep_res = safe_read_readonly(target, max_deep_parse_bytes=1024 * 1024, max_hash_bytes=1024 * 1024)
            assert rep_res.ok is False
            assert "reparse" in (rep_res.error or "").lower()

    # Simulate file growth between initial size and end fstat on the open handle
    orig_fstat = os.fstat

    def _growing_fstat(fd: int):
        st = orig_fstat(fd)
        return os.stat_result(
            (
                st.st_mode,
                st.st_ino,
                st.st_dev,
                st.st_nlink,
                st.st_uid,
                st.st_gid,
                st.st_size + 512,
                st.st_atime,
                st.st_mtime,
                st.st_ctime,
            )
        )

    with patch("trustlens.workers.safe_io.os.fstat", side_effect=_growing_fstat):
        changed_res = safe_read_readonly(target, max_deep_parse_bytes=1024 * 1024, max_hash_bytes=1024 * 1024)
        assert changed_res.ok is True
        assert changed_res.file_changed_during_read is True
        assert changed_res.cannot_inspect is True
        assert changed_res.data is None

    # Same-size rewrites can change metadata while the handle size remains stable.
    fstat_calls = 0

    def _same_size_rewrite_fstat(fd: int):
        nonlocal fstat_calls
        fstat_calls += 1
        st = orig_fstat(fd)
        if fstat_calls == 1:
            return st
        return SimpleNamespace(
            st_size=st.st_size,
            st_mtime_ns=st.st_mtime_ns + 1_000_000,
            st_ctime_ns=st.st_ctime_ns + 1_000_000,
        )

    with patch("trustlens.workers.safe_io.os.fstat", side_effect=_same_size_rewrite_fstat):
        same_size_change = safe_read_readonly(
            target, max_deep_parse_bytes=1024 * 1024, max_hash_bytes=1024 * 1024
        )
    assert same_size_change.file_changed_during_read is True
    assert same_size_change.cannot_inspect is True
    assert same_size_change.data is None

    assert _sha256(target) == before_hash


def test_signed_pack_with_path_like_id_is_rejected(tmp_path: Path):
    """A correctly signed but unsafe pack ID cannot escape the pack directories."""
    private_key = Ed25519PrivateKey.generate()
    pack_path = tmp_path / "unsafe-pack.zip"
    manifest = {
        "pack_id": "../outside",
        "pack_version": "1.0.0",
        "key_id": "test-key",
        "min_schema_version": "1.0.0",
        "max_schema_version": "1.99.99",
        "created_at": "2026-01-01T00:00:00+00:00",
        "expires_at": "2030-01-01T00:00:00+00:00",
        "files": {},
    }
    signature = private_key.sign(canonical_manifest_bytes(manifest)).hex()
    with zipfile.ZipFile(pack_path, "w") as archive:
        archive.writestr("manifest.json", json.dumps(manifest))
        archive.writestr("manifest.sig", signature)

    packs_root = tmp_path / "packs"
    manager = PackManager(
        packs_root=packs_root,
        trusted_public_keys={"test-key": private_key.public_key()},
    )
    with pytest.raises(PackError, match="Invalid pack_id"):
        manager.import_pack(pack_path)
    assert not (tmp_path / "outside").exists()


def test_pack_status_authoritative_and_deterministic_cve_selection(tmp_path: Path):
    """API ignores stale DB pack_status, surfaces corrupt/missing packs, and picks highest CVE version."""
    packs_root = tmp_path / "packs"
    keys_dir = tmp_path / "trusted_keys"
    priv = _make_keypair(keys_dir, "release-key")
    db_path = tmp_path / "packs_test.sqlite"

    # Seed stale phantom pack in SQLite DB while PackManager has zero installed packs
    with TrustLensDB(db_path) as db:
        db.set_setting(
            "pack_status",
            {
                "installed_packs": [{"pack_id": "phantom-db-pack", "pack_version": "9.9.9"}],
                "last_checked": "2026-01-01T00:00:00Z",
            },
        )

    app = create_app(
        db_path=db_path,
        packs_root=packs_root,
        trusted_keys_dir=keys_dir,
        session_token="pack-token",
        pool_size=1,
    )
    headers = {"x-trustlens-token": "pack-token"}

    with TestClient(app, base_url="http://127.0.0.1") as client:
        settings_resp = client.get("/api/settings", headers=headers)
        assert settings_resp.status_code == 200
        pack_status = settings_resp.json()["pack_status"]
        assert pack_status["installed_packs"] == []
        assert pack_status["consistent"] is True

        # Corrupt packs_state.json -> explicit error reported without crashing API
        mgr: PackManager = app.state.pack_manager
        mgr.state_file.write_text("{not valid json", encoding="utf-8")
        corrupt_resp = client.get("/api/settings", headers=headers)
        assert corrupt_resp.status_code == 200
        c_status = corrupt_resp.json()["pack_status"]
        assert c_status["installed_packs"] == []
        assert c_status["consistent"] is False
        assert c_status["state_errors"]

        # Reset state file and import two CVE packs in reverse version order (2.1.0 first, 1.0.0 second)
        mgr.state_file.unlink()
        pack_v2 = build_signed_pack(
            output_zip=tmp_path / "cve_v2.zip",
            pack_id="cve-pack-alpha",
            pack_version="2.1.0",
            key_id="release-key",
            private_key=priv,
            payload_files={
                "cve_feed.json": json.dumps(
                    {
                        "cves": [
                            {
                                "cve_id": "CVE-2026-2000",
                                "product": "demo-lib",
                                "affected_versions": ["1.0.0"],
                                "severity": "high",
                                "summary": "From 2.1.0 feed",
                            }
                        ]
                    }
                ).encode("utf-8")
            },
        )
        pack_v1 = build_signed_pack(
            output_zip=tmp_path / "cve_v1.zip",
            pack_id="cve-pack-zeta",
            pack_version="1.0.0",
            key_id="release-key",
            private_key=priv,
            payload_files={
                "cve_feed.json": json.dumps(
                    {
                        "cves": [
                            {
                                "cve_id": "CVE-2025-1000",
                                "product": "demo-lib",
                                "affected_versions": ["1.0.0"],
                                "severity": "low",
                                "summary": "From 1.0.0 feed",
                            }
                        ]
                    }
                ).encode("utf-8")
            },
        )

        # Import higher version first, then lower version second under different pack_id
        assert client.post("/api/packs/import", json={"path": str(pack_v2)}, headers=headers).status_code == 200
        assert client.post("/api/packs/import", json={"path": str(pack_v1)}, headers=headers).status_code == 200

        # Deterministic selection must still pick 2.1.0 regardless of import order
        selected, count, errors = mgr.select_active_cve_pack()
        assert count == 2
        assert errors == []
        assert selected is not None
        assert selected[1] == "cve-pack-alpha"
        assert selected[2] == "2.1.0"

        # SBOM scan uses the deterministically selected 2.1.0 feed
        sbom_file = tmp_path / "mini.cdx.json"
        sbom_file.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [{"type": "library", "name": "demo-lib", "version": "1.0.0"}],
                }
            ),
            encoding="utf-8",
        )
        scan_resp = client.post("/api/scan/sbom", json={"path": str(sbom_file)}, headers=headers)
        assert scan_resp.status_code == 200
        findings = scan_resp.json()["assessment"]["findings"]
        assert any("CVE-2026-2000" in f["found"] for f in findings)
        assert not any("CVE-2025-1000" in f["found"] for f in findings)

        # Delete active directory on disk -> unavailable_packs + state_errors reported honestly
        import shutil

        shutil.rmtree(selected[0])
        missing_status = client.get("/api/settings", headers=headers).json()["pack_status"]
        assert missing_status["consistent"] is False
        assert any(u["pack_id"] == "cve-pack-alpha" and u["status"] == "missing_on_disk" for u in missing_status["unavailable_packs"])


def test_sqlite_concurrent_access_and_assessment_immutability(tmp_path: Path):
    """Concurrent saves, reads, and deletes succeed without locking errors, and assessments are immutable."""
    db_path = tmp_path / "concurrent.sqlite"
    with TrustLensDB(db_path) as db:
        def _make_assessment(idx: int) -> Assessment:
            return Assessment(
                scope="download",
                target=f"sample-{idx}.txt",
                verdict=Verdict.NO_KNOWN_THREATS,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                started_at=utc_now(),
                completed_at=utc_now(),
                tool_version="1.0.0",
                ruleset_version="1.0.0",
                summary=f"original-{idx}",
            )

        errors: list[BaseException] = []
        created_ids: list[str] = []
        ids_lock = threading.Lock()

        def _worker(tid: int) -> None:
            try:
                for step in range(12):
                    a = _make_assessment(tid * 100 + step)
                    db.save_assessment(a)
                    with ids_lock:
                        created_ids.append(str(a.id))
                    assert db.get_assessment(a.id) is not None
                    db.list_assessments(limit=20)
                    db.set_setting(f"k-{tid}", {"step": step})
                    db.get_setting(f"k-{tid}")
                    if step % 4 == 0:
                        db.delete_assessment(a.id)
            except BaseException as exc:  # pragma: no cover - test asserts empty
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []

        # Immutability check: re-saving an existing Assessment ID must raise IntegrityError
        immutable = _make_assessment(9999)
        db.save_assessment(immutable)
        mutated = immutable.model_copy(update={"summary": "rewritten"})
        with pytest.raises(sqlite3.IntegrityError):
            db.save_assessment(mutated)

        stored = db.get_assessment(immutable.id)
        assert stored is not None
        assert stored.summary == "original-9999"
