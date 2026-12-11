"""Security and vertical-slice tests for warm isolated worker pool."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from trustlens.core.branding import PERMANENT_DISCLAIMER
from trustlens.core.orchestration.engine import InspectionEngine
from trustlens.core.orchestration.rules import RuleRegistry
from trustlens.core.schemas import Verdict
from trustlens.reporting.export import export_assessment_html, export_assessment_json
from trustlens.storage.db import TrustLensDB
from trustlens.workers.pool import WorkerError, WorkerPool, WorkerTimeoutError


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_hung_worker_terminated_and_respawned():
    with WorkerPool(
        pool_size=2,
        timeout_seconds=0.5,
        extra_env={"TRUSTLENS_ALLOW_TEST_ACTIONS": "1"},
    ) as pool:
        initial_pids = set(pool.active_pids())
        assert len(initial_pids) == 2

        if sys.platform == "win32":
            statuses = pool.isolation_statuses()
            assert all(s.job_object_active for s in statuses)
            assert all(s.ui_restrictions_active for s in statuses)

        with pytest.raises(WorkerTimeoutError):
            pool.execute("hang_for_test", {"seconds": 5.0}, timeout_seconds=0.4)

        assert pool.respawn_count >= 1
        new_pids = set(pool.active_pids())
        assert len(new_pids) == 2
        assert new_pids != initial_pids

        # Healthy replacement worker completes work immediately
        for _ in range(3):
            resp = pool.execute("ping")
            assert resp["ok"] is True
            assert resp["pong"] is True


def test_oversized_worker_response_rejected_and_respawned():
    with WorkerPool(
        pool_size=2,
        timeout_seconds=5.0,
        max_response_bytes=4096,
        extra_env={"TRUSTLENS_ALLOW_TEST_ACTIONS": "1"},
    ) as pool:
        with pytest.raises(WorkerError):
            pool.execute("oversized_for_test", {"bytes": 16384})
        assert pool.respawn_count >= 1
        assert pool.execute("ping")["ok"] is True


def test_end_to_end_vertical_slice_preserves_sha256(tmp_path: Path):
    sample = tmp_path / "benign_note.txt"
    sample.write_bytes(b"Hello TrustLens vertical slice test payload.\n")
    before_hash = _sha256(sample)

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "mock.yaml").write_text(
        """
rules:
  - rule_id: MOCK-001
    rule_version: "1.0.0"
    lens: download
    engine: inspection
    title: Plain text or unrecognized header
    found: Leading bytes did not match executable or document headers.
    why_it_matters:
      user: This appears to be plain text or an unrecognized format.
      manager: Plain text files may support scripts depending on extension.
      technical: Magic bytes returned unknown_or_text.
    what_to_do: Review the file extension and origin before opening.
    impact_zones: [identity_provenance]
    severity: low
    confidence: high
    modified_score: 0
    malicious_score: 0
    attack_ids: []
""",
        encoding="utf-8",
    )
    registry = RuleRegistry()
    registry.load_directory(rules_dir)

    with WorkerPool(pool_size=2, timeout_seconds=10.0) as pool:
        engine = InspectionEngine(worker_pool=pool, rules=registry)
        assessment = engine.inspect_file(sample)

    after_hash = _sha256(sample)
    assert before_hash == after_hash
    assert assessment.assets[0].hashes.sha256 == before_hash
    assert assessment.verdict == Verdict.NO_KNOWN_THREATS
    assert len(assessment.findings) == 1
    assert assessment.findings[0].rule_id == "MOCK-001"
    assert assessment.disclaimer == PERMANENT_DISCLAIMER

    db_path = tmp_path / "history.sqlite"
    with TrustLensDB(db_path) as db:
        db.save_assessment(assessment)
        reloaded = db.get_assessment(assessment.id)
        assert reloaded is not None
        assert reloaded.assets[0].hashes.sha256 == before_hash

    json_out = export_assessment_json(assessment)
    html_out = export_assessment_html(assessment)
    assert before_hash in json_out
    assert PERMANENT_DISCLAIMER in html_out
