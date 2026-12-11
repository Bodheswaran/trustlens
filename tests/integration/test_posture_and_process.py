"""Integration and read-only verification tests for Milestone 5 (v2 Posture & Process Context)."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from trustlens.api.main import create_app
from trustlens.core.schemas import CollectionStatus, Severity, Verdict
from trustlens.engines.endpoint_posture.collectors import CollectorResult
from trustlens.engines.endpoint_posture.engine import EndpointPostureEngine
from trustlens.engines.process_context.collector import ProcessRecord
from trustlens.engines.process_context.engine import ProcessContextEngine
from trustlens.storage.db import TrustLensDB


def test_posture_engine_handles_partial_and_flags_disabled_controls(tmp_path: Path):
    def fake_fw() -> CollectorResult:
        return CollectorResult("posture_firewall", "collected", {"profiles": {"Domain": True, "Public": False}})

    def fake_def() -> CollectorResult:
        return CollectorResult("posture_defender", "partial", {"realtime_protection": {"DisableRealtimeMonitoring": 1}}, ["policy key access denied"])

    def fake_uac() -> CollectorResult:
        return CollectorResult("posture_uac", "collected", {"EnableLUA": 0, "ConsentPromptBehaviorAdmin": 0})

    def fake_startup() -> CollectorResult:
        return CollectorResult(
            "posture_startup",
            "collected",
            {"entries": [{"source": "HKCU\\Run", "name": "Updater", "command": r"C:\Users\Alice\AppData\Local\Temp\upd.exe"}]},
        )

    def fake_tasks() -> CollectorResult:
        return CollectorResult("posture_tasks", "failed", {}, ["TaskCache restricted"])

    def fake_services() -> CollectorResult:
        return CollectorResult(
            "posture_services",
            "collected",
            {"services": [{"name": "BadSvc", "binpath": r"C:\Program Files\My App\svc.exe"}]},
        )

    engine = EndpointPostureEngine(
        collectors={
            "firewall": fake_fw,
            "defender": fake_def,
            "uac": fake_uac,
            "startup": fake_startup,
            "tasks": fake_tasks,
            "services": fake_services,
        }
    )
    res = engine.inspect_posture()
    assert res.verdict == Verdict.UNVERIFIED
    assert res.severity == Severity.HIGH
    rule_ids = {f.rule_id for f in res.findings}
    assert {"POS-001", "POS-002", "POS-003", "POS-004", "POS-005"}.issubset(rule_ids)
    assert any("tasks (failed)" in nc for nc in res.not_checked)
    assert any(o.collection_status == CollectionStatus.PARTIAL for o in res.observations)

    # Verify observations and findings stored separately in SQLite
    with TrustLensDB(tmp_path / "v2_posture.sqlite") as db:
        db.save_assessment(res)
        assert len(db.list_observations(res.id)) == 6
        assert len(db.list_findings(res.id)) >= 5


def test_process_context_pid_reuse_guard_and_parent_child_detection(tmp_path: Path):
    base_time = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
    benign_bin = tmp_path / "app.exe"
    benign_bin.write_bytes(b"MZ" + b"\x00" * 64)
    before_hash = hashlib.sha256(benign_bin.read_bytes()).hexdigest()

    procs = [
        # Child started at T+0 with PPID=900
        ProcessRecord(
            pid=500,
            ppid=900,
            name="old_worker.exe",
            exe_path=str(benign_bin),
            start_time=base_time,
        ),
        # PID 900 was reused at T+10 minutes (newer than child -> PID reuse!)
        ProcessRecord(
            pid=900,
            ppid=4,
            name="winword.exe",
            exe_path=r"C:\Program Files\Office\winword.exe",
            start_time=base_time + timedelta(minutes=10),
        ),
        # Legitimate parent->child: winword (900) spawned powershell (901) at T+11m
        ProcessRecord(
            pid=901,
            ppid=900,
            name="powershell.exe",
            exe_path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            start_time=base_time + timedelta(minutes=11),
            sockets=[{"status": "ESTABLISHED", "laddr": "10.0.0.5:5000", "raddr": "198.51.100.2:443"}],
        ),
        # Process running out of Temp
        ProcessRecord(
            pid=902,
            ppid=4,
            name="runner.exe",
            exe_path=r"C:\Users\Public\Temp\runner.exe",
            start_time=base_time + timedelta(minutes=12),
        ),
    ]
    services = [
        {"name": "SvcTemp", "binpath": r"C:\Users\Public\Temp\svc.exe", "status": "running", "pid": 902}
    ]

    engine = ProcessContextEngine()
    res = engine.inspect_processes(snapshot_override=(procs, services, []))

    assert hashlib.sha256(benign_bin.read_bytes()).hexdigest() == before_hash
    rule_ids = {f.rule_id for f in res.findings}
    assert "PROC-001" in rule_ids  # Temp runner
    assert "PROC-003" in rule_ids  # winword -> powershell
    assert "PROC-004" in rule_ids  # PID 900 reuse detected on PID 500
    assert "PROC-005" in rule_ids  # Temp service binary
    # Ensure old_worker (PID 500) was NOT falsely blamed as spawned by winword (PID 900)
    assert not any(
        f.rule_id == "PROC-003" and "500" in f.where for f in res.findings
    )


def test_live_posture_and_process_api_endpoints_readonly(tmp_path: Path):
    token = "v2-test-token"
    app = create_app(db_path=tmp_path / "v2.sqlite", session_token=token, pool_size=2)
    with TestClient(app, base_url="http://127.0.0.1:8745") as client:
        hdrs = {"X-TrustLens-Token": token}
        r1 = client.post("/api/scan/posture", headers=hdrs)
        assert r1.status_code == 200
        assert r1.json()["assessment"]["scope"] == "endpoint_posture"

        r2 = client.post("/api/scan/processes", headers=hdrs)
        assert r2.status_code == 200
        assert r2.json()["assessment"]["scope"] == "process_context"
