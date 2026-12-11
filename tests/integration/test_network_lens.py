"""Integration tests for Milestone 4 read-only Network Lens (NET-001..NET-006)."""

from __future__ import annotations

from trustlens.core.schemas import Severity, Verdict
from trustlens.engines.inspection.network import NetworkLens


def test_network_lens_synthetic_rules_net001_to_net006():
    conns = [
        {
            "status": "LISTEN",
            "lip": "0.0.0.0",
            "lport": 3389,
            "laddr": "0.0.0.0:3389",
            "raddr": "",
            "pid": 444,
            "proc_name": "helper.exe",
            "exe_path": r"C:\Users\Public\Temp\helper.exe",
        },
        {
            "status": "LISTEN",
            "lip": "127.0.0.1",
            "lport": 9001,
            "laddr": "127.0.0.1:9001",
            "raddr": "",
            "pid": None,
            "proc_name": None,
            "exe_path": None,
        },
    ] + [
        {
            "status": "ESTABLISHED",
            "lip": "192.168.1.10",
            "lport": 50000 + i,
            "laddr": f"192.168.1.10:{50000 + i}",
            "raddr": f"198.51.100.{i}:443",
            "pid": 777,
            "proc_name": "burst.exe",
            "exe_path": r"C:\Program Files\Burst\burst.exe",
        }
        for i in range(30)
    ]

    lens = NetworkLens(outbound_fanout_threshold=25)
    res = lens.inspect_network(
        connections_override=conns,
        firewall_override=({"Domain": True, "Private": True, "Public": False}, None),
    )

    assert res.verdict == Verdict.UNVERIFIED
    assert res.severity == Severity.HIGH
    rule_ids = {f.rule_id for f in res.findings}
    assert {"NET-001", "NET-002", "NET-003", "NET-004", "NET-005", "NET-006"}.issubset(rule_ids)


def test_network_lens_live_readonly_smoke():
    lens = NetworkLens()
    res = lens.inspect_network()
    assert res.scope == "network_lens"
    assert res.verdict in {Verdict.NO_KNOWN_THREATS, Verdict.UNVERIFIED}
    assert "packet_payload_capture" in res.not_checked
