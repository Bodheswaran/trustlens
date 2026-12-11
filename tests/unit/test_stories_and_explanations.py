"""Unit tests for ATT&CK story chaining (max 3) and deterministic trace cards."""

from __future__ import annotations

from trustlens.core.orchestration.explanations import (
    build_trace_cards,
    humanize_not_checked,
    load_not_checked_labels,
)
from trustlens.core.orchestration.stories import build_stories
from trustlens.core.schemas import (
    Assessment,
    Confidence,
    CoverageInfo,
    Finding,
    GateId,
    GateResult,
    GateStatus,
    ImpactZone,
    Severity,
    Verdict,
    WhyItMatters,
)


def _finding(rule_id: str, lens: str, zone: ImpactZone, sev: Severity, mod: int = 0, mal: int = 0, attack: str = "T1059") -> Finding:
    return Finding(
        rule_id=rule_id,
        lens=lens,
        engine="inspection",
        title=f"Title {rule_id}",
        found=f"Indicator {rule_id}",
        where="sample.exe",
        why_it_matters=WhyItMatters(user="User note", manager="Manager note", technical="Tech note"),
        impact_zones=[zone],
        modified_score=mod,
        malicious_score=mal,
        confidence=Confidence.HIGH,
        severity=sev,
        what_to_do="Review details.",
        attack_ids=[attack],
        gate_failed=GateId.G5 if sev in (Severity.MEDIUM, Severity.HIGH) else None,
    )


def test_story_chaining_caps_at_three_stories():
    findings = [
        _finding("R1", "download", ImpactZone.EXECUTION_CODE, Severity.HIGH, mal=40, attack="T1059"),
        _finding("R2", "download", ImpactZone.FILE_INTEGRITY, Severity.MEDIUM, mod=30, attack="T1027"),
        _finding("R3", "network", ImpactZone.NETWORK_EXFILTRATION, Severity.HIGH, mal=35, attack="T1071"),
        _finding("R4", "document", ImpactZone.CREDENTIALS_SECRETS, Severity.LOW, mal=10, attack="T1555"),
        _finding("R5", "folder", ImpactZone.PERSISTENCE_STARTUP, Severity.INFO, mal=5, attack="T1547"),
    ]
    stories = build_stories(findings)
    assert len(stories) == 3
    assert stories[0].severity == Severity.HIGH


def test_trace_cards_deterministic_output():
    f1 = _finding("DL-005", "download", ImpactZone.FILE_INTEGRITY, Severity.MEDIUM, mod=30, mal=10)
    a = Assessment(
        scope="download_lens",
        target="sample.exe",
        verdict=Verdict.UNVERIFIED,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        modified_score=30,
        malicious_score=10,
        coverage=CoverageInfo(checks_passed=["gate_G1"], checks_failed=["gate_G2"], checks_not_performed=["dynamic_execution"]),
        not_checked=["dynamic_execution"],
        gate_results=[
            GateResult(gate_id=GateId.G1, name="Identity", status=GateStatus.PASSED, summary="Passed."),
            GateResult(gate_id=GateId.G2, name="Integrity", status=GateStatus.FAILED, summary="Failed.", reason="Overlay mismatch"),
        ],
        findings=[f1],
    )
    cards = build_trace_cards(a)
    assert [c["card_id"] for c in cards] == [
        "why_score_increased",
        "which_gate_failed",
        "what_was_not_checked",
    ]
    assert "30/100" in cards[0]["answer_summary"]
    assert "G2" in cards[1]["answer_summary"]
    assert "dynamic_execution" in cards[2]["details"]


def test_not_checked_plain_english_dictionary():
    all_labels = load_not_checked_labels()
    for key in (
        "packet_payload_capture",
        "process_memory_forensics",
        "kernel_threads",
        "dynamic_execution",
        "online_crl_ocsp_revocation",
    ):
        assert key in all_labels
        assert "_" not in all_labels[key]

    mapped = humanize_not_checked(
        [
            "packet_payload_capture",
            "process_memory_forensics",
            "kernel_threads",
            "files_beyond_cap_5000",
            "tasks (failed)",
        ]
    )
    assert mapped["packet_payload_capture"] == all_labels["packet_payload_capture"]
    assert mapped["process_memory_forensics"] == all_labels["process_memory_forensics"]
    assert mapped["kernel_threads"] == all_labels["kernel_threads"]
    assert "5000" in mapped["files_beyond_cap_5000"]
    assert "_" not in mapped["tasks (failed)"]
