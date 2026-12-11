"""Unit tests for core orchestration: rules, knowledge, gates, scoring, and 5-step verdict."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest

from trustlens.core.orchestration.gates import GateSignal, evaluate_gates
from trustlens.core.orchestration.knowledge import KnowledgeEntry, KnowledgeStore
from trustlens.core.orchestration.rules import RuleDefinition, RuleRegistry
from trustlens.core.orchestration.scoring import (
    compute_dual_scores,
    decide_verdict,
)
from trustlens.core.schemas import (
    Confidence,
    Finding,
    GateId,
    GateStatus,
    ImpactZone,
    Severity,
    Verdict,
    WhyItMatters,
)


def _make_finding(
    *,
    rule_id: str = "R-1",
    severity: Severity = Severity.LOW,
    confidence: Confidence = Confidence.MEDIUM,
    modified_score: int = 0,
    malicious_score: int = 0,
    gate_failed: GateId | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        lens="download",
        engine="inspection",
        title="Observed indicator",
        found="Synthetic indicator matched",
        where="sample.bin",
        why_it_matters=WhyItMatters(
            user="This file has an indicator that may support extra review.",
            manager="Review recommended before broad deployment.",
            technical="Deterministic rule matched.",
        ),
        impact_zones=[ImpactZone.FILE_INTEGRITY],
        modified_score=modified_score,
        malicious_score=malicious_score,
        confidence=confidence,
        severity=severity,
        what_to_do="Review the file details.",
        gate_failed=gate_failed,
    )


def test_five_step_verdict_precedence():
    all_passed = evaluate_gates(
        findings=[],
        signals={
            g: GateSignal(gate_id=g, status=GateStatus.PASSED, summary="Gate passed.")
            for g in (GateId.G1, GateId.G2, GateId.G3, GateId.G4, GateId.G5, GateId.G6)
        },
    )

    # Step 1: cannot_inspect overrides everything
    crit = _make_finding(severity=Severity.CRITICAL, malicious_score=90)
    res1 = decide_verdict(
        findings=[crit],
        gate_results=all_passed,
        cannot_inspect=True,
        yara_malware_family_match=True,
    )
    assert res1.verdict == Verdict.CANNOT_INSPECT

    # Step 2: critical rule or YARA malware-family match -> unverified + critical
    res2_crit = decide_verdict(findings=[crit], gate_results=all_passed)
    assert res2_crit.verdict == Verdict.UNVERIFIED
    assert res2_crit.severity == Severity.CRITICAL

    low = _make_finding(severity=Severity.LOW, malicious_score=10)
    res2_yara = decide_verdict(
        findings=[low],
        gate_results=all_passed,
        yara_malware_family_match=True,
    )
    assert res2_yara.verdict == Verdict.UNVERIFIED
    assert res2_yara.severity == Severity.CRITICAL

    # Step 3: all applicable gates passed with no medium+ findings -> verified_source
    res3 = decide_verdict(findings=[low], gate_results=all_passed)
    assert res3.verdict == Verdict.VERIFIED_SOURCE

    # Step 4: no hard gate fail & no medium+ finding, but provenance not proven -> no_known_threats
    partial_gates = evaluate_gates(
        findings=[],
        signals={
            GateId.G1: GateSignal(gate_id=GateId.G1, status=GateStatus.PASSED, summary="Identity recorded."),
            GateId.G3: GateSignal(gate_id=GateId.G3, status=GateStatus.NOT_CHECKED, summary="Unsigned."),
        },
        applicable_gates=(GateId.G1, GateId.G3),
    )
    res4 = decide_verdict(findings=[low], gate_results=partial_gates)
    assert res4.verdict == Verdict.NO_KNOWN_THREATS

    # Step 5: medium+ finding or gate failure -> unverified
    med = _make_finding(severity=Severity.MEDIUM, modified_score=40, gate_failed=GateId.G2)
    failed_gates = evaluate_gates(findings=[med], applicable_gates=(GateId.G1, GateId.G2))
    res5 = decide_verdict(findings=[med], gate_results=failed_gates)
    assert res5.verdict == Verdict.UNVERIFIED
    assert res5.severity == Severity.MEDIUM


def test_dual_scoring_separates_modified_and_malicious():
    f1 = _make_finding(rule_id="MOD-1", modified_score=60, malicious_score=0)
    f2 = _make_finding(rule_id="MOD-2", modified_score=40, malicious_score=10)
    f3 = _make_finding(rule_id="MAL-1", modified_score=0, malicious_score=70)
    mod, mal = compute_dual_scores([f1, f2, f3])
    assert mod == 74  # 60 + round(40 * 0.35)
    assert mal == 74  # 70 + round(10 * 0.35)


def test_rule_and_knowledge_yaml_loading_and_wording_guards(tmp_path: Path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "mock.yaml").write_text(
        """
rules:
  - rule_id: MOCK-001
    rule_version: "1.0.0"
    lens: download
    engine: inspection
    title: Unrecognized plain text artifact
    found: File header does not match a known binary container.
    why_it_matters:
      user: This file could be a script or plain data file.
      manager: Plain scripts may support administrative tasks or unwanted actions.
      technical: Leading magic bytes did not match PE, ELF, PDF, or ZIP headers.
    what_to_do: Inspect contents in a text viewer before running.
    impact_zones: [identity_provenance]
    severity: info
    confidence: high
    modified_score: 0
    malicious_score: 0
    attack_ids: []
""",
        encoding="utf-8",
    )
    reg = RuleRegistry()
    assert reg.load_directory(rules_dir) == 1
    assert reg.get("MOCK-001") is not None
    assert len(reg.all()) == 1

    with pytest.raises(ValueError):
        RuleDefinition(
            rule_id="BAD-1",
            rule_version="1.0.0",
            lens="download",
            engine="inspection",
            title="Bad claim",
            found_template="File is safe",
            why_user="User",
            why_manager="Manager",
            why_technical="Technical",
            what_to_do="Nothing",
            impact_zones=(ImpactZone.FILE_INTEGRITY,),
            severity=Severity.INFO,
            confidence=Confidence.LOW,
        )

    with pytest.raises(ValueError):
        KnowledgeEntry(
            key="bad",
            title="Overclaim",
            capability_statement="This binary is stealing passwords right now.",
            user_summary="User",
            technical_note="Tech",
            what_to_do="Do something",
        )

    know_dir = tmp_path / "knowledge"
    know_dir.mkdir()
    (know_dir / "k.yaml").write_text(
        """
entries:
  - key: overlay_data
    title: Appended overlay bytes
    capability_statement: Trailing bytes after the PE image could represent an installer payload or tampering.
    user_summary: Extra data is attached at the end of the program.
    technical_note: File length exceeds PE section bounds.
    what_to_do: Verify the file signature.
""",
        encoding="utf-8",
    )
    ks = KnowledgeStore()
    assert ks.load_directory(know_dir) == 1
    assert ks.get("overlay_data") is not None
