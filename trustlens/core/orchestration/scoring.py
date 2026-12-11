"""Dual scoring (modified_score vs malicious_score) and exact 5-step verdict logic."""

from __future__ import annotations

from dataclasses import dataclass

from trustlens.core.schemas import (
    Confidence,
    Finding,
    GateResult,
    GateStatus,
    Severity,
    Verdict,
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class ScoreVerdictSummary:
    """Aggregated deterministic scoring and verdict outcome."""

    verdict: Verdict
    severity: Severity
    confidence: Confidence
    modified_score: int
    malicious_score: int


def _aggregate_score(values: list[int]) -> int:
    """Combine per-finding scores monotonically without exceeding 100."""
    if not values:
        return 0
    sorted_vals = sorted((max(0, min(100, v)) for v in values), reverse=True)
    total = sorted_vals[0]
    for extra in sorted_vals[1:]:
        # Diminishing contribution from secondary findings, bounded to 100
        total = min(100, total + round(extra * 0.35))
    return int(total)


def compute_dual_scores(findings: list[Finding]) -> tuple[int, int]:
    """Return (modified_score, malicious_score) each bounded in [0, 100]."""
    mod_vals = [f.modified_score for f in findings if f.modified_score > 0]
    mal_vals = [f.malicious_score for f in findings if f.malicious_score > 0]
    return _aggregate_score(mod_vals), _aggregate_score(mal_vals)


def compute_severity(
    findings: list[Finding],
    *,
    cannot_inspect: bool = False,
) -> Severity:
    """Compute highest severity across findings (defaulting cleanly)."""
    if not findings:
        return Severity.LOW if cannot_inspect else Severity.INFO
    highest = max(findings, key=lambda f: _SEVERITY_ORDER[f.severity]).severity
    if cannot_inspect and _SEVERITY_ORDER[highest] < _SEVERITY_ORDER[Severity.LOW]:
        return Severity.LOW
    return highest


def compute_confidence(
    findings: list[Finding],
    gate_results: list[GateResult],
    *,
    cannot_inspect: bool = False,
) -> Confidence:
    """Compute epistemic confidence separately from verdict and scores."""
    if cannot_inspect:
        return Confidence.LOW
    if findings:
        # High if any high-confidence finding exists; medium otherwise unless all low
        if any(f.confidence == Confidence.HIGH for f in findings):
            return Confidence.HIGH
        if any(f.confidence == Confidence.MEDIUM for f in findings):
            return Confidence.MEDIUM
        return Confidence.LOW
    applicable = [g for g in gate_results if g.status != GateStatus.NOT_APPLICABLE]
    checked = [g for g in applicable if g.status in (GateStatus.PASSED, GateStatus.FAILED)]
    if applicable and len(checked) == len(applicable):
        return Confidence.HIGH
    if checked:
        return Confidence.MEDIUM
    return Confidence.LOW


def decide_verdict(
    *,
    findings: list[Finding],
    gate_results: list[GateResult],
    cannot_inspect: bool = False,
    yara_malware_family_match: bool = False,
) -> ScoreVerdictSummary:
    """Evaluate the exact 5-step verdict decision precedence from AGENTS.md.

    1. Unparseable / packed / encrypted / oversized -> cannot_inspect
    2. Any critical rule or YARA malware-family match -> unverified (severity: critical)
    3. All applicable gates passed (with no medium+ findings) -> verified_source
    4. No hard gate fail and no medium+ finding -> no_known_threats
    5. Otherwise -> unverified
    """
    modified_score, malicious_score = compute_dual_scores(findings)
    severity = compute_severity(findings, cannot_inspect=cannot_inspect)
    confidence = compute_confidence(findings, gate_results, cannot_inspect=cannot_inspect)

    # Step 1
    if cannot_inspect:
        return ScoreVerdictSummary(
            verdict=Verdict.CANNOT_INSPECT,
            severity=severity,
            confidence=confidence,
            modified_score=modified_score,
            malicious_score=malicious_score,
        )

    # Step 2
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    if has_critical or yara_malware_family_match:
        return ScoreVerdictSummary(
            verdict=Verdict.UNVERIFIED,
            severity=Severity.CRITICAL,
            confidence=confidence,
            modified_score=modified_score,
            malicious_score=malicious_score,
        )

    has_medium_or_higher = any(
        _SEVERITY_ORDER[f.severity] >= _SEVERITY_ORDER[Severity.MEDIUM]
        for f in findings
    )
    applicable_gates = [
        g for g in gate_results if g.status != GateStatus.NOT_APPLICABLE
    ]
    any_gate_failed = any(g.status == GateStatus.FAILED for g in applicable_gates)
    all_applicable_passed = bool(applicable_gates) and all(
        g.status == GateStatus.PASSED for g in applicable_gates
    )

    # Step 3
    if all_applicable_passed and not has_medium_or_higher:
        return ScoreVerdictSummary(
            verdict=Verdict.VERIFIED_SOURCE,
            severity=severity,
            confidence=confidence,
            modified_score=modified_score,
            malicious_score=malicious_score,
        )

    # Step 4
    if not any_gate_failed and not has_medium_or_higher:
        return ScoreVerdictSummary(
            verdict=Verdict.NO_KNOWN_THREATS,
            severity=severity,
            confidence=confidence,
            modified_score=modified_score,
            malicious_score=malicious_score,
        )

    # Step 5
    return ScoreVerdictSummary(
        verdict=Verdict.UNVERIFIED,
        severity=severity,
        confidence=confidence,
        modified_score=modified_score,
        malicious_score=malicious_score,
    )
