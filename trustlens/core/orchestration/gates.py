"""Verification gates (G1-G6) evaluator."""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID

from trustlens.core.schemas import Finding, GateId, GateResult, GateStatus

GATE_NAMES: dict[GateId, str] = {
    GateId.G1: "Identity",
    GateId.G2: "Integrity",
    GateId.G3: "Provenance",
    GateId.G4: "Structure",
    GateId.G5: "Capability Fit",
    GateId.G6: "Policy",
}


@dataclass
class GateSignal:
    """Explicit input signal for evaluating a single gate."""

    gate_id: GateId
    status: GateStatus
    summary: str
    reason: str | None = None
    finding_ids: list[UUID] = field(default_factory=list)


def evaluate_gates(
    *,
    findings: list[Finding],
    signals: dict[GateId, GateSignal] | None = None,
    applicable_gates: tuple[GateId, ...] = tuple(GateId),
) -> list[GateResult]:
    """Produce deterministic GateResult objects for G1-G6."""
    signals = signals or {}
    findings_by_gate: dict[GateId, list[Finding]] = {g: [] for g in GateId}
    for finding in findings:
        if finding.gate_failed is not None:
            findings_by_gate[finding.gate_failed].append(finding)

    results: list[GateResult] = []
    for gate_id in GateId:
        gate_name = GATE_NAMES[gate_id]
        if gate_id not in applicable_gates:
            results.append(
                GateResult(
                    gate_id=gate_id,
                    name=gate_name,
                    status=GateStatus.NOT_APPLICABLE,
                    summary=f"{gate_name} gate is not applicable to this artifact type.",
                )
            )
            continue

        gate_findings = findings_by_gate[gate_id]
        signal = signals.get(gate_id)

        if gate_findings:
            reason = signal.reason if signal and signal.reason else gate_findings[0].found
            summary = (
                signal.summary
                if signal
                else f"{gate_name} check flagged {len(gate_findings)} issue(s)."
            )
            results.append(
                GateResult(
                    gate_id=gate_id,
                    name=gate_name,
                    status=GateStatus.FAILED,
                    summary=summary,
                    reason=reason,
                    finding_ids=[f.id for f in gate_findings],
                )
            )
        elif signal is not None:
            results.append(
                GateResult(
                    gate_id=gate_id,
                    name=gate_name,
                    status=signal.status,
                    summary=signal.summary,
                    reason=signal.reason,
                    finding_ids=list(signal.finding_ids),
                )
            )
        else:
            results.append(
                GateResult(
                    gate_id=gate_id,
                    name=gate_name,
                    status=GateStatus.NOT_CHECKED,
                    summary=f"{gate_name} check was not performed in this scan.",
                )
            )
    return results
