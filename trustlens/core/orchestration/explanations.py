"""Deterministic YAML-backed investigation trace cards for Technical View."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from trustlens.core.schemas import Assessment, GateStatus

DEFAULT_EXPLANATIONS_PATH = (
    Path(__file__).resolve().parents[3] / "data" / "knowledge" / "explanations.yaml"
)
DEFAULT_NOT_CHECKED_PATH = (
    Path(__file__).resolve().parents[3] / "data" / "knowledge" / "not_checked_labels.yaml"
)


def load_not_checked_labels(path: Path | None = None) -> dict[str, str]:
    """Load deterministic plain-English mappings for snake_case not_checked keys."""
    target = path or DEFAULT_NOT_CHECKED_PATH
    if not target.exists():
        return {}
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    labels = raw.get("labels", {})
    return {str(k): str(v) for k, v in labels.items()}


def humanize_not_checked(
    keys: list[str],
    *,
    labels_path: Path | None = None,
) -> dict[str, str]:
    """Return {raw_key: plain_english_label} for every not_checked item."""
    mapping = load_not_checked_labels(labels_path)
    out: dict[str, str] = {}
    for key in keys:
        if key in mapping:
            out[key] = mapping[key]
        elif key.startswith("files_beyond_cap_"):
            cap = key.removeprefix("files_beyond_cap_")
            out[key] = f"Files beyond the {cap}-file quick-triage limit"
        elif " (not available on this platform)" in key:
            area = key.split(" (", 1)[0].replace("_", " ")
            out[key] = f"{area.capitalize()} (not available on this operating system)"
        elif key.endswith(" (failed)") or key.endswith(" (not_available)"):
            area = key.split(" (", 1)[0].replace("_", " ")
            out[key] = f"{area.capitalize()} could not be read due to OS permissions or platform limits"
        else:
            out[key] = key.replace("_", " ").capitalize()
    return out


@dataclass(frozen=True)
class TraceCard:
    """Single deterministic investigation trace card."""

    card_id: str
    question: str
    answer_summary: str
    details: list[str]


def _load_templates(path: Path | None = None) -> dict[str, Any]:
    target = path or DEFAULT_EXPLANATIONS_PATH
    if not target.exists():
        return {}
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    return raw.get("trace_templates", {})


def build_trace_cards(
    assessment: Assessment,
    *,
    templates_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Generate the three mandatory deterministic trace cards for an Assessment."""
    tpl = _load_templates(templates_path)

    # 1. Why did this score increase?
    score_tpl = tpl.get("score_increase", {})
    score_details: list[str] = []
    for f in assessment.findings:
        if f.modified_score > 0 or f.malicious_score > 0:
            score_details.append(
                f"{f.rule_id} ({f.title}): +{f.modified_score} modified, +{f.malicious_score} malicious"
            )
    if score_details:
        score_summary = (
            f"Modified score is {assessment.modified_score}/100 and capability/threat score is "
            f"{assessment.malicious_score}/100 based on {len(score_details)} rule contribution(s)."
        )
    else:
        score_summary = score_tpl.get(
            "zero_note",
            "Scores remained at 0/100 because no tampering or risky capability rules matched.",
        )

    # 2. Which gate failed?
    gate_tpl = tpl.get("gate_status", {})
    failed_gates = [g for g in assessment.gate_results if g.status == GateStatus.FAILED]
    not_checked_gates = [
        g for g in assessment.gate_results if g.status == GateStatus.NOT_CHECKED
    ]
    if failed_gates:
        gate_summary = f"{len(failed_gates)} gate(s) failed: " + ", ".join(
            f"{g.gate_id.value} ({g.name})" for g in failed_gates
        )
        gate_details = [
            f"{g.gate_id.value} {g.name}: {g.reason or g.summary}" for g in failed_gates
        ]
    elif not_checked_gates:
        gate_summary = gate_tpl.get(
            "partial_note",
            "No gate failed hard, though one or more gates could not be verified.",
        )
        gate_details = [
            f"{g.gate_id.value} {g.name} ({g.status.value}): {g.summary}"
            for g in assessment.gate_results
        ]
    else:
        gate_summary = gate_tpl.get(
            "all_passed_note",
            "All applicable verification gates passed.",
        )
        gate_details = [
            f"{g.gate_id.value} {g.name}: {g.summary}" for g in assessment.gate_results
        ]

    # 3. What was not checked?
    nc_tpl = tpl.get("not_checked", {})
    nc_items = list(assessment.not_checked)
    nc_summary = (
        f"{nc_tpl.get('intro', 'Unchecked areas:')} {len(nc_items)} area(s) not checked; "
        f"coverage is {round(assessment.coverage.coverage_ratio * 100, 1)}%."
    )

    cards = [
        TraceCard(
            card_id="why_score_increased",
            question=score_tpl.get("title", "Why did this score increase?"),
            answer_summary=score_summary,
            details=score_details or [score_tpl.get("modified_intro", ""), score_tpl.get("malicious_intro", "")],
        ),
        TraceCard(
            card_id="which_gate_failed",
            question=gate_tpl.get("title", "Which gate failed?"),
            answer_summary=gate_summary,
            details=gate_details,
        ),
        TraceCard(
            card_id="what_was_not_checked",
            question=nc_tpl.get("title", "What was not checked?"),
            answer_summary=nc_summary,
            details=nc_items or ["No additional unchecked items recorded."],
        ),
    ]
    return [
        {
            "card_id": c.card_id,
            "question": c.question,
            "answer_summary": c.answer_summary,
            "details": [d for d in c.details if d],
        }
        for c in cards
    ]
