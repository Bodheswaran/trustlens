"""Investigation Case workspace and cross-scan timeline diffing."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from trustlens.core.schemas import (
    AnalystNote,
    Assessment,
    Case,
    CollectionStatus,
    utc_now,
)
from trustlens.storage.db import TrustLensDB


def _is_incomplete_assessment(assessment: Assessment) -> bool:
    if assessment.errors:
        return True
    for obs in assessment.observations:
        if obs.collection_status in (
            CollectionStatus.PARTIAL,
            CollectionStatus.FAILED,
            CollectionStatus.NOT_AVAILABLE,
        ):
            return True
    return False


def diff_assessments_timeline(
    previous: Assessment,
    current: Assessment,
) -> dict[str, Any]:
    """Compare two Assessments across time with strict epistemic honesty.

    INVARIANT: Never treat 'not present in this scan' as 'confirmed removed',
    especially when collection was partial or encountered errors.
    """
    prev_rules = {f"{f.rule_id}:{f.where}": f for f in previous.findings}
    curr_rules = {f"{f.rule_id}:{f.where}": f for f in current.findings}

    new_findings = [
        {
            "key": k,
            "rule_id": curr_rules[k].rule_id,
            "title": curr_rules[k].title,
            "severity": curr_rules[k].severity.value,
            "where": curr_rules[k].where,
        }
        for k in sorted(set(curr_rules) - set(prev_rules))
    ]
    persisting_findings = [
        {
            "key": k,
            "rule_id": curr_rules[k].rule_id,
            "title": curr_rules[k].title,
            "severity": curr_rules[k].severity.value,
        }
        for k in sorted(set(curr_rules) & set(prev_rules))
    ]

    incomplete = _is_incomplete_assessment(current) or _is_incomplete_assessment(previous)
    absent_status = (
        "not_present_in_partial_scan"
        if incomplete
        else "not_observed_in_current_scan"
    )
    absent_note = (
        "Collection was partial or had errors; absence does NOT confirm removal."
        if incomplete
        else "Item was not observed in the current scan (not a guarantee of permanent removal)."
    )

    absent_from_current = [
        {
            "key": k,
            "rule_id": prev_rules[k].rule_id,
            "title": prev_rules[k].title,
            "status": absent_status,
            "note": absent_note,
        }
        for k in sorted(set(prev_rules) - set(curr_rules))
    ]

    return {
        "previous_assessment_id": str(previous.id),
        "current_assessment_id": str(current.id),
        "previous_completed_at": previous.completed_at.isoformat(),
        "current_completed_at": current.completed_at.isoformat(),
        "verdict_transition": f"{previous.verdict.value} -> {current.verdict.value}",
        "collection_complete": not incomplete,
        "new_findings": new_findings,
        "persisting_findings": persisting_findings,
        "absent_from_current_scan": absent_from_current,
    }


class CaseManager:
    """Manages persistent multi-assessment Cases, analyst notes, and timeline diffs."""

    def __init__(self, db: TrustLensDB) -> None:
        self.db = db

    def create_case(
        self,
        *,
        title: str,
        description: str = "",
        assessment_ids: list[UUID] | None = None,
        tags: list[str] | None = None,
    ) -> Case:
        case = Case(
            title=title,
            description=description,
            assessment_ids=assessment_ids or [],
            tags=tags or [],
        )
        self.db.save_case(case)
        return case

    def add_assessment(self, case_id: UUID | str, assessment_id: UUID) -> Case | None:
        case = self.db.get_case(case_id)
        if case is None:
            return None
        ids = list(case.assessment_ids)
        if assessment_id not in ids:
            ids.append(assessment_id)
        updated = case.model_copy(update={"assessment_ids": ids, "updated_at": utc_now()})
        self.db.save_case(updated)
        return updated

    def add_note(
        self,
        case_id: UUID | str,
        *,
        body: str,
        author: str = "local_analyst",
    ) -> Case | None:
        case = self.db.get_case(case_id)
        if case is None:
            return None
        notes = list(case.analyst_notes) + [AnalystNote(author=author, body=body)]
        updated = case.model_copy(update={"analyst_notes": notes, "updated_at": utc_now()})
        self.db.save_case(updated)
        return updated

    def load_case_assessments(self, case: Case) -> list[Assessment]:
        loaded: list[Assessment] = []
        for aid in case.assessment_ids:
            a = self.db.get_assessment(aid)
            if a is not None:
                loaded.append(a)
        loaded.sort(key=lambda a: a.completed_at)
        return loaded

    def build_case_timeline(self, case_id: UUID | str) -> dict[str, Any] | None:
        case = self.db.get_case(case_id)
        if case is None:
            return None
        assessments = self.load_case_assessments(case)
        diffs: list[dict[str, Any]] = []
        for i in range(1, len(assessments)):
            diffs.append(diff_assessments_timeline(assessments[i - 1], assessments[i]))
        return {
            "case_id": str(case.id),
            "title": case.title,
            "assessment_count": len(assessments),
            "diffs": diffs,
        }
