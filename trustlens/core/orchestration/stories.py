"""Deterministic MITRE ATT&CK story chaining (max 3 stories per assessment)."""

from __future__ import annotations

from collections import defaultdict

from trustlens.core.schemas import Confidence, Finding, Severity, Story

MAX_STORIES_PER_SCAN = 3

_SEV_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_CONF_RANK = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}


def build_stories(findings: list[Finding], *, max_stories: int = MAX_STORIES_PER_SCAN) -> list[Story]:
    """Group related findings deterministically into up to 3 concise investigation stories."""
    if not findings:
        return []

    # Group by (primary_impact_zone, lens) for medium+ or ATT&CK-tagged findings first,
    # falling back to lens grouping for low/info findings.
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        zone = f.impact_zones[0].value if f.impact_zones else "general"
        groups[(f.lens, zone)].append(f)

    candidate_stories: list[Story] = []
    for (lens, zone), items in groups.items():
        # Skip pure informational noise when higher-severity stories exist
        highest_sev = max(items, key=lambda x: _SEV_RANK[x.severity]).severity
        highest_conf = max(items, key=lambda x: _CONF_RANK[x.confidence]).confidence
        attacks: list[str] = []
        for it in items:
            for aid in it.attack_ids:
                if aid not in attacks:
                    attacks.append(aid)
        asset_ids = []
        for it in items:
            if it.asset_id and it.asset_id not in asset_ids:
                asset_ids.append(it.asset_id)

        titles = "; ".join(dict.fromkeys(it.title for it in items[:3]))
        narrative = (
            f"In the {lens} inspection ({zone.replace('_', ' ')}), {len(items)} finding(s) "
            f"matched deterministic indicators: {titles}. "
            f"These traits may support elevated review before trusting the target."
        )
        candidate_stories.append(
            Story(
                title=f"{lens.title()} review: {zone.replace('_', ' ')}",
                narrative=narrative[:2000],
                severity=highest_sev,
                confidence=highest_conf,
                attack_ids=attacks,
                finding_ids=[it.id for it in items],
                asset_ids=asset_ids,
                what_to_do=items[0].what_to_do,
            )
        )

    candidate_stories.sort(
        key=lambda s: (_SEV_RANK[s.severity], len(s.finding_ids), s.title),
        reverse=True,
    )
    return candidate_stories[:max_stories]
