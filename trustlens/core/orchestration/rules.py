"""Deterministic YAML rule loading, validation, and registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from trustlens.core.branding import contains_forbidden_verdict_term
from trustlens.core.schemas import (
    Confidence,
    EvidenceRef,
    Finding,
    GateId,
    ImpactZone,
    Severity,
    WhyItMatters,
)

ALLOWED_CAPABILITY_MODALS: tuple[str, ...] = (
    "could",
    "may support",
    "has the ability to",
)

FORBIDDEN_CAPABILITY_PHRASES: tuple[str, ...] = (
    "will steal",
    "is stealing",
    "will exfiltrate",
    "is exfiltrating",
    "guaranteed safe",
    "guaranteed secure",
)


def validate_non_alarmist_text(text: str, field_name: str = "text") -> str:
    """Ensure rule/knowledge text avoids forbidden safety claims and overconfident accusations."""
    forbidden = contains_forbidden_verdict_term(text)
    if forbidden is not None:
        raise ValueError(f"{field_name} contains forbidden verdict term '{forbidden}'")
    lowered = " ".join(text.lower().split())
    for phrase in FORBIDDEN_CAPABILITY_PHRASES:
        if phrase in lowered:
            raise ValueError(f"{field_name} contains disallowed overclaim '{phrase}'")
    return text


@dataclass(frozen=True)
class RuleDefinition:
    """Single deterministic detection or posture rule."""

    rule_id: str
    rule_version: str
    lens: str
    engine: str
    title: str
    found_template: str
    why_user: str
    why_manager: str
    why_technical: str
    what_to_do: str
    impact_zones: tuple[ImpactZone, ...]
    severity: Severity
    confidence: Confidence
    modified_score: int = 0
    malicious_score: int = 0
    attack_ids: tuple[str, ...] = field(default_factory=tuple)
    gate_failed: GateId | None = None
    is_yara_malware_family: bool = False

    def __post_init__(self) -> None:
        if not (0 <= self.modified_score <= 100):
            raise ValueError("modified_score must be in [0, 100]")
        if not (0 <= self.malicious_score <= 100):
            raise ValueError("malicious_score must be in [0, 100]")
        if not self.impact_zones:
            raise ValueError("impact_zones must contain at least one zone")
        for label, value in (
            ("title", self.title),
            ("found_template", self.found_template),
            ("why_user", self.why_user),
            ("why_manager", self.why_manager),
            ("why_technical", self.why_technical),
            ("what_to_do", self.what_to_do),
        ):
            validate_non_alarmist_text(value, field_name=label)

    def build_finding(
        self,
        *,
        where: str,
        found_detail: str | None = None,
        evidence: list[EvidenceRef] | None = None,
        asset_id: Any = None,
        observation_ids: list[Any] | None = None,
    ) -> Finding:
        """Instantiate a validated Finding from this deterministic rule."""
        return Finding(
            rule_id=self.rule_id,
            rule_version=self.rule_version,
            lens=self.lens,
            engine=self.engine,
            title=self.title,
            found=found_detail or self.found_template,
            where=where,
            why_it_matters=WhyItMatters(
                user=self.why_user,
                manager=self.why_manager,
                technical=self.why_technical,
            ),
            impact_zones=list(self.impact_zones),
            modified_score=self.modified_score,
            malicious_score=self.malicious_score,
            confidence=self.confidence,
            severity=self.severity,
            what_to_do=self.what_to_do,
            evidence=evidence or [],
            attack_ids=list(self.attack_ids),
            gate_failed=self.gate_failed,
            asset_id=asset_id,
            observation_ids=observation_ids or [],
        )


class RuleRegistry:
    """In-memory deterministic rule catalog loaded from YAML files."""

    def __init__(self) -> None:
        self._rules: dict[str, RuleDefinition] = {}

    def register(self, rule: RuleDefinition) -> None:
        self._rules[rule.rule_id] = rule

    def get(self, rule_id: str) -> RuleDefinition | None:
        return self._rules.get(rule_id)

    def all(self) -> list[RuleDefinition]:
        return list(self._rules.values())

    def load_yaml_file(self, path: Path) -> int:
        """Load and validate rules from a YAML file. Returns number loaded."""
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not raw:
            return 0
        entries = raw.get("rules", []) if isinstance(raw, dict) else raw
        count = 0
        for item in entries:
            why = item.get("why_it_matters", {})
            rule = RuleDefinition(
                rule_id=item["rule_id"],
                rule_version=str(item.get("rule_version", "1.0.0")),
                lens=item["lens"],
                engine=item.get("engine", "inspection"),
                title=item["title"],
                found_template=item["found"],
                why_user=why["user"],
                why_manager=why["manager"],
                why_technical=why["technical"],
                what_to_do=item["what_to_do"],
                impact_zones=tuple(ImpactZone(z) for z in item["impact_zones"]),
                severity=Severity(item["severity"]),
                confidence=Confidence(item["confidence"]),
                modified_score=int(item.get("modified_score", 0)),
                malicious_score=int(item.get("malicious_score", 0)),
                attack_ids=tuple(item.get("attack_ids", [])),
                gate_failed=GateId(item["gate_failed"]) if item.get("gate_failed") else None,
                is_yara_malware_family=bool(item.get("is_yara_malware_family", False)),
            )
            self.register(rule)
            count += 1
        return count

    def load_directory(self, directory: Path) -> int:
        """Load all *.yaml / *.yml rule files from a directory."""
        if not directory.exists():
            return 0
        total = 0
        for path in sorted(directory.glob("*.y*ml")):
            total += self.load_yaml_file(path)
        return total
