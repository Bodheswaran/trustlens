"""Core inspection orchestration engine connecting worker pool, rules, gates, and verdicts."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

from trustlens.core.branding import APP_VERSION
from trustlens.core.orchestration.gates import GateSignal, evaluate_gates
from trustlens.core.orchestration.knowledge import KnowledgeStore
from trustlens.core.orchestration.rules import RuleRegistry
from trustlens.core.orchestration.scoring import decide_verdict
from trustlens.core.schemas import (
    Assessment,
    Asset,
    AssetHashes,
    AssetType,
    CollectionStatus,
    CoverageInfo,
    EvidenceRef,
    Finding,
    GateId,
    GateStatus,
    Observation,
    utc_now,
)
from trustlens.workers.pool import WorkerPool

RuleEvaluator = Callable[
    [dict[str, Any], Asset, list[Observation], RuleRegistry, KnowledgeStore],
    tuple[list[Finding], dict[GateId, GateSignal], list[str]],
]


class InspectionEngine:
    """Orchestrates read-only inspection via isolated workers and deterministic rules."""

    def __init__(
        self,
        *,
        worker_pool: WorkerPool,
        rules: RuleRegistry | None = None,
        knowledge: KnowledgeStore | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
    ) -> None:
        self.worker_pool = worker_pool
        self.rules = rules or RuleRegistry()
        self.knowledge = knowledge or KnowledgeStore()
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days

    def inspect_file(
        self,
        file_path: Path,
        *,
        scope: str = "artifact_basic",
        worker_action: str = "inspect_basic",
        evaluator: RuleEvaluator | None = None,
        applicable_gates: tuple[GateId, ...] = (GateId.G1, GateId.G2, GateId.G4, GateId.G6),
        not_checked: list[str] | None = None,
    ) -> Assessment:
        """Inspect a single file through the warm worker pool without parsing in-process."""
        started_at = utc_now()
        errors: list[str] = []
        default_not_checked = list(
            not_checked
            or [
                "dynamic_execution",
                "kernel_memory",
                "remote_cloud_reputation",
            ]
        )

        worker_result = self.worker_pool.execute(
            worker_action,
            {"path": str(file_path)},
        )

        if not worker_result.get("ok"):
            err_msg = str(worker_result.get("error", "Worker failed to inspect artifact"))
            errors.append(err_msg)
            asset = Asset(
                asset_type=AssetType.FILE,
                name=file_path.name or str(file_path),
                path=str(file_path),
                platform=sys.platform,
                collection_source="worker_basic",
            )
            obs = Observation(
                asset_id=asset.id,
                collector_id="parser_worker",
                observation_type="worker_error",
                normalized_value={"error": err_msg},
                collection_status=CollectionStatus.FAILED,
                error_detail=err_msg,
            )
            gate_results = evaluate_gates(
                findings=[],
                signals={
                    g: GateSignal(
                        gate_id=g,
                        status=GateStatus.NOT_CHECKED,
                        summary="Check skipped because artifact could not be inspected.",
                        reason=err_msg,
                    )
                    for g in applicable_gates
                },
                applicable_gates=applicable_gates,
            )
            summary = decide_verdict(
                findings=[],
                gate_results=gate_results,
                cannot_inspect=True,
            )
            return Assessment(
                scope=scope,
                target=str(file_path),
                verdict=summary.verdict,
                severity=summary.severity,
                confidence=summary.confidence,
                modified_score=summary.modified_score,
                malicious_score=summary.malicious_score,
                started_at=started_at,
                completed_at=utc_now(),
                tool_version=APP_VERSION,
                ruleset_version=self.ruleset_version,
                data_age_days=self.data_age_days,
                coverage=CoverageInfo(
                    checks_not_performed=default_not_checked,
                    not_checked_reasons={k: err_msg for k in default_not_checked},
                ),
                not_checked=default_not_checked,
                errors=errors,
                assets=[asset],
                observations=[obs],
                gate_results=gate_results,
                findings=[],
                summary="Artifact could not be inspected.",
            )

        hashes = AssetHashes(
            sha256=worker_result.get("sha256"),
            md5=worker_result.get("md5"),
        )
        asset = Asset(
            asset_type=AssetType.FILE,
            name=file_path.name,
            path=str(file_path),
            hashes=hashes,
            platform=sys.platform,
            collection_source="parser_worker",
            metadata={
                "size_bytes": worker_result.get("size_bytes"),
                "magic_type": worker_result.get("magic_type"),
                "entropy": worker_result.get("entropy"),
            },
        )
        obs = Observation(
            asset_id=asset.id,
            collector_id="parser_worker",
            observation_type="basic_file_telemetry",
            normalized_value={
                "size_bytes": worker_result.get("size_bytes"),
                "sha256": worker_result.get("sha256"),
                "md5": worker_result.get("md5"),
                "magic_type": worker_result.get("magic_type"),
                "entropy": worker_result.get("entropy"),
            },
            collection_status=CollectionStatus.COLLECTED,
        )
        observations = [obs]

        cannot_inspect = bool(worker_result.get("cannot_inspect", False))
        findings: list[Finding] = []
        signals: dict[GateId, GateSignal] = {}
        extra_not_checked: list[str] = []

        if evaluator is not None:
            findings, signals, extra_not_checked = evaluator(
                worker_result, asset, observations, self.rules, self.knowledge
            )
        else:
            # Default vertical-slice gate signals when only basic telemetry runs
            signals = {
                GateId.G1: GateSignal(
                    gate_id=GateId.G1,
                    status=GateStatus.PASSED,
                    summary="File identity and cryptographic hashes recorded.",
                ),
                GateId.G2: GateSignal(
                    gate_id=GateId.G2,
                    status=GateStatus.NOT_CHECKED,
                    summary="Authenticode integrity check not performed in basic vertical slice.",
                ),
                GateId.G4: GateSignal(
                    gate_id=GateId.G4,
                    status=GateStatus.PASSED if not cannot_inspect else GateStatus.FAILED,
                    summary=(
                        "Basic file size and header bounds passed."
                        if not cannot_inspect
                        else str(worker_result.get("cannot_inspect_reason", "Bounds exceeded"))
                    ),
                ),
                GateId.G6: GateSignal(
                    gate_id=GateId.G6,
                    status=GateStatus.PASSED,
                    summary="No local policy violations matched.",
                ),
            }
            if worker_result.get("magic_type") == "unknown_or_text" and self.rules.get("MOCK-001"):
                rule = self.rules.get("MOCK-001")
                assert rule is not None
                findings.append(
                    rule.build_finding(
                        where=str(file_path),
                        evidence=[
                            EvidenceRef(
                                source="magic_bytes",
                                offset=0,
                                length=4,
                                snippet=str(worker_result.get("magic_type")),
                            )
                        ],
                        asset_id=asset.id,
                        observation_ids=[obs.id],
                    )
                )

        gate_results = evaluate_gates(
            findings=findings,
            signals=signals,
            applicable_gates=applicable_gates,
        )
        yara_malware_hit = any(
            (r := self.rules.get(f.rule_id)) is not None and r.is_yara_malware_family
            for f in findings
        )
        summary = decide_verdict(
            findings=findings,
            gate_results=gate_results,
            cannot_inspect=cannot_inspect,
            yara_malware_family_match=yara_malware_hit,
        )

        combined_not_checked = sorted(set(default_not_checked + extra_not_checked))
        passed_checks = [
            f"gate_{g.gate_id.value}"
            for g in gate_results
            if g.status == GateStatus.PASSED
        ]
        failed_checks = [
            f"gate_{g.gate_id.value}"
            for g in gate_results
            if g.status == GateStatus.FAILED
        ]
        not_perf = [
            f"gate_{g.gate_id.value}"
            for g in gate_results
            if g.status == GateStatus.NOT_CHECKED
        ] + combined_not_checked

        return Assessment(
            scope=scope,
            target=str(file_path),
            verdict=summary.verdict,
            severity=summary.severity,
            confidence=summary.confidence,
            modified_score=summary.modified_score,
            malicious_score=summary.malicious_score,
            started_at=started_at,
            completed_at=utc_now(),
            tool_version=APP_VERSION,
            ruleset_version=self.ruleset_version,
            data_age_days=self.data_age_days,
            coverage=CoverageInfo(
                checks_passed=passed_checks,
                checks_failed=failed_checks,
                checks_not_performed=not_perf,
            ),
            not_checked=combined_not_checked,
            errors=errors,
            assets=[asset],
            observations=observations,
            gate_results=gate_results,
            findings=findings,
            summary=f"Inspection completed with verdict {summary.verdict.value}.",
        )
