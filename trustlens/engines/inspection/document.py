"""Document Lens (DOC-001 through DOC-008) orchestrator."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from trustlens.core.branding import APP_VERSION
from trustlens.core.orchestration.gates import GateSignal, evaluate_gates
from trustlens.core.orchestration.rules import RuleDefinition, RuleRegistry
from trustlens.core.orchestration.scoring import decide_verdict
from trustlens.core.schemas import (
    Assessment,
    Asset,
    AssetHashes,
    AssetType,
    CollectionStatus,
    Confidence,
    CoverageInfo,
    EvidenceRef,
    Finding,
    GateId,
    GateStatus,
    ImpactZone,
    Observation,
    Severity,
    utc_now,
)
from trustlens.workers.pool import WorkerPool

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[3] / "data" / "rules"


class DocumentLens:
    """Inspects Office and PDF documents strictly inside the warm worker pool."""

    def __init__(
        self,
        *,
        worker_pool: WorkerPool,
        rules_dir: Path | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
    ) -> None:
        self.worker_pool = worker_pool
        self.rules_dir = rules_dir or DEFAULT_RULES_DIR
        self.rules = RuleRegistry()
        doc_rules = self.rules_dir / "document_rules.yaml"
        if doc_rules.exists():
            self.rules.load_yaml_file(doc_rules)
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days

    def _build_rule_finding(
        self,
        rule_id: str,
        *,
        where: str,
        found: str,
        evidence: list[EvidenceRef],
        asset_id: Any,
        obs_ids: list[Any],
    ) -> Finding:
        rule = self.rules.get(rule_id)
        if rule is None:
            rule = RuleDefinition(
                rule_id=rule_id,
                rule_version="1.0.0",
                lens="document",
                engine="inspection",
                title=f"Document rule {rule_id}",
                found_template=found,
                why_user="This document triggered a static structure check.",
                why_manager="Document active content warrants verification.",
                why_technical=found,
                what_to_do="Review the document source before enabling active features.",
                impact_zones=(ImpactZone.EXECUTION_CODE,),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
            )
        return rule.build_finding(
            where=where,
            found_detail=found,
            evidence=evidence,
            asset_id=asset_id,
            observation_ids=obs_ids,
        )

    def inspect_file(self, file_path: Path) -> Assessment:
        started_at = utc_now()
        not_checked = ["dynamic_macro_execution", "external_link_fetch", "kernel_memory"]
        errors: list[str] = []

        res = self.worker_pool.execute("inspect_document", {"path": str(file_path)})
        if not res.get("ok"):
            err = str(res.get("error", "Document worker error"))
            errors.append(err)
            asset = Asset(
                asset_type=AssetType.FILE,
                name=file_path.name or str(file_path),
                path=str(file_path),
                platform=sys.platform,
                collection_source="document_lens",
            )
            obs = Observation(
                asset_id=asset.id,
                collector_id="document_worker",
                observation_type="worker_error",
                normalized_value={"error": err},
                collection_status=CollectionStatus.FAILED,
                error_detail=err,
            )
            gates = evaluate_gates(findings=[])
            summary = decide_verdict(findings=[], gate_results=gates, cannot_inspect=True)
            return Assessment(
                scope="document_lens",
                target=str(file_path),
                verdict=summary.verdict,
                severity=summary.severity,
                confidence=summary.confidence,
                started_at=started_at,
                completed_at=utc_now(),
                tool_version=APP_VERSION,
                ruleset_version=self.ruleset_version,
                data_age_days=self.data_age_days,
                coverage=CoverageInfo(checks_not_performed=not_checked),
                not_checked=not_checked,
                errors=errors,
                assets=[asset],
                observations=[obs],
                gate_results=gates,
                summary="Document could not be inspected.",
            )

        asset = Asset(
            asset_type=AssetType.FILE,
            name=file_path.name,
            path=str(file_path),
            hashes=AssetHashes(sha256=res.get("sha256"), md5=res.get("md5")),
            platform=sys.platform,
            collection_source="document_lens",
            metadata={
                "size_bytes": res.get("size_bytes"),
                "doc_type": res.get("doc_type"),
            },
        )
        obs = Observation(
            asset_id=asset.id,
            collector_id="document_worker",
            observation_type="document_static_profile",
            normalized_value={
                "doc_type": res.get("doc_type"),
                "has_macros": res.get("has_macros", False),
                "pdf_keywords": res.get("pdf_keywords", []),
                "remote_templates": res.get("remote_templates", []),
                "embedded_objects": res.get("embedded_objects", []),
                "dde_hits": res.get("dde_hits", []),
            },
            collection_status=CollectionStatus.COLLECTED,
        )
        obs_ids = [obs.id]
        where_str = str(file_path)
        findings: list[Finding] = []
        cannot_inspect = bool(res.get("cannot_inspect", False))

        if cannot_inspect:
            reason = str(res.get("cannot_inspect_reason", "Document could not be parsed"))
            findings.append(
                self._build_rule_finding(
                    "DOC-008",
                    where=where_str,
                    found=reason,
                    evidence=[EvidenceRef(source="document_parser", detail={"reason": reason})],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )
        else:
            if res.get("has_macros"):
                findings.append(
                    self._build_rule_finding(
                        "DOC-001",
                        where=where_str,
                        found="Embedded VBA/XLM macro streams detected.",
                        evidence=[EvidenceRef(source="oletools_olevba", snippet="VBA macros present")],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            if res.get("auto_exec_hits"):
                hits = res["auto_exec_hits"]
                findings.append(
                    self._build_rule_finding(
                        "DOC-002",
                        where=where_str,
                        found=f"Auto-exec macro triggers detected: {', '.join(hits)}.",
                        evidence=[EvidenceRef(source="oletools_olevba", detail={"triggers": hits})],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            if res.get("suspicious_macro_hits"):
                hits = res["suspicious_macro_hits"]
                findings.append(
                    self._build_rule_finding(
                        "DOC-003",
                        where=where_str,
                        found=f"Suspicious macro execution/network APIs referenced: {', '.join(hits)}.",
                        evidence=[EvidenceRef(source="oletools_olevba", detail={"keywords": hits})],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            if res.get("remote_templates"):
                targets = res["remote_templates"]
                findings.append(
                    self._build_rule_finding(
                        "DOC-004",
                        where=where_str,
                        found=f"External OOXML template/relationship targets: {', '.join(targets[:5])}.",
                        evidence=[EvidenceRef(source="ooxml_rels", detail={"targets": targets})],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            if res.get("embedded_objects"):
                objs = res["embedded_objects"]
                findings.append(
                    self._build_rule_finding(
                        "DOC-005",
                        where=where_str,
                        found=f"Embedded OLE objects found: {', '.join(objs[:5])}.",
                        evidence=[EvidenceRef(source="ole_embeddings", detail={"objects": objs})],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            if res.get("dde_hits"):
                dde = res["dde_hits"]
                findings.append(
                    self._build_rule_finding(
                        "DOC-006",
                        where=where_str,
                        found=f"DDE/command formula markers found: {', '.join(dde[:5])}.",
                        evidence=[EvidenceRef(source="dde_scanner", detail={"matches": dde})],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            if res.get("pdf_keywords"):
                kws = res["pdf_keywords"]
                kw_names = [k["keyword"] for k in kws]
                findings.append(
                    self._build_rule_finding(
                        "DOC-007",
                        where=where_str,
                        found=f"PDF active keywords matched: {', '.join(kw_names)}.",
                        evidence=[
                            EvidenceRef(
                                source="pdf_scanner",
                                offset=k.get("offset"),
                                length=k.get("length"),
                                snippet=k.get("keyword"),
                            )
                            for k in kws
                        ],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )

        applicable = (GateId.G1, GateId.G3, GateId.G4, GateId.G5, GateId.G6)
        signals = {
            GateId.G1: GateSignal(
                gate_id=GateId.G1,
                status=GateStatus.PASSED,
                summary="Document identity and cryptographic hashes recorded.",
            ),
            GateId.G3: GateSignal(
                gate_id=GateId.G3,
                status=GateStatus.NOT_CHECKED,
                summary="Document cryptographic publisher provenance could not be verified.",
            ),
            GateId.G4: GateSignal(
                gate_id=GateId.G4,
                status=GateStatus.FAILED if cannot_inspect else GateStatus.PASSED,
                summary=(
                    str(res.get("cannot_inspect_reason", "Document could not be parsed"))
                    if cannot_inspect
                    else "Document structure parsed within bounds."
                ),
            ),
            GateId.G5: GateSignal(
                gate_id=GateId.G5,
                status=GateStatus.PASSED,
                summary="No active macro, DDE, remote template, or PDF script triggers found.",
            ),
            GateId.G6: GateSignal(
                gate_id=GateId.G6,
                status=GateStatus.PASSED,
                summary="No policy violations triggered.",
            ),
        }
        gate_results = evaluate_gates(
            findings=findings,
            signals=signals,
            applicable_gates=applicable,
        )
        summary = decide_verdict(
            findings=findings,
            gate_results=gate_results,
            cannot_inspect=cannot_inspect,
        )
        passed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.PASSED]
        failed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.FAILED]

        return Assessment(
            scope="document_lens",
            target=where_str,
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
                checks_not_performed=not_checked,
            ),
            not_checked=not_checked,
            errors=errors,
            assets=[asset],
            observations=[obs],
            gate_results=gate_results,
            findings=findings,
            summary=f"Document inspection completed with verdict {summary.verdict.value}.",
        )
