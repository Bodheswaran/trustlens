"""SBOM supply-chain analyzer: SPDX/CycloneDX import/export, dependency path tracing, and CVE correlation."""

from __future__ import annotations

import json
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from trustlens.core.branding import APP_NAME, APP_VERSION
from trustlens.core.orchestration.gates import GateSignal, evaluate_gates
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
    WhyItMatters,
    utc_now,
)
from trustlens.engines.vulnerability.matcher import OfflineCveMatcher
from trustlens.workers.pool import WorkerError, WorkerPool

MAX_DEP_PATH_DEPTH = 25


def trace_dependency_paths(
    *,
    roots: list[str],
    edges: dict[str, list[str]],
    target_ref: str,
    max_depth: int = MAX_DEP_PATH_DEPTH,
) -> list[list[str]]:
    """Bounded BFS finding shortest dependency paths from root(s) to a flagged component."""
    if not roots:
        roots = list(edges.keys())
    paths: list[list[str]] = []
    for root in roots:
        if root == target_ref:
            paths.append([root])
            continue
        q: deque[list[str]] = deque([[root]])
        visited: set[str] = {root}
        while q:
            path = q.popleft()
            if len(path) > max_depth:
                continue
            cur = path[-1]
            for nxt in edges.get(cur, []):
                if nxt == target_ref:
                    paths.append(path + [nxt])
                    if len(paths) >= 10:
                        return paths
                elif nxt not in visited:
                    visited.add(nxt)
                    q.append(path + [nxt])
    return paths


def export_spdx_json(
    *,
    document_name: str,
    components: list[dict[str, Any]],
    edges: dict[str, list[str]] | None = None,
) -> str:
    """Export normalized SBOM components to SPDX 2.3 JSON."""
    packages = []
    describes = []
    for idx, c in enumerate(components):
        spdx_id = c.get("ref_id") or f"SPDXRef-Pkg-{idx}"
        if not str(spdx_id).startswith("SPDXRef-"):
            spdx_id = f"SPDXRef-Pkg-{idx}"
        describes.append(spdx_id)
        ext_refs = []
        if c.get("purl"):
            ext_refs.append(
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": c["purl"],
                }
            )
        pkg = {
            "SPDXID": spdx_id,
            "name": c.get("name", "unknown"),
            "versionInfo": c.get("version") or "NOASSERTION",
            "downloadLocation": "NOASSERTION",
            "licenseConcluded": (c.get("licenses") or ["NOASSERTION"])[0],
            "externalRefs": ext_refs,
        }
        packages.append(pkg)

    rels = []
    if edges:
        for src, dsts in edges.items():
            for dst in dsts:
                rels.append(
                    {
                        "spdxElementId": src,
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": dst,
                    }
                )

    payload = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": document_name,
        "documentNamespace": f"urn:{APP_NAME.lower()}:spdx:{uuid4()}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [f"Tool: {APP_NAME}-{APP_VERSION}"],
        },
        "documentDescribes": describes[:1],
        "packages": packages,
        "relationships": rels,
    }
    return json.dumps(payload, indent=2)


def export_cyclonedx_json(
    *,
    document_name: str,
    components: list[dict[str, Any]],
    edges: dict[str, list[str]] | None = None,
    root_version: str | None = None,
    root_purl: str | None = None,
    root_licenses: list[str] | None = None,
) -> str:
    """Export normalized SBOM components to CycloneDX 1.5 JSON."""
    cdx_comps = []
    for c in components:
        item: dict[str, Any] = {
            "type": "library",
            "bom-ref": c.get("ref_id") or c.get("name"),
            "name": c.get("name", "unknown"),
        }
        if c.get("version"):
            item["version"] = c["version"]
        if c.get("purl"):
            item["purl"] = c["purl"]
        if c.get("licenses"):
            item["licenses"] = [{"license": {"id": l}} for l in c["licenses"]]
        if c.get("hashes"):
            item["hashes"] = [
                {"alg": alg.upper(), "content": val}
                for alg, val in c["hashes"].items()
            ]
        cdx_comps.append(item)

    root_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": f"{document_name}@{root_version}" if root_version else document_name,
        "name": document_name,
    }
    if root_version:
        root_component["version"] = root_version
    if root_purl:
        root_component["purl"] = root_purl
    if root_licenses:
        root_component["licenses"] = [
            {"license": {"id": license_id}}
            for license_id in root_licenses
        ]

    deps = [
        {"ref": src, "dependsOn": dsts}
        for src, dsts in (edges or {}).items()
    ]
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": root_component,
        },
        "components": cdx_comps,
        "dependencies": deps,
    }
    return json.dumps(payload, indent=2)


class SbomAnalyzer:
    """Analyzes SPDX/CycloneDX SBOMs via isolated workers without installing/running packages."""

    def __init__(
        self,
        *,
        worker_pool: WorkerPool,
        cve_matcher: OfflineCveMatcher | None = None,
        cve_packs_loaded: int | None = None,
        ruleset_version: str = "1.0.0",
    ) -> None:
        self.worker_pool = worker_pool
        self.cve_matcher = cve_matcher
        self.cve_packs_loaded = (
            cve_packs_loaded
            if cve_packs_loaded is not None
            else (1 if cve_matcher is not None else 0)
        )
        self.ruleset_version = ruleset_version

    def inspect_sbom(self, file_path: Path) -> Assessment:
        started_at = utc_now()
        not_checked = ["package_download_or_install", "runtime_reachability"]
        if self.cve_packs_loaded <= 0 or self.cve_matcher is None:
            not_checked.append("offline_cve_matching")
        try:
            res = self.worker_pool.execute("inspect_sbom", {"path": str(file_path)})
        except WorkerError as exc:
            res = {"ok": False, "error": f"SBOM worker failed: {exc}"}

        if not res.get("ok") or res.get("cannot_inspect"):
            reason = str(
                res.get("cannot_inspect_reason")
                or res.get("error")
                or "SBOM could not be inspected"
            )
            asset = Asset(
                asset_type=AssetType.FILE,
                name=file_path.name or str(file_path),
                path=str(file_path),
                hashes=AssetHashes(sha256=res.get("sha256")) if res.get("sha256") else AssetHashes(),
                collection_source="sbom_analyzer",
            )
            obs = Observation(
                asset_id=asset.id,
                collector_id="sbom_worker",
                observation_type="sbom_error",
                normalized_value={"reason": reason},
                collection_status=CollectionStatus.FAILED,
                error_detail=reason,
            )
            gates = evaluate_gates(findings=[])
            summary = decide_verdict(findings=[], gate_results=gates, cannot_inspect=True)
            return Assessment(
                scope="sbom_supply_chain",
                target=str(file_path),
                verdict=summary.verdict,
                severity=summary.severity,
                confidence=summary.confidence,
                started_at=started_at,
                completed_at=utc_now(),
                tool_version=APP_VERSION,
                ruleset_version=self.ruleset_version,
                coverage=CoverageInfo(checks_not_performed=not_checked),
                not_checked=not_checked,
                errors=[reason],
                assets=[asset],
                observations=[obs],
                gate_results=gates,
                summary=reason,
            )

        components = res.get("components", [])
        edges = res.get("edges", {})
        roots = res.get("roots", [])
        truncated = bool(res.get("truncated", False))
        truncation_reason = res.get("truncation_reason")
        total_components = int(res.get("total_components", len(components)))
        returned_components = int(res.get("returned_components", len(components)))
        total_edges = int(res.get("total_edges", len(edges)))
        returned_edges = int(res.get("returned_edges", len(edges)))
        file_changed = bool(res.get("file_changed_during_read", False))
        if truncated and "truncated_sbom_components" not in not_checked:
            not_checked.append("truncated_sbom_components")
        if file_changed and "file_changed_during_read" not in not_checked:
            not_checked.append("file_changed_during_read")

        sbom_asset = Asset(
            asset_type=AssetType.FILE,
            name=file_path.name,
            path=str(file_path),
            hashes=AssetHashes(sha256=res.get("sha256")),
            collection_source="sbom_analyzer",
            metadata={
                "sbom_format": res.get("sbom_format"),
                "spec_version": res.get("spec_version"),
                "component_count": total_components,
                "returned_components": returned_components,
                "truncated": truncated,
                "truncation_reason": truncation_reason,
                "file_changed_during_read": file_changed,
            },
        )
        assets: list[Asset] = [sbom_asset]
        for c in components[:100]:
            sha = (c.get("hashes") or {}).get("sha256") or (c.get("hashes") or {}).get("sha-256")
            assets.append(
                Asset(
                    asset_type=AssetType.SBOM_COMPONENT,
                    name=str(c.get("name")),
                    hashes=AssetHashes(sha256=sha) if sha and len(sha) == 64 else AssetHashes(),
                    collection_source="sbom_analyzer",
                    metadata={
                        "version": c.get("version"),
                        "purl": c.get("purl"),
                        "licenses": c.get("licenses", []),
                    },
                )
            )

        findings: list[Finding] = []
        matched_records: list[dict[str, Any]] = []
        match_status_by_comp: dict[str, str] = {}
        if self.cve_matcher is not None and self.cve_packs_loaded > 0 and components:
            ref_by_name = {c["name"]: c["ref_id"] for c in components}
            cve_hits = self.cve_matcher.match_components(components)
            for hit in cve_hits:
                if hit.match_quality.value == "insufficient_data":
                    match_status_by_comp.setdefault(hit.component_name, "insufficient_data")
                    continue
                match_status_by_comp[hit.component_name] = (
                    f"{hit.cve_id} ({hit.match_quality.value})"
                )
                target_ref = ref_by_name.get(hit.component_name, hit.component_name)
                dep_paths = trace_dependency_paths(
                    roots=roots, edges=edges, target_ref=target_ref
                )
                matched_records.append(
                    {
                        "cve_id": hit.cve_id,
                        "component": hit.component_name,
                        "version": hit.component_version,
                        "quality": hit.match_quality.value,
                        "dependency_paths": dep_paths,
                    }
                )
                findings.append(
                    Finding(
                        rule_id="SBOM-001",
                        rule_version="1.0.0",
                        lens="sbom",
                        engine="sbom",
                        title=f"Flagged SBOM component {hit.component_name} ({hit.cve_id})",
                        found=(
                            f"Component {hit.component_name}@{hit.component_version} matched "
                            f"{hit.cve_id} ({hit.match_quality.value}); paths={dep_paths}"
                        ),
                        where=f"{file_path.name} -> {hit.component_name}",
                        why_it_matters=WhyItMatters(
                            user=f"A dependency listed in this software bill of materials matched an offline advisory ({hit.cve_id}).",
                            manager=hit.exploitability_disclaimer,
                            technical=f"Dependency paths: {dep_paths}. {hit.exploitability_disclaimer}",
                        ),
                        impact_zones=[ImpactZone.SYSTEM_POSTURE],
                        modified_score=0,
                        malicious_score=45 if hit.severity in (Severity.HIGH, Severity.CRITICAL) else 20,
                        confidence=Confidence.HIGH if hit.match_quality.value == "exact" else Confidence.MEDIUM,
                        severity=hit.severity,
                        what_to_do="Review the dependency path and check whether an updated component version is available.",
                        evidence=[
                            EvidenceRef(
                                source=f"sbom:{res.get('sbom_format')}",
                                detail={
                                    "cve_id": hit.cve_id,
                                    "dependency_paths": dep_paths,
                                    "source_record": hit.source_record,
                                },
                            )
                        ],
                        gate_failed=GateId.G6 if hit.severity in (Severity.HIGH, Severity.CRITICAL) else None,
                        asset_id=sbom_asset.id,
                    )
                )

        structured_components: list[dict[str, Any]] = []
        for c in components[:500]:
            hashes_dict = c.get("hashes") or {}
            comp_hash = (
                hashes_dict.get("sha256")
                or hashes_dict.get("sha-256")
                or (next(iter(hashes_dict.values())) if hashes_dict else None)
            )
            lic_list = c.get("licenses") or []
            cname = str(c.get("name") or "")
            if self.cve_packs_loaded <= 0 or self.cve_matcher is None:
                mstatus = "not_checked (no CVE pack loaded)"
            else:
                mstatus = match_status_by_comp.get(cname, "no_known_cve_match")
            structured_components.append(
                {
                    "name": cname,
                    "version": c.get("version"),
                    "purl": c.get("purl"),
                    "license": ", ".join(str(x) for x in lic_list) if lic_list else None,
                    "hash": comp_hash,
                    "match_status": mstatus,
                }
            )

        active_pack_meta: dict[str, Any] | None = None
        pack_versions_map: dict[str, str] = {}
        pack_age_days = 0
        if self.cve_matcher is not None and self.cve_packs_loaded > 0:
            pack_versions_map = {self.cve_matcher.pack_id: self.cve_matcher.pack_version}
            pack_age_days = int(getattr(self.cve_matcher, "pack_age_days", 0))
            active_pack_meta = {
                "pack_id": self.cve_matcher.pack_id,
                "pack_version": self.cve_matcher.pack_version,
                "age_days": pack_age_days,
            }

        obs = Observation(
            asset_id=sbom_asset.id,
            collector_id="sbom_worker",
            observation_type="sbom_parsed",
            normalized_value={
                "sbom_format": res.get("sbom_format"),
                "spec_version": res.get("spec_version"),
                "component_count": total_components,
                "total_components": total_components,
                "returned_components": returned_components,
                "total_edges": total_edges,
                "returned_edges": returned_edges,
                "truncated": truncated,
                "truncation_reason": truncation_reason,
                "file_changed_during_read": file_changed,
                "cve_packs_loaded": self.cve_packs_loaded,
                "active_cve_pack": active_pack_meta,
                "structured_components": structured_components,
                "components": components[:200],
                "edges": edges,
                "roots": roots,
                "cve_matches": matched_records,
            },
            collection_status=CollectionStatus.COLLECTED,
        )

        applicable = (GateId.G1, GateId.G3, GateId.G4, GateId.G6)
        signals = {
            GateId.G1: GateSignal(gate_id=GateId.G1, status=GateStatus.PASSED, summary="SBOM parsed and hashed."),
            GateId.G3: GateSignal(gate_id=GateId.G3, status=GateStatus.NOT_CHECKED, summary="SBOM signature provenance not verified."),
            GateId.G4: GateSignal(gate_id=GateId.G4, status=GateStatus.PASSED, summary="SBOM structure and bounds passed."),
            GateId.G6: GateSignal(gate_id=GateId.G6, status=GateStatus.PASSED, summary="No high/critical component advisories matched."),
        }
        gate_results = evaluate_gates(findings=findings, signals=signals, applicable_gates=applicable)
        summary = decide_verdict(findings=findings, gate_results=gate_results)
        checks_passed = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.PASSED]
        if active_pack_meta is not None:
            checks_passed.append("offline_cve_matching")
        summary_text = (
            f"SBOM ({res.get('sbom_format')}) analyzed {returned_components} of {total_components} "
            f"component(s) (response truncated: {truncation_reason}); verdict {summary.verdict.value}."
            if truncated
            else f"SBOM ({res.get('sbom_format')}) analyzed {total_components} component(s); verdict {summary.verdict.value}."
        )
        return Assessment(
            scope="sbom_supply_chain",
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
            pack_versions=pack_versions_map,
            data_age_days=pack_age_days,
            coverage=CoverageInfo(
                checks_passed=checks_passed,
                checks_failed=[f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.FAILED],
                checks_not_performed=not_checked,
            ),
            not_checked=not_checked,
            assets=assets,
            observations=[obs],
            gate_results=gate_results,
            findings=findings,
            summary=summary_text,
        )
