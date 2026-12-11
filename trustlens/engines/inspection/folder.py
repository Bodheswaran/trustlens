"""Folder Lens (FOL-001 through FOL-007) with bounded traversal and catalog short-circuit."""

from __future__ import annotations

import os
import stat
import sys
from concurrent.futures import ThreadPoolExecutor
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
from trustlens.platform.base import PlatformAdapter, get_platform_adapter
from trustlens.storage.catalog import KnownGoodCatalog
from trustlens.workers.pool import WorkerPool

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[3] / "data"
DEFAULT_MAX_DEPTH = 5
DEFAULT_MAX_FILES = 5000
DEFAULT_BATCH_SIZE = 100

_SEV_WEIGHT = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _is_reparse_or_symlink(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        if hasattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT"):
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                return True
    except OSError:
        return True
    return False


class FolderLens:
    """Quick folder triage using warm worker pool and known_good.sqlite short-circuit."""

    def __init__(
        self,
        *,
        worker_pool: WorkerPool,
        rules_dir: Path | None = None,
        yara_dir: Path | None = None,
        catalog_path: Path | None = None,
        platform_adapter: PlatformAdapter | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
    ) -> None:
        self.worker_pool = worker_pool
        self.rules_dir = rules_dir or (DEFAULT_DATA_DIR / "rules")
        self.yara_dir = yara_dir or (DEFAULT_DATA_DIR / "yara")
        self.catalog_path = catalog_path
        self.platform = platform_adapter or get_platform_adapter()

        self.rules = RuleRegistry()
        fol_rules = self.rules_dir / "folder_rules.yaml"
        if fol_rules.exists():
            self.rules.load_yaml_file(fol_rules)
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days

    def _collect_files(
        self,
        root: Path,
        *,
        max_depth: int,
        max_files: int,
    ) -> tuple[list[Path], list[str], bool]:
        """Traverse directory safely rejecting symlinks, reparse points, and loops."""
        files: list[Path] = []
        skipped: list[str] = []
        truncated = False
        visited_dirs: set[str] = set()

        def _walk(current: Path, depth: int) -> None:
            nonlocal truncated
            if truncated or depth > max_depth:
                if depth > max_depth:
                    skipped.append(f"{current} (exceeded max depth {max_depth})")
                return
            try:
                canonical = os.path.realpath(current)
            except OSError as exc:
                skipped.append(f"{current} (realpath error: {exc})")
                return
            if canonical in visited_dirs:
                skipped.append(f"{current} (directory loop rejected)")
                return
            visited_dirs.add(canonical)

            try:
                with os.scandir(current) as it:
                    entries = sorted(it, key=lambda e: e.name.lower())
            except OSError as exc:
                skipped.append(f"{current} (unreadable directory: {exc})")
                return

            for entry in entries:
                if len(files) >= max_files:
                    truncated = True
                    return
                if _is_reparse_or_symlink(entry):
                    skipped.append(f"{entry.path} (symlink/reparse point skipped)")
                    continue
                if entry.is_dir(follow_symlinks=False):
                    _walk(Path(entry.path), depth + 1)
                elif entry.is_file(follow_symlinks=False):
                    files.append(Path(entry.path))

        _walk(root, 0)
        return files, skipped, truncated

    def _rule_finding(
        self,
        rule_id: str,
        *,
        where: str,
        found: str,
        evidence: list[EvidenceRef],
        asset_id: Any,
        obs_ids: list[Any],
        severity_override: Severity | None = None,
    ) -> Finding:
        rule = self.rules.get(rule_id)
        if rule is None:
            rule = RuleDefinition(
                rule_id=rule_id,
                rule_version="1.0.0",
                lens="folder",
                engine="inspection",
                title=f"Folder rule {rule_id}",
                found_template=found,
                why_user="This folder item triggered a triage check.",
                why_manager="Folder triage item warrants review.",
                why_technical=found,
                what_to_do="Inspect this item with Download or Document Lens.",
                impact_zones=(ImpactZone.FILE_INTEGRITY,),
                severity=severity_override or Severity.LOW,
                confidence=Confidence.MEDIUM,
            )
        f = rule.build_finding(
            where=where,
            found_detail=found,
            evidence=evidence,
            asset_id=asset_id,
            observation_ids=obs_ids,
        )
        if severity_override is not None:
            f = f.model_copy(update={"severity": severity_override})
        return f

    def inspect_folder(
        self,
        folder_path: Path,
        *,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_files: int = DEFAULT_MAX_FILES,
        batch_size: int = DEFAULT_BATCH_SIZE,
    ) -> Assessment:
        started_at = utc_now()
        not_checked = ["deep_pe_imports", "dynamic_execution", "online_reputation"]
        errors: list[str] = []

        if not folder_path.exists() or not folder_path.is_dir():
            err = f"Folder does not exist or is not a directory: {folder_path}"
            errors.append(err)
            gates = evaluate_gates(findings=[])
            summary = decide_verdict(findings=[], gate_results=gates, cannot_inspect=True)
            return Assessment(
                scope="folder_lens",
                target=str(folder_path),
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
                gate_results=gates,
                summary="Folder could not be inspected.",
            )

        collected_files, skipped_entries, truncated = self._collect_files(
            folder_path, max_depth=max_depth, max_files=max_files
        )
        if truncated:
            not_checked.append(f"files_beyond_cap_{max_files}")

        folder_asset = Asset(
            asset_type=AssetType.FOLDER,
            name=folder_path.name or str(folder_path),
            path=str(folder_path),
            platform=self.platform.platform_name,
            collection_source="folder_lens",
            metadata={
                "files_discovered": len(collected_files),
                "skipped_count": len(skipped_entries),
                "truncated": truncated,
            },
        )

        # Dispatch file batches concurrently across the warm worker pool
        batches = [
            [str(p) for p in collected_files[i : i + batch_size]]
            for i in range(0, len(collected_files), batch_size)
        ]
        worker_items: list[dict[str, Any]] = []
        if batches:
            with ThreadPoolExecutor(max_workers=self.worker_pool.pool_size) as ex:
                futures = [
                    ex.submit(
                        self.worker_pool.execute,
                        "inspect_folder_batch",
                        {"paths": b, "yara_dir": str(self.yara_dir)},
                    )
                    for b in batches
                ]
                for fut in futures:
                    resp = fut.result()
                    if resp.get("ok"):
                        worker_items.extend(resp.get("items", []))
                    else:
                        errors.append(str(resp.get("error", "Batch worker error")))

        catalog: KnownGoodCatalog | None = (
            KnownGoodCatalog(self.catalog_path)
            if self.catalog_path and self.catalog_path.exists()
            else None
        )

        findings: list[Finding] = []
        assets: list[Asset] = [folder_asset]
        catalog_short_circuited = 0
        yara_malware_hit = False

        try:
            obs = Observation(
                asset_id=folder_asset.id,
                collector_id="folder_worker",
                observation_type="folder_triage_summary",
                normalized_value={
                    "files_scanned": len(worker_items),
                    "skipped_entries": skipped_entries[:100],
                    "truncated": truncated,
                },
                collection_status=CollectionStatus.COLLECTED,
            )
            obs_ids = [obs.id]

            for item in worker_items:
                item_path_str = item.get("path", "")
                sha = item.get("sha256")
                if not item.get("ok") or item.get("cannot_inspect"):
                    skipped_entries.append(
                        f"{item_path_str} ({item.get('reason', 'uninspectable')})"
                    )
                    continue

                if catalog is not None and sha and catalog.lookup(sha) is not None:
                    catalog_short_circuited += 1
                    continue

                file_asset = Asset(
                    asset_type=AssetType.FILE,
                    name=item.get("name") or Path(item_path_str).name,
                    path=item_path_str,
                    hashes=AssetHashes(sha256=sha) if sha else AssetHashes(),
                    platform=self.platform.platform_name,
                    collection_source="folder_lens",
                )

                flagged = False
                if item.get("double_extension") or item.get("magic_mismatch"):
                    flagged = True
                    findings.append(
                        self._rule_finding(
                            "FOL-001",
                            where=item_path_str,
                            found=f"Disguised executable or header mismatch ({item.get('magic_type')} vs {item.get('extension')}).",
                            evidence=[EvidenceRef(source="folder_worker", snippet=file_asset.name)],
                            asset_id=file_asset.id,
                            obs_ids=obs_ids,
                        )
                    )

                if item.get("is_exec_or_script"):
                    is_hidden, is_sys, _msg = self.platform.is_hidden_or_system(Path(item_path_str))
                    if is_hidden or is_sys:
                        flagged = True
                        findings.append(
                            self._rule_finding(
                                "FOL-002",
                                where=item_path_str,
                                found=f"Executable/script has hidden={is_hidden}, system={is_sys} attributes.",
                                evidence=[EvidenceRef(source="file_attributes", detail={"hidden": is_hidden, "system": is_sys})],
                                asset_id=file_asset.id,
                                obs_ids=obs_ids,
                            )
                        )
                    else:
                        flagged = True
                        findings.append(
                            self._rule_finding(
                                "FOL-003",
                                where=item_path_str,
                                found=f"Unverified script or executable ({item.get('extension')}) not in known_good catalog.",
                                evidence=[EvidenceRef(source="folder_worker", detail={"sha256": sha})],
                                asset_id=file_asset.id,
                                obs_ids=obs_ids,
                            )
                        )

                if item.get("high_entropy"):
                    flagged = True
                    findings.append(
                        self._rule_finding(
                            "FOL-005",
                            where=item_path_str,
                            found=f"High entropy ({item.get('entropy')}) binary in folder.",
                            evidence=[EvidenceRef(source="entropy", detail={"entropy": item.get("entropy")})],
                            asset_id=file_asset.id,
                            obs_ids=obs_ids,
                        )
                    )

                for ym in item.get("yara_hits", []):
                    flagged = True
                    meta = ym.get("meta") or {}
                    is_mal = str(meta.get("malware_family", "false")).lower() == "true"
                    if is_mal:
                        yara_malware_hit = True
                    findings.append(
                        self._rule_finding(
                            "FOL-006",
                            where=item_path_str,
                            found=f"Matched YARA rule '{ym.get('rule')}' inside folder.",
                            evidence=[EvidenceRef(source="yara_x", offset=ym.get("offset"), length=ym.get("length"), snippet=ym.get("rule"))],
                            asset_id=file_asset.id,
                            obs_ids=obs_ids,
                            severity_override=Severity(str(meta.get("severity", "critical" if is_mal else "medium"))),
                        )
                    )

                if flagged and len(assets) < 200:
                    assets.append(file_asset)

            if skipped_entries:
                not_checked.extend(skipped_entries[:50])
                findings.append(
                    self._rule_finding(
                        "FOL-004",
                        where=str(folder_path),
                        found=f"{len(skipped_entries)} entry(s) skipped due to symlinks, traversal limits, or read errors.",
                        evidence=[EvidenceRef(source="folder_traversal", detail={"skipped": skipped_entries[:20]})],
                        asset_id=folder_asset.id,
                        obs_ids=obs_ids,
                    )
                )

            # FOL-007: Top-3 review summary
            ranked = sorted(
                [f for f in findings if f.rule_id != "FOL-004"],
                key=lambda f: (
                    _SEV_WEIGHT[f.severity],
                    f.malicious_score + f.modified_score,
                ),
                reverse=True,
            )[:3]
            if ranked:
                top_paths = [f"{Path(f.where).name} ({f.rule_id})" for f in ranked]
                findings.append(
                    self._rule_finding(
                        "FOL-007",
                        where=str(folder_path),
                        found=f"Top 3 items to review: {', '.join(top_paths)}.",
                        evidence=[
                            EvidenceRef(
                                source="top3_summary",
                                detail={"items": [{"where": f.where, "rule_id": f.rule_id, "severity": f.severity.value} for f in ranked]},
                            )
                        ],
                        asset_id=folder_asset.id,
                        obs_ids=obs_ids,
                    )
                )
        finally:
            if catalog is not None:
                catalog.close()

        obs = obs.model_copy(
            update={
                "normalized_value": {
                    **obs.normalized_value,
                    "catalog_short_circuited": catalog_short_circuited,
                }
            }
        )

        applicable = (GateId.G1, GateId.G3, GateId.G4, GateId.G6)
        all_baseline = bool(worker_items) and catalog_short_circuited == len(worker_items)
        signals = {
            GateId.G1: GateSignal(
                gate_id=GateId.G1,
                status=GateStatus.PASSED,
                summary=f"Folder triage scanned {len(worker_items)} file(s) ({catalog_short_circuited} short-circuited via known-good catalog).",
            ),
            GateId.G3: GateSignal(
                gate_id=GateId.G3,
                status=GateStatus.PASSED if all_baseline else GateStatus.NOT_CHECKED,
                summary=(
                    "All scanned files matched the local known-good baseline."
                    if all_baseline
                    else "Quick folder triage did not perform full Authenticode provenance checks on every file."
                ),
            ),
            GateId.G4: GateSignal(
                gate_id=GateId.G4,
                status=GateStatus.PASSED,
                summary="Folder traversal bounds and symlink/loop protection passed.",
            ),
            GateId.G6: GateSignal(
                gate_id=GateId.G6,
                status=GateStatus.PASSED,
                summary="No critical folder policy triggers matched.",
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
            cannot_inspect=False,
            yara_malware_family_match=yara_malware_hit,
        )

        passed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.PASSED]
        failed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.FAILED]

        return Assessment(
            scope="folder_lens",
            target=str(folder_path),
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
            assets=assets,
            observations=[obs],
            gate_results=gate_results,
            findings=findings,
            summary=(
                f"Folder triage scanned {len(worker_items)} file(s) "
                f"({catalog_short_circuited} baseline matches); verdict {summary.verdict.value}."
            ),
        )
