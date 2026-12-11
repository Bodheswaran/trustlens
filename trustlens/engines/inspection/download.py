"""Download Lens (DL-001 through DL-011) and Verification Gates G1-G6."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

from trustlens.core.branding import APP_VERSION
from trustlens.core.orchestration.gates import GateSignal, evaluate_gates
from trustlens.core.orchestration.knowledge import KnowledgeStore
from trustlens.core.orchestration.rules import RuleDefinition, RuleRegistry, validate_non_alarmist_text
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
from trustlens.platform.base import AuthenticodeResult, MotWInfo, PlatformAdapter, get_platform_adapter
from trustlens.storage.catalog import KnownGoodCatalog
from trustlens.workers.pool import WorkerPool

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[3] / "data"


class ComboCatalog:
    """Loads capability combination rules and purpose profiles from data/rules/combos.yaml."""

    def __init__(self, combos_path: Path | None = None) -> None:
        self.purpose_profiles: dict[str, dict[str, Any]] = {}
        self.combos: list[dict[str, Any]] = []
        if combos_path and combos_path.exists():
            raw = yaml.safe_load(combos_path.read_text(encoding="utf-8")) or {}
            self.purpose_profiles = raw.get("purpose_profiles", {})
            for c in raw.get("combos", []):
                validate_non_alarmist_text(c.get("capability_statement", ""), field_name="combo_statement")
                self.combos.append(c)


class DownloadLens:
    """Orchestrates Download Lens rules DL-001..DL-011 and Gates G1..G6."""

    def __init__(
        self,
        *,
        worker_pool: WorkerPool,
        rules_dir: Path | None = None,
        yara_dir: Path | None = None,
        knowledge_dir: Path | None = None,
        combos_path: Path | None = None,
        catalog_path: Path | None = None,
        platform_adapter: PlatformAdapter | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
    ) -> None:
        self.worker_pool = worker_pool
        self.rules_dir = rules_dir or (DEFAULT_DATA_DIR / "rules")
        self.yara_dir = yara_dir or (DEFAULT_DATA_DIR / "yara")
        self.knowledge_dir = knowledge_dir or (DEFAULT_DATA_DIR / "knowledge")
        self.combos_path = combos_path or (self.rules_dir / "combos.yaml")
        self.catalog_path = catalog_path

        self.rules = RuleRegistry()
        if (self.rules_dir / "download_rules.yaml").exists():
            self.rules.load_yaml_file(self.rules_dir / "download_rules.yaml")

        self.knowledge = KnowledgeStore()
        self.knowledge.load_directory(self.knowledge_dir)
        self.combos = ComboCatalog(self.combos_path)
        self.platform = platform_adapter or get_platform_adapter()
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days

    def _rule_or_fallback(self, rule_id: str, *, where: str, found: str, evidence: list[EvidenceRef], asset_id: Any, obs_ids: list[Any], severity_override: Severity | None = None, modified_override: int | None = None, malicious_override: int | None = None) -> Finding:
        rule = self.rules.get(rule_id)
        if rule is None:
            rule = RuleDefinition(
                rule_id=rule_id,
                rule_version="1.0.0",
                lens="download",
                engine="inspection",
                title=f"Rule {rule_id}",
                found_template=found,
                why_user="This artifact triggered a deterministic inspection indicator.",
                why_manager="Inspection findings may support manual verification.",
                why_technical=found,
                what_to_do="Review the evidence before opening.",
                impact_zones=(ImpactZone.FILE_INTEGRITY,),
                severity=severity_override or Severity.MEDIUM,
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
        if modified_override is not None:
            f = f.model_copy(update={"modified_score": modified_override})
        if malicious_override is not None:
            f = f.model_copy(update={"malicious_score": malicious_override})
        return f

    def inspect_file(
        self,
        file_path: Path,
        *,
        purpose_profile: str = "utility",
    ) -> Assessment:
        """Inspect a downloaded file or archive via the isolated worker pool."""
        started_at = utc_now()
        not_checked = [
            "online_crl_ocsp_revocation",
            "dynamic_execution",
            "kernel_memory",
        ]
        errors: list[str] = []

        worker_res = self.worker_pool.execute(
            "inspect_download",
            {"path": str(file_path), "yara_dir": str(self.yara_dir)},
        )

        if not worker_res.get("ok"):
            err = str(worker_res.get("error", "Worker inspection failed"))
            errors.append(err)
            asset = Asset(
                asset_type=AssetType.FILE,
                name=file_path.name or str(file_path),
                path=str(file_path),
                platform=sys.platform,
                collection_source="download_lens",
            )
            obs = Observation(
                asset_id=asset.id,
                collector_id="download_worker",
                observation_type="worker_error",
                normalized_value={"error": err},
                collection_status=CollectionStatus.FAILED,
                error_detail=err,
            )
            gates = evaluate_gates(findings=[])
            summary = decide_verdict(findings=[], gate_results=gates, cannot_inspect=True)
            return Assessment(
                scope="download_lens",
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
                summary="Artifact could not be inspected.",
            )

        sha256 = worker_res.get("sha256")
        md5 = worker_res.get("md5")
        pe_info = worker_res.get("pe_info") or {}
        ext_info = worker_res.get("extension_check") or {}
        archive_info = worker_res.get("archive_info")
        yara_matches = worker_res.get("yara_matches") or []
        string_hits = worker_res.get("string_hits") or []
        crack_hits = worker_res.get("crack_hits") or []
        cannot_inspect = bool(worker_res.get("cannot_inspect", False))

        # Platform Authenticode + MotW metadata (main-process OS APIs only)
        auth_res: AuthenticodeResult = self.platform.verify_authenticode_batch([file_path]).get(
            str(file_path),
            AuthenticodeResult(status="not_available", message="not available on this platform"),
        )
        motw_res: MotWInfo = self.platform.read_motw_zone(file_path)

        catalog_hit = None
        if sha256 and self.catalog_path and self.catalog_path.exists():
            with KnownGoodCatalog(self.catalog_path) as cat:
                catalog_hit = cat.lookup(sha256)

        asset = Asset(
            asset_type=AssetType.FILE,
            name=file_path.name,
            path=str(file_path),
            hashes=AssetHashes(sha256=sha256, md5=md5),
            platform=self.platform.platform_name,
            collection_source="download_lens",
            metadata={
                "size_bytes": worker_res.get("size_bytes"),
                "magic_type": worker_res.get("magic_type"),
                "entropy": worker_res.get("entropy"),
                "purpose_profile": purpose_profile,
                "signer_subject": pe_info.get("signer_subject") or auth_res.signer_subject,
                "authenticode_status": auth_res.status,
                "motw_zone_id": motw_res.zone_id,
                "catalog_match": catalog_hit.publisher if catalog_hit else None,
            },
        )
        obs = Observation(
            asset_id=asset.id,
            collector_id="download_worker",
            observation_type="download_static_profile",
            normalized_value={
                "sha256": sha256,
                "md5": md5,
                "magic_type": worker_res.get("magic_type"),
                "entropy": worker_res.get("entropy"),
                "authenticode_status": auth_res.status,
                "motw_status": motw_res.status,
                "motw_zone_id": motw_res.zone_id,
                "catalog_hit": catalog_hit.filename if catalog_hit else None,
                "capabilities": pe_info.get("capabilities", {}),
                "yara_count": len(yara_matches),
            },
            collection_status=CollectionStatus.COLLECTED,
        )

        findings: list[Finding] = []
        where_str = str(file_path)
        obs_ids = [obs.id]
        yara_malware_hit = False

        # DL-001: Known-good catalog informational match
        if catalog_hit is not None:
            findings.append(
                self._rule_or_fallback(
                    "DL-001",
                    where=where_str,
                    found=f"SHA-256 matched offline known-good catalog ({catalog_hit.publisher}).",
                    evidence=[EvidenceRef(source="known_good.sqlite", detail={"sha256": sha256, "publisher": catalog_hit.publisher})],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-002: Authenticode verification
        if auth_res.status == "invalid_signature":
            findings.append(
                self._rule_or_fallback(
                    "DL-002",
                    where=where_str,
                    found=f"Authenticode signature invalid ({auth_res.message}).",
                    evidence=[EvidenceRef(source="WinVerifyTrust", detail={"error_code": auth_res.error_code})],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-003: Double extension / magic mismatch
        if ext_info.get("double_extension") or ext_info.get("magic_mismatch"):
            findings.append(
                self._rule_or_fallback(
                    "DL-003",
                    where=where_str,
                    found=(
                        f"Extension '{worker_res.get('extension')}' conflicts with magic '{worker_res.get('magic_type')}' "
                        f"or decoy '{ext_info.get('decoy_extension')}'."
                    ),
                    evidence=[EvidenceRef(source="filename_and_header", snippet=file_path.name, detail=ext_info)],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-004: High-entropy / packed
        if pe_info.get("is_pe") and (
            pe_info.get("high_entropy_sections") or pe_info.get("packer_sections") or pe_info.get("section_anomalies")
        ):
            findings.append(
                self._rule_or_fallback(
                    "DL-004",
                    where=where_str,
                    found=f"PE entropy/packer indicators: sections={pe_info.get('high_entropy_sections')}, packers={pe_info.get('packer_sections')}.",
                    evidence=[EvidenceRef(source="pe_sections", detail={"high_entropy": pe_info.get("high_entropy_sections"), "packers": pe_info.get("packer_sections")})],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-005: PE overlay
        overlay_bytes = int(pe_info.get("overlay_bytes") or 0)
        if overlay_bytes > 0 and auth_res.status != "valid":
            findings.append(
                self._rule_or_fallback(
                    "DL-005",
                    where=where_str,
                    found=f"Unsigned PE has {overlay_bytes} trailing overlay bytes.",
                    evidence=[EvidenceRef(source="pe_overlay", offset=pe_info.get("overlay_offset"), length=overlay_bytes)],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-006: Win32 capability imports & purpose-profile / combo evaluation
        caps: dict[str, list[str]] = pe_info.get("capabilities") or {}
        profile_cfg = self.combos.purpose_profiles.get(purpose_profile, {})
        unexpected_caps = set(profile_cfg.get("unexpected_capabilities", []))
        if caps:
            flagged_caps = {k: v for k, v in caps.items() if k in unexpected_caps}
            if flagged_caps and auth_res.status != "valid":
                findings.append(
                    self._rule_or_fallback(
                        "DL-006",
                        where=where_str,
                        found=f"Imports may support capabilities unexpected for profile '{purpose_profile}': {sorted(flagged_caps.keys())}.",
                        evidence=[EvidenceRef(source="pe_imports", detail=flagged_caps)],
                        asset_id=asset.id,
                        obs_ids=obs_ids,
                    )
                )
            for combo in self.combos.combos:
                req = set(combo.get("required_capabilities", []))
                if req and req.issubset(set(caps.keys())) and auth_res.status != "valid":
                    findings.append(
                        Finding(
                            rule_id=combo["combo_id"],
                            lens="download",
                            engine="inspection",
                            title=combo["title"],
                            found=combo["capability_statement"],
                            where=where_str,
                            why_it_matters=WhyItMatters(
                                user=combo["capability_statement"],
                                manager="Combined API capabilities warrant review against intended software behavior.",
                                technical=f"Matched capability combination {sorted(req)} in PE import table.",
                            ),
                            impact_zones=[ImpactZone.EXECUTION_CODE, ImpactZone.NETWORK_EXFILTRATION],
                            modified_score=0,
                            malicious_score=min(100, int(combo.get("malicious_score_bonus", 25))),
                            confidence=Confidence.MEDIUM,
                            severity=Severity(combo.get("severity", "medium")),
                            what_to_do="Confirm whether this combination of capabilities is expected.",
                            evidence=[EvidenceRef(source="pe_imports_combo", detail={k: caps[k] for k in req})],
                            attack_ids=list(combo.get("attack_ids", [])),
                            gate_failed=GateId.G5,
                            asset_id=asset.id,
                            observation_ids=obs_ids,
                        )
                    )

        # DL-007: Suspicious embedded strings (only escalate when unsigned or non-catalog)
        if string_hits and auth_res.status != "valid" and catalog_hit is None:
            findings.append(
                self._rule_or_fallback(
                    "DL-007",
                    where=where_str,
                    found=f"Found {len(string_hits)} suspicious embedded string indicator(s).",
                    evidence=[
                        EvidenceRef(
                            source="embedded_strings",
                            offset=h.get("offset"),
                            length=h.get("length"),
                            snippet=h.get("snippet"),
                        )
                        for h in string_hits[:5]
                    ],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-008: Pre-compiled YARA matches
        for ym in yara_matches:
            meta = ym.get("meta") or {}
            tags = set(ym.get("tags") or [])
            is_malware = str(meta.get("malware_family", "false")).lower() == "true"
            if not is_malware and "script_indicator" in tags and auth_res.status == "valid":
                continue
            if is_malware:
                yara_malware_hit = True
            sev = Severity(str(meta.get("severity", "high")))
            findings.append(
                self._rule_or_fallback(
                    "DL-008",
                    where=where_str,
                    found=f"Matched YARA rule '{ym.get('rule')}' ({meta.get('description', '')}).",
                    evidence=[
                        EvidenceRef(
                            source="yara_x",
                            offset=ym.get("offset"),
                            length=ym.get("length"),
                            snippet=ym.get("rule"),
                            detail=meta,
                        )
                    ],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                    severity_override=sev,
                    malicious_override=95 if is_malware else 30,
                )
            )

        # DL-009: Bounded archive violation
        if archive_info and archive_info.get("blocked"):
            findings.append(
                self._rule_or_fallback(
                    "DL-009",
                    where=where_str,
                    found=str(archive_info.get("reason")),
                    evidence=[EvidenceRef(source="zip_bounds", detail=archive_info)],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-010: Crack / patcher indicators
        if crack_hits:
            findings.append(
                self._rule_or_fallback(
                    "DL-010",
                    where=where_str,
                    found=f"Detected crack/tampering indicators: {', '.join(crack_hits)}.",
                    evidence=[EvidenceRef(source="crack_markers", detail={"keywords": crack_hits})],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # DL-011: Mark-of-the-Web Internet origin
        if motw_res.status == "present" and (motw_res.zone_id or 0) >= 3:
            findings.append(
                self._rule_or_fallback(
                    "DL-011",
                    where=where_str,
                    found=f"Zone.Identifier ZoneId={motw_res.zone_id} (host={motw_res.host_url or 'unknown'}).",
                    evidence=[EvidenceRef(source="Zone.Identifier", detail={"zone_id": motw_res.zone_id, "host_url": motw_res.host_url})],
                    asset_id=asset.id,
                    obs_ids=obs_ids,
                )
            )

        # Evaluate Gates G1-G6
        is_signed_valid = auth_res.status == "valid"
        has_provenance = is_signed_valid or (catalog_hit is not None)
        g2_status = (
            GateStatus.PASSED
            if is_signed_valid
            else (
                GateStatus.NOT_APPLICABLE
                if auth_res.status == "not_applicable"
                else (
                    GateStatus.NOT_CHECKED
                    if auth_res.status in ("unsigned", "not_available")
                    else GateStatus.FAILED
                )
            )
        )
        g3_status = (
            GateStatus.PASSED
            if has_provenance
            else (GateStatus.NOT_CHECKED if motw_res.status == "not_available" else GateStatus.NOT_CHECKED)
        )
        signals: dict[GateId, GateSignal] = {
            GateId.G1: GateSignal(
                gate_id=GateId.G1,
                status=GateStatus.PASSED,
                summary="File identity, hashes, and extension/magic consistency passed.",
            ),
            GateId.G2: GateSignal(
                gate_id=GateId.G2,
                status=g2_status,
                summary=(
                    "Offline Authenticode verification passed."
                    if is_signed_valid
                    else "File is unsigned or signature verification not available."
                ),
            ),
            GateId.G3: GateSignal(
                gate_id=GateId.G3,
                status=g3_status,
                summary=(
                    "Cryptographic publisher or known-good baseline provenance verified."
                    if has_provenance
                    else "Provenance could not be cryptographically verified."
                ),
            ),
            GateId.G4: GateSignal(
                gate_id=GateId.G4,
                status=GateStatus.FAILED if cannot_inspect else GateStatus.PASSED,
                summary=(
                    str(worker_res.get("cannot_inspect_reason", "Structural limits blocked inspection"))
                    if cannot_inspect
                    else "File structure and size bounds passed."
                ),
            ),
            GateId.G5: GateSignal(
                gate_id=GateId.G5,
                status=GateStatus.PASSED,
                summary=f"Capabilities align with '{purpose_profile}' profile.",
            ),
            GateId.G6: GateSignal(
                gate_id=GateId.G6,
                status=GateStatus.PASSED,
                summary="No critical YARA or policy triggers matched.",
            ),
        }

        applicable = (GateId.G1, GateId.G2, GateId.G3, GateId.G4, GateId.G5, GateId.G6)
        gate_results = evaluate_gates(
            findings=findings,
            signals=signals,
            applicable_gates=applicable,
        )
        summary = decide_verdict(
            findings=findings,
            gate_results=gate_results,
            cannot_inspect=cannot_inspect,
            yara_malware_family_match=yara_malware_hit,
        )

        passed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.PASSED]
        failed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.FAILED]
        not_perf = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.NOT_CHECKED] + not_checked

        return Assessment(
            scope="download_lens",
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
                checks_not_performed=not_perf,
            ),
            not_checked=not_checked,
            errors=errors,
            assets=[asset],
            observations=[obs],
            gate_results=gate_results,
            findings=findings,
            summary=f"Download inspection completed with verdict {summary.verdict.value}.",
        )
