"""Compliance evidence mapper for CIS, NIST CSF, and ISO 27001 packs.

INVARIANT: Evidence mapping only — never audit or compliance certification.
Uses strictly 5 honest statuses:
  Supported | Gap observed | Not assessed | Not applicable | Needs review
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from trustlens.core.schemas import Assessment, CollectionStatus

DEFAULT_COMPLIANCE_PACK = (
    Path(__file__).resolve().parents[3] / "data" / "rules" / "compliance_packs.yaml"
)

COMPLIANCE_DISCLAIMER = (
    "This is deterministic technical evidence mapping, never formal compliance or audit certification."
)

SCOPE_DISPLAY_NAMES: dict[str, str] = {
    "download_lens": "Download / File Inspection",
    "document_lens": "Document Inspection",
    "folder_lens": "Folder Triage",
    "network_lens": "Network Posture",
    "endpoint_posture": "Endpoint Posture",
    "process_context": "Processes & Services",
    "vulnerability_cve": "Offline CVE Matching",
    "sbom_supply_chain": "SBOM Supply Chain",
}

FRAMEWORK_DISPLAY_NAMES: dict[str, str] = {
    "CIS": "CIS Controls",
    "NIST_CSF": "NIST CSF",
    "ISO_27001": "ISO/IEC 27001",
}

VULNERABILITY_CONTROL_IDS = {"CIS-7.1", "ID.RA-01", "A.8.8"}


def humanize_scope_list(scopes: list[str] | set[str]) -> str:
    return ", ".join(SCOPE_DISPLAY_NAMES.get(s, s.replace("_", " ").title()) for s in sorted(scopes))


class ComplianceStatus(str, Enum):
    SUPPORTED = "Supported"
    GAP_OBSERVED = "Gap observed"
    NOT_ASSESSED = "Not assessed"
    NOT_APPLICABLE = "Not applicable"
    NEEDS_REVIEW = "Needs review"


class ComplianceMapper:
    """Maps v1/v2/v3 Assessments to versioned CIS, NIST CSF, and ISO 27001 controls."""

    def __init__(self, pack_path: Path | None = None) -> None:
        self.pack_path = pack_path or DEFAULT_COMPLIANCE_PACK
        raw = yaml.safe_load(self.pack_path.read_text(encoding="utf-8")) or {}
        self.pack_version = str(raw.get("version", "1.0.0"))
        self.frameworks: dict[str, dict[str, Any]] = raw.get("frameworks", {})

    def map_assessments(
        self,
        assessments: list[Assessment],
        *,
        pack_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        scopes_present = {a.scope for a in assessments}
        findings_by_rule: dict[str, list[str]] = {}
        obs_by_type: dict[str, list[CollectionStatus]] = {}

        for a in assessments:
            for f in a.findings:
                findings_by_rule.setdefault(f.rule_id, []).append(f.title)
            for o in a.observations:
                obs_by_type.setdefault(o.observation_type, []).append(o.collection_status)

        installed_packs = list((pack_status or {}).get("installed_packs") or [])
        active_cve_packs = [
            p
            for p in installed_packs
            if isinstance(p, dict)
            and p.get("cve_feed_valid", True) is not False
            and (
                "cve" in str(p.get("pack_id", "")).lower()
                or str(p.get("pack_type", "")).lower() == "cve"
                or p.get("has_cve_feed") is True
            )
        ]
        has_active_cve_pack = bool(active_cve_packs)

        sbom_cve_matched_packs: list[str] = []
        if has_active_cve_pack:
            for a in assessments:
                if a.scope != "sbom_supply_chain":
                    continue
                has_cov = "offline_cve_matching" in (a.coverage.checks_passed or [])
                has_obs_cov = any(
                    o.observation_type == "sbom_parsed"
                    and int((o.normalized_value or {}).get("cve_packs_loaded") or 0) > 0
                    for o in a.observations
                )
                if has_cov or bool(a.pack_versions) or has_obs_cov:
                    scopes_present.add("vulnerability_cve")
                    for pid, pver in (a.pack_versions or {}).items():
                        label = f"{pid} v{pver}"
                        if label not in sbom_cve_matched_packs:
                            sbom_cve_matched_packs.append(label)

        if not sbom_cve_matched_packs and has_active_cve_pack:
            for p in active_cve_packs:
                pid = str(p.get("pack_id") or "")
                pver = str(p.get("pack_version") or "")
                if pid:
                    label = f"{pid} v{pver}" if pver else pid
                    if label not in sbom_cve_matched_packs:
                        sbom_cve_matched_packs.append(label)

        cve_pack_citation = (
            f" (offline CVE pack: {', '.join(sbom_cve_matched_packs)})"
            if sbom_cve_matched_packs
            else ""
        )

        mapped_frameworks: dict[str, Any] = {}
        status_counts = {s.value: 0 for s in ComplianceStatus}

        for fw_name, fw_data in self.frameworks.items():
            controls_out: list[dict[str, Any]] = []
            for ctrl in fw_data.get("controls", []):
                cid = ctrl["control_id"]
                title = ctrl["title"]
                requires_cve_pack = bool(
                    ctrl.get("requires_cve_pack", False) or cid in VULNERABILITY_CONTROL_IDS
                )

                if ctrl.get("applicable", True) is False:
                    status = ComplianceStatus.NOT_APPLICABLE
                    rationale = "Control is outside TrustLens endpoint software scope."
                elif requires_cve_pack and not has_active_cve_pack:
                    status = ComplianceStatus.NOT_ASSESSED
                    rationale = (
                        "No offline CVE intelligence pack is loaded in Settings; "
                        "vulnerability matching coverage cannot be assessed."
                    )
                else:
                    req_scopes = set(ctrl.get("required_scopes", []))
                    matched_scopes = req_scopes & scopes_present
                    missing_scopes = req_scopes - scopes_present

                    if not matched_scopes:
                        status = ComplianceStatus.NOT_ASSESSED
                        rationale = (
                            f"No scan covering {humanize_scope_list(req_scopes)} has been run yet."
                        )
                    else:
                        gap_rules = set(ctrl.get("gap_rule_ids", []))
                        review_rules = set(ctrl.get("review_rule_ids", []))
                        supporting_obs = set(ctrl.get("supporting_observations", []))

                        gap_hits = sorted(r for r in gap_rules if r in findings_by_rule)
                        review_hits = sorted(r for r in review_rules if r in findings_by_rule)
                        incomplete_obs = any(
                            st
                            in (
                                CollectionStatus.PARTIAL,
                                CollectionStatus.FAILED,
                                CollectionStatus.NOT_AVAILABLE,
                            )
                            for ot in supporting_obs
                            for st in obs_by_type.get(ot, [])
                        )

                        if gap_hits:
                            status = ComplianceStatus.GAP_OBSERVED
                            rationale = (
                                f"Gap rule(s) triggered ({', '.join(gap_hits)}) during "
                                f"{humanize_scope_list(matched_scopes)}"
                                f"{cve_pack_citation if requires_cve_pack else ''}."
                            )
                        elif missing_scopes:
                            status = ComplianceStatus.NEEDS_REVIEW
                            rationale = (
                                f"Partial evidence only: {humanize_scope_list(matched_scopes)} ran, "
                                f"but {humanize_scope_list(missing_scopes)} has not been scanned yet."
                            )
                        elif review_hits or incomplete_obs:
                            status = ComplianceStatus.NEEDS_REVIEW
                            reasons = []
                            if review_hits:
                                reasons.append(f"review rules {', '.join(review_hits)}")
                            if incomplete_obs:
                                reasons.append("partial or restricted observation collection")
                            rationale = f"Manual review needed due to {' and '.join(reasons)}."
                        else:
                            status = ComplianceStatus.SUPPORTED
                            rationale = (
                                f"Completed scans across all required lenses "
                                f"({humanize_scope_list(matched_scopes)}) showed no gap rules"
                                f"{cve_pack_citation if requires_cve_pack else ''}."
                            )

                status_counts[status.value] += 1
                controls_out.append(
                    {
                        "control_id": cid,
                        "title": title,
                        "status": status.value,
                        "rationale": rationale,
                    }
                )

            mapped_frameworks[fw_name] = {
                "display_name": FRAMEWORK_DISPLAY_NAMES.get(fw_name, fw_name),
                "version": fw_data.get("version", ""),
                "controls": controls_out,
            }

        return {
            "pack_version": self.pack_version,
            "disclaimer": COMPLIANCE_DISCLAIMER,
            "cve_packs_loaded": len(installed_packs) if has_active_cve_pack else 0,
            "status_counts": status_counts,
            "frameworks": mapped_frameworks,
        }
