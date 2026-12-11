"""Endpoint Posture Engine evaluating Windows security posture read-only."""

from __future__ import annotations

import socket
import sys
from pathlib import Path
from typing import Any, Callable

from trustlens.core.branding import APP_VERSION
from trustlens.core.orchestration.gates import GateSignal, evaluate_gates
from trustlens.core.orchestration.rules import RuleDefinition, RuleRegistry
from trustlens.core.orchestration.scoring import decide_verdict
from trustlens.core.schemas import (
    Assessment,
    Asset,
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
from trustlens.engines.endpoint_posture.collectors import (
    CollectorResult,
    collect_defender_posture,
    collect_firewall_posture,
    collect_scheduled_tasks,
    collect_services_metadata,
    collect_startup_entries,
    collect_uac_posture,
)

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[3] / "data" / "rules"
USER_WRITABLE_HINTS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\", "\\users\\public\\")


def is_unquoted_service_path(binpath: str | None) -> bool:
    """Detect classic unquoted Windows service binary paths containing spaces."""
    if not binpath:
        return False
    stripped = binpath.strip()
    if stripped.startswith('"'):
        return False
    lower = stripped.lower()
    exe_idx = lower.find(".exe")
    if exe_idx == -1:
        return False
    exe_part = stripped[: exe_idx + 4]
    return " " in exe_part


class EndpointPostureEngine:
    """Read-only Windows posture evaluator returning partial results honestly on restriction."""

    def __init__(
        self,
        *,
        rules_dir: Path | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
        collectors: dict[str, Callable[[], CollectorResult]] | None = None,
    ) -> None:
        self.rules_dir = rules_dir or DEFAULT_RULES_DIR
        self.rules = RuleRegistry()
        pos_rules = self.rules_dir / "posture_rules.yaml"
        if pos_rules.exists():
            self.rules.load_yaml_file(pos_rules)
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days
        self.collectors = collectors or {
            "firewall": collect_firewall_posture,
            "defender": collect_defender_posture,
            "uac": collect_uac_posture,
            "startup": collect_startup_entries,
            "tasks": collect_scheduled_tasks,
            "services": collect_services_metadata,
        }

    def _rule_finding(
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
                lens="endpoint_posture",
                engine="endpoint_posture",
                title=f"Posture rule {rule_id}",
                found_template=found,
                why_user="An endpoint configuration check flagged a posture setting.",
                why_manager="Posture review recommended.",
                why_technical=found,
                what_to_do="Review the Windows security setting.",
                impact_zones=(ImpactZone.SYSTEM_POSTURE,),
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

    def inspect_posture(self) -> Assessment:
        started_at = utc_now()
        host_asset = Asset(
            asset_type=AssetType.ENDPOINT_HOST,
            name=socket.gethostname() or "localhost",
            platform=sys.platform,
            collection_source="endpoint_posture",
        )
        assets: list[Asset] = [host_asset]
        observations: list[Observation] = []
        findings: list[Finding] = []
        errors: list[str] = []
        not_checked: list[str] = ["kernel_integrity", "patch_network_reachability"]

        results: dict[str, CollectorResult] = {}
        for key, fn in self.collectors.items():
            try:
                res = fn()
            except Exception as exc:
                res = CollectorResult(f"posture_{key}", "failed", {}, [str(exc)])
            results[key] = res

            status_enum = CollectionStatus(res.status)
            obs = Observation(
                asset_id=host_asset.id,
                collector_id=res.collector_id,
                observation_type=f"posture_{key}",
                normalized_value=res.data,
                collection_status=status_enum,
                error_detail="; ".join(res.errors) if res.errors else None,
            )
            observations.append(obs)
            if res.errors:
                errors.extend(f"[{key}] {e}" for e in res.errors)
            if res.status in ("failed", "not_available"):
                not_checked.append(f"{key} ({res.status})")

        obs_ids = [o.id for o in observations]

        # POS-001: Firewall
        fw = results.get("firewall")
        if fw and fw.data.get("profiles"):
            disabled = [k for k, v in fw.data["profiles"].items() if not v]
            if disabled:
                findings.append(
                    self._rule_finding(
                        "POS-001",
                        where=host_asset.name,
                        found=f"Firewall profile(s) disabled: {', '.join(disabled)}.",
                        evidence=[EvidenceRef(source="winreg_firewall", detail=fw.data)],
                        asset_id=host_asset.id,
                        obs_ids=obs_ids,
                    )
                )

        # POS-002: Defender
        df = results.get("defender")
        if df and df.data:
            rtp = (df.data.get("realtime_protection") or {}).get("DisableRealtimeMonitoring", 0)
            pol = (df.data.get("policy_defender") or {}).get("DisableAntiSpyware", 0)
            if rtp == 1 or pol == 1:
                findings.append(
                    self._rule_finding(
                        "POS-002",
                        where=host_asset.name,
                        found="Windows Defender real-time protection or anti-spyware policy is disabled.",
                        evidence=[EvidenceRef(source="winreg_defender", detail=df.data)],
                        asset_id=host_asset.id,
                        obs_ids=obs_ids,
                    )
                )

        # POS-003: UAC
        uac = results.get("uac")
        if uac and uac.data:
            lua = uac.data.get("EnableLUA", 1)
            consent = uac.data.get("ConsentPromptBehaviorAdmin", 5)
            if lua == 0 or consent == 0:
                findings.append(
                    self._rule_finding(
                        "POS-003",
                        where=host_asset.name,
                        found=f"UAC weakened (EnableLUA={lua}, ConsentPromptBehaviorAdmin={consent}).",
                        evidence=[EvidenceRef(source="winreg_uac", detail=uac.data)],
                        asset_id=host_asset.id,
                        obs_ids=obs_ids,
                    )
                )

        # POS-004: Startup entries pointing to user-writable staging paths
        st = results.get("startup")
        if st and st.data.get("entries"):
            for entry in st.data["entries"]:
                cmd = str(entry.get("command", ""))
                if any(hint in cmd.lower() for hint in USER_WRITABLE_HINTS):
                    sa = Asset(
                        asset_type=AssetType.STARTUP_ENTRY,
                        name=str(entry.get("name", "startup")),
                        path=cmd,
                        platform=sys.platform,
                        collection_source="posture_startup",
                    )
                    assets.append(sa)
                    findings.append(
                        self._rule_finding(
                            "POS-004",
                            where=f"{entry.get('source')} -> {entry.get('name')}",
                            found=f"Startup entry '{entry.get('name')}' points to user-writable path: {cmd}.",
                            evidence=[EvidenceRef(source="startup_entry", detail=entry)],
                            asset_id=sa.id,
                            obs_ids=obs_ids,
                        )
                    )

        # POS-005: Unquoted or user-writable service paths
        svcs = results.get("services")
        if svcs and svcs.data.get("services"):
            for svc in svcs.data["services"]:
                binpath = svc.get("binpath") or ""
                if is_unquoted_service_path(binpath) or any(
                    h in binpath.lower() for h in USER_WRITABLE_HINTS
                ):
                    svc_asset = Asset(
                        asset_type=AssetType.SERVICE,
                        name=str(svc.get("name", "service")),
                        path=binpath,
                        platform=sys.platform,
                        collection_source="posture_services",
                    )
                    assets.append(svc_asset)
                    findings.append(
                        self._rule_finding(
                            "POS-005",
                            where=f"Service:{svc.get('name')}",
                            found=f"Service '{svc.get('name')}' has unquoted or user-writable binpath: {binpath}.",
                            evidence=[EvidenceRef(source="service_metadata", detail=svc)],
                            asset_id=svc_asset.id,
                            obs_ids=obs_ids,
                        )
                    )

        applicable = (GateId.G3, GateId.G5, GateId.G6)
        signals = {
            GateId.G3: GateSignal(
                gate_id=GateId.G3,
                status=GateStatus.NOT_CHECKED,
                summary="Endpoint posture snapshot checks configuration state rather than file signatures.",
            ),
            GateId.G5: GateSignal(
                gate_id=GateId.G5,
                status=GateStatus.PASSED,
                summary="Startup entries and service paths passed baseline posture checks.",
            ),
            GateId.G6: GateSignal(
                gate_id=GateId.G6,
                status=GateStatus.PASSED,
                summary="Firewall, Defender, and UAC baseline posture checks passed.",
            ),
        }
        gate_results = evaluate_gates(
            findings=findings,
            signals=signals,
            applicable_gates=applicable,
        )
        summary = decide_verdict(findings=findings, gate_results=gate_results)
        passed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.PASSED]
        failed_checks = [f"gate_{g.gate_id.value}" for g in gate_results if g.status == GateStatus.FAILED]

        return Assessment(
            scope="endpoint_posture",
            target=host_asset.name,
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
            assets=assets[:200],
            observations=observations,
            gate_results=gate_results,
            findings=findings,
            summary=f"Endpoint posture reviewed {len(observations)} collector(s); verdict {summary.verdict.value}.",
        )
