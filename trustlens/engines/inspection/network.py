"""Read-only Network Lens (NET-001 through NET-006) via psutil + Windows firewall state.

INVARIANT: Never send packets, never open active outbound probes, never mutate firewall rules.
"""

from __future__ import annotations

import socket
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import psutil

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
from trustlens.platform.base import NOT_AVAILABLE_MSG

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[3] / "data" / "rules"
SENSITIVE_PORTS = {23, 135, 139, 445, 3389, 5900, 5985, 5986}
STAGING_DIR_MARKERS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\", "/tmp/")


def read_windows_firewall_profiles() -> tuple[dict[str, bool], str | None]:
    """Read Windows Firewall EnableFirewall profile states strictly read-only via winreg."""
    if sys.platform != "win32":
        return {}, NOT_AVAILABLE_MSG

    import winreg

    profile_keys = {
        "Domain": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        "Private": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "Public": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    }
    states: dict[str, bool] = {}
    errors: list[str] = []
    for name, subkey in profile_keys.items():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "EnableFirewall")
                states[name] = bool(int(val) != 0)
        except OSError as exc:
            errors.append(f"{name}: {exc}")

    return states, "; ".join(errors) if errors else None


class NetworkLens:
    """Read-only local socket and firewall posture inspector."""

    def __init__(
        self,
        *,
        rules_dir: Path | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
        outbound_fanout_threshold: int = 25,
    ) -> None:
        self.rules_dir = rules_dir or DEFAULT_RULES_DIR
        self.rules = RuleRegistry()
        net_rules = self.rules_dir / "network_rules.yaml"
        if net_rules.exists():
            self.rules.load_yaml_file(net_rules)
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days
        self.outbound_fanout_threshold = outbound_fanout_threshold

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
                lens="network",
                engine="inspection",
                title=f"Network rule {rule_id}",
                found_template=found,
                why_user="A local network posture condition was observed.",
                why_manager="Network posture item warrants review.",
                why_technical=found,
                what_to_do="Review local listening ports and firewall profiles.",
                impact_zones=(ImpactZone.SYSTEM_POSTURE,),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
            )
        return rule.build_finding(
            where=where,
            found_detail=found,
            evidence=evidence,
            asset_id=asset_id,
            observation_ids=obs_ids,
        )

    def inspect_network(
        self,
        *,
        connections_override: list[dict[str, Any]] | None = None,
        firewall_override: tuple[dict[str, bool], str | None] | None = None,
    ) -> Assessment:
        """Inspect active sockets and firewall state read-only without sending packets."""
        started_at = utc_now()
        not_checked = ["packet_payload_capture", "external_network_scan", "dns_history"]
        errors: list[str] = []

        host_asset = Asset(
            asset_type=AssetType.ENDPOINT_HOST,
            name=socket.gethostname() or "localhost",
            platform=sys.platform,
            collection_source="network_lens",
        )

        # Gather connections safely
        raw_conns: list[dict[str, Any]] = []
        if connections_override is not None:
            raw_conns = connections_override
        else:
            pid_exe_cache: dict[int, tuple[str | None, str | None]] = {}
            try:
                conns = psutil.net_connections(kind="inet")
            except (psutil.AccessDenied, OSError, RuntimeError) as exc:
                conns = []
                errors.append(f"Socket enumeration restricted: {exc}")
                not_checked.append("privileged_socket_table")

            for c in conns:
                laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
                lport = c.laddr.port if c.laddr else None
                lip = c.laddr.ip if c.laddr else ""
                raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
                pid = c.pid
                exe_path: str | None = None
                proc_name: str | None = None
                if pid is not None:
                    if pid not in pid_exe_cache:
                        try:
                            p = psutil.Process(pid)
                            pid_exe_cache[pid] = (p.name(), p.exe())
                        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                            pid_exe_cache[pid] = (None, None)
                    proc_name, exe_path = pid_exe_cache[pid]
                raw_conns.append(
                    {
                        "status": str(c.status),
                        "lip": lip,
                        "lport": lport,
                        "laddr": laddr,
                        "raddr": raddr,
                        "pid": pid,
                        "proc_name": proc_name,
                        "exe_path": exe_path,
                    }
                )

        if firewall_override is not None:
            fw_states, fw_err = firewall_override
        else:
            fw_states, fw_err = read_windows_firewall_profiles()
        if fw_err:
            if fw_err == NOT_AVAILABLE_MSG:
                not_checked.append(f"windows_firewall ({NOT_AVAILABLE_MSG})")
            else:
                errors.append(f"Firewall profile read issue: {fw_err}")

        obs = Observation(
            asset_id=host_asset.id,
            collector_id="network_lens",
            observation_type="network_socket_and_firewall_snapshot",
            normalized_value={
                "socket_count": len(raw_conns),
                "firewall_profiles": fw_states,
                "firewall_status": fw_err or "ok",
            },
            collection_status=(
                CollectionStatus.PARTIAL if errors else CollectionStatus.COLLECTED
            ),
            error_detail="; ".join(errors) if errors else None,
        )
        obs_ids = [obs.id]
        findings: list[Finding] = []

        wildcard_hits: list[dict[str, Any]] = []
        sensitive_hits: list[dict[str, Any]] = []
        temp_proc_hits: list[dict[str, Any]] = []
        unresolved_count = 0
        outbound_by_pid: Counter[int] = Counter()
        pid_meta: dict[int, tuple[str, str]] = {}

        for c in raw_conns:
            status = str(c.get("status", "")).upper()
            lip = str(c.get("lip", ""))
            lport = c.get("lport")
            pid = c.get("pid")
            exe_path = c.get("exe_path")
            proc_name = c.get("proc_name") or "unknown"

            if status == "LISTEN":
                if lip in {"0.0.0.0", "::"}:
                    wildcard_hits.append(c)
                if isinstance(lport, int) and lport in SENSITIVE_PORTS:
                    sensitive_hits.append(c)
                if pid is None or exe_path is None:
                    unresolved_count += 1

            if status == "ESTABLISHED" and c.get("raddr") and isinstance(pid, int):
                outbound_by_pid[pid] += 1
                pid_meta[pid] = (proc_name, exe_path or "")

            if exe_path and any(m in exe_path.lower() for m in STAGING_DIR_MARKERS):
                temp_proc_hits.append(c)

        if wildcard_hits:
            sample_ports = sorted({int(x["lport"]) for x in wildcard_hits if x.get("lport")})[:10]
            findings.append(
                self._rule_finding(
                    "NET-001",
                    where=host_asset.name,
                    found=f"{len(wildcard_hits)} listening socket(s) bound to all interfaces (ports: {sample_ports}).",
                    evidence=[EvidenceRef(source="psutil_net_connections", detail={"sockets": wildcard_hits[:10]})],
                    asset_id=host_asset.id,
                    obs_ids=obs_ids,
                )
            )

        if sensitive_hits:
            ports = sorted({int(x["lport"]) for x in sensitive_hits if x.get("lport")})
            findings.append(
                self._rule_finding(
                    "NET-002",
                    where=host_asset.name,
                    found=f"Sensitive administrative/remote ports listening locally: {ports}.",
                    evidence=[EvidenceRef(source="psutil_net_connections", detail={"sensitive_sockets": sensitive_hits[:10]})],
                    asset_id=host_asset.id,
                    obs_ids=obs_ids,
                )
            )

        if temp_proc_hits:
            names = sorted({str(x.get("exe_path")) for x in temp_proc_hits})
            findings.append(
                self._rule_finding(
                    "NET-003",
                    where=names[0],
                    found=f"Process(es) in Temp/Downloads/Public hold active sockets: {', '.join(names[:3])}.",
                    evidence=[EvidenceRef(source="process_socket_map", detail={"sockets": temp_proc_hits[:10]})],
                    asset_id=host_asset.id,
                    obs_ids=obs_ids,
                )
            )

        if unresolved_count > 0:
            findings.append(
                self._rule_finding(
                    "NET-004",
                    where=host_asset.name,
                    found=f"{unresolved_count} listening socket(s) could not be resolved to an executable path.",
                    evidence=[EvidenceRef(source="psutil_net_connections", detail={"unresolved_count": unresolved_count})],
                    asset_id=host_asset.id,
                    obs_ids=obs_ids,
                )
            )

        disabled_profiles = [name for name, enabled in fw_states.items() if not enabled]
        if disabled_profiles:
            findings.append(
                self._rule_finding(
                    "NET-005",
                    where=host_asset.name,
                    found=f"Windows Firewall profile(s) disabled: {', '.join(disabled_profiles)}.",
                    evidence=[EvidenceRef(source="windows_firewall", detail={"profiles": fw_states})],
                    asset_id=host_asset.id,
                    obs_ids=obs_ids,
                )
            )

        fanout_hits = [
            (pid, cnt, *pid_meta[pid])
            for pid, cnt in outbound_by_pid.items()
            if cnt >= self.outbound_fanout_threshold
        ]
        if fanout_hits:
            findings.append(
                self._rule_finding(
                    "NET-006",
                    where=fanout_hits[0][3] or fanout_hits[0][2],
                    found=f"Process PID {fanout_hits[0][0]} ({fanout_hits[0][2]}) holds {fanout_hits[0][1]} established outbound connections.",
                    evidence=[EvidenceRef(source="psutil_net_connections", detail={"fanout": fanout_hits[:10]})],
                    asset_id=host_asset.id,
                    obs_ids=obs_ids,
                )
            )

        applicable = (GateId.G3, GateId.G5, GateId.G6)
        signals = {
            GateId.G3: GateSignal(
                gate_id=GateId.G3,
                status=GateStatus.NOT_CHECKED,
                summary="Endpoint network snapshot does not assert binary cryptographic provenance.",
            ),
            GateId.G5: GateSignal(
                gate_id=GateId.G5,
                status=GateStatus.PASSED,
                summary="No active sockets from temporary staging paths detected.",
            ),
            GateId.G6: GateSignal(
                gate_id=GateId.G6,
                status=GateStatus.PASSED,
                summary="Firewall posture and sensitive port checks passed.",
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
            scope="network_lens",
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
            assets=[host_asset],
            observations=[obs],
            gate_results=gate_results,
            findings=findings,
            summary=f"Network inspection reviewed {len(raw_conns)} socket(s); verdict {summary.verdict.value}.",
        )
