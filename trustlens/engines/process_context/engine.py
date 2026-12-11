"""Process and Service Context Engine with PID+start_time correlation and signer checks."""

from __future__ import annotations

import socket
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
from trustlens.engines.endpoint_posture.engine import is_unquoted_service_path
from trustlens.engines.process_context.collector import (
    ProcessRecord,
    collect_processes_and_sockets,
)
from trustlens.platform.base import AuthenticodeResult, PlatformAdapter, get_platform_adapter
from trustlens.workers.pool import WorkerPool

DEFAULT_RULES_DIR = Path(__file__).resolve().parents[3] / "data" / "rules"
STAGING_HINTS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\", "/tmp/")
INTERPRETER_NAMES = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
DOCUMENT_OR_BROWSER_PARENTS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "acrord32.exe",
    "acrobat.exe",
    "outlook.exe",
}


class ProcessContextEngine:
    """Correlates processes, parent/child chains (with PID reuse guard), signers, hashes, and sockets."""

    def __init__(
        self,
        *,
        worker_pool: WorkerPool | None = None,
        platform_adapter: PlatformAdapter | None = None,
        rules_dir: Path | None = None,
        ruleset_version: str = "1.0.0",
        data_age_days: int = 0,
    ) -> None:
        self.worker_pool = worker_pool
        self.platform = platform_adapter or get_platform_adapter()
        self.rules_dir = rules_dir or DEFAULT_RULES_DIR
        self.rules = RuleRegistry()
        proc_rules = self.rules_dir / "process_rules.yaml"
        if proc_rules.exists():
            self.rules.load_yaml_file(proc_rules)
        self.ruleset_version = ruleset_version
        self.data_age_days = data_age_days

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
                lens="process_context",
                engine="process_context",
                title=f"Process rule {rule_id}",
                found_template=found,
                why_user="A running process or service triggered a context check.",
                why_manager="Process context item warrants review.",
                why_technical=found,
                what_to_do="Review the process binary and publisher.",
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

    def inspect_processes(
        self,
        *,
        snapshot_override: tuple[list[ProcessRecord], list[dict[str, Any]], list[str]] | None = None,
    ) -> Assessment:
        started_at = utc_now()
        not_checked = ["process_memory_forensics", "kernel_threads"]
        if snapshot_override is not None:
            procs, services, errors = snapshot_override
        else:
            procs, services, errors = collect_processes_and_sockets()

        if errors:
            not_checked.append("partial_process_or_socket_access")

        host_asset = Asset(
            asset_type=AssetType.ENDPOINT_HOST,
            name=socket.gethostname() or "localhost",
            platform=self.platform.platform_name,
            collection_source="process_context",
        )

        # Unique executable paths for batched Authenticode + optional worker SHA-256
        unique_paths = sorted(
            {p.exe_path for p in procs if p.exe_path and Path(p.exe_path).exists()}
        )[:150]
        auth_map: dict[str, AuthenticodeResult] = {}
        if unique_paths:
            auth_map = self.platform.verify_authenticode_batch([Path(p) for p in unique_paths])

        sha_map: dict[str, str] = {}
        if self.worker_pool is not None and unique_paths:
            for i in range(0, len(unique_paths), 50):
                batch = unique_paths[i : i + 50]
                resp = self.worker_pool.execute("inspect_folder_batch", {"paths": batch})
                if resp.get("ok"):
                    for item in resp.get("items", []):
                        if item.get("ok") and item.get("sha256"):
                            sha_map[item["path"]] = item["sha256"]

        by_pid: dict[int, ProcessRecord] = {p.pid: p for p in procs}
        assets: list[Asset] = [host_asset]
        proc_assets: dict[str, Asset] = {}

        for p in procs[:150]:
            sha = sha_map.get(p.exe_path or "")
            auth = auth_map.get(p.exe_path or "")
            pa = Asset(
                asset_type=AssetType.PROCESS,
                name=p.name,
                path=p.exe_path,
                hashes=AssetHashes(sha256=sha) if sha else AssetHashes(),
                platform=self.platform.platform_name,
                collection_source="process_context",
                pid=p.pid,
                process_start_time=p.start_time,
                metadata={
                    "identity_key": p.identity_key,
                    "ppid": p.ppid,
                    "authenticode_status": auth.status if auth else "not_checked",
                    "socket_count": len(p.sockets),
                },
            )
            proc_assets[p.identity_key] = pa
            assets.append(pa)

        obs = Observation(
            asset_id=host_asset.id,
            collector_id="process_context",
            observation_type="process_and_service_snapshot",
            normalized_value={
                "process_count": len(procs),
                "service_count": len(services),
                "unique_images_checked": len(unique_paths),
                "processes": [
                    {
                        "pid": p.pid,
                        "ppid": p.ppid,
                        "name": p.name,
                        "exe_path": p.exe_path,
                        "start_time": p.start_time.isoformat(),
                        "identity_key": p.identity_key,
                        "sockets": p.sockets[:10],
                    }
                    for p in procs[:150]
                ],
                "services": services[:150],
            },
            collection_status=(
                CollectionStatus.PARTIAL if errors else CollectionStatus.COLLECTED
            ),
            error_detail="; ".join(errors) if errors else None,
        )
        obs_ids = [obs.id]
        findings: list[Finding] = []
        pid_reuse_detected = False

        for p in procs:
            pa = proc_assets.get(p.identity_key, host_asset)
            exe_lower = (p.exe_path or "").lower()
            auth = auth_map.get(p.exe_path or "")

            # PROC-001: Running out of staging directory
            if exe_lower and any(h in exe_lower for h in STAGING_HINTS):
                findings.append(
                    self._rule_finding(
                        "PROC-001",
                        where=f"{p.name} (PID {p.pid}, started {p.start_time.isoformat()})",
                        found=f"Process '{p.name}' (PID {p.pid}) is running from staging path {p.exe_path}.",
                        evidence=[EvidenceRef(source="process_iter", detail={"identity_key": p.identity_key, "exe_path": p.exe_path})],
                        asset_id=pa.id,
                        obs_ids=obs_ids,
                    )
                )

            # PROC-002: Unsigned process holding active sockets
            if p.sockets and auth is not None and auth.status in ("unsigned", "invalid_signature"):
                findings.append(
                    self._rule_finding(
                        "PROC-002",
                        where=f"{p.name} (PID {p.pid})",
                        found=f"Process '{p.name}' ({auth.status}) owns {len(p.sockets)} socket(s).",
                        evidence=[EvidenceRef(source="process_socket_map", detail={"identity_key": p.identity_key, "sockets": p.sockets[:5]})],
                        asset_id=pa.id,
                        obs_ids=obs_ids,
                    )
                )

            # Parent correlation with explicit PID-reuse check
            parent = by_pid.get(p.ppid)
            if parent is not None and p.ppid != 0 and p.ppid != p.pid:
                if parent.start_time > p.start_time:
                    # PID reuse! Do NOT attribute parent->child lineage.
                    if not pid_reuse_detected:
                        pid_reuse_detected = True
                        findings.append(
                            self._rule_finding(
                                "PROC-004",
                                where=f"{p.name} (PID {p.pid}, PPID {p.ppid})",
                                found=(
                                    f"Parent PID {p.ppid} ({parent.name}, started {parent.start_time.isoformat()}) "
                                    f"is newer than child {p.name} (started {p.start_time.isoformat()}); PID reuse detected."
                                ),
                                evidence=[
                                    EvidenceRef(
                                        source="pid_start_time_check",
                                        detail={
                                            "child": p.identity_key,
                                            "reused_ppid_holder": parent.identity_key,
                                        },
                                    )
                                ],
                                asset_id=pa.id,
                                obs_ids=obs_ids,
                            )
                        )
                else:
                    # True parent confirmed by start_time <= child.start_time
                    if (
                        p.name.lower() in INTERPRETER_NAMES
                        and parent.name.lower() in DOCUMENT_OR_BROWSER_PARENTS
                    ):
                        findings.append(
                            self._rule_finding(
                                "PROC-003",
                                where=f"{parent.name} ({parent.pid}) -> {p.name} ({p.pid})",
                                found=f"Document application '{parent.name}' spawned interpreter '{p.name}'.",
                                evidence=[
                                    EvidenceRef(
                                        source="parent_child_tree",
                                        detail={
                                            "parent": parent.identity_key,
                                            "child": p.identity_key,
                                        },
                                    )
                                ],
                                asset_id=pa.id,
                                obs_ids=obs_ids,
                            )
                        )

        # PROC-005: Service binary paths
        for svc in services:
            binpath = svc.get("binpath") or ""
            if is_unquoted_service_path(binpath) or any(
                h in binpath.lower() for h in STAGING_HINTS
            ):
                findings.append(
                    self._rule_finding(
                        "PROC-005",
                        where=f"Service:{svc.get('name')}",
                        found=f"Service '{svc.get('name')}' uses unquoted or staging binpath: {binpath}.",
                        evidence=[EvidenceRef(source="win_service_iter", detail=svc)],
                        asset_id=host_asset.id,
                        obs_ids=obs_ids,
                    )
                )

        applicable = (GateId.G3, GateId.G5)
        signals = {
            GateId.G3: GateSignal(
                gate_id=GateId.G3,
                status=GateStatus.NOT_CHECKED,
                summary="Process snapshot includes both signed and unsigned/uninspected binaries.",
            ),
            GateId.G5: GateSignal(
                gate_id=GateId.G5,
                status=GateStatus.PASSED,
                summary="No suspicious process staging paths or parent-child spawns observed.",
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
            scope="process_context",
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
            assets=assets,
            observations=[obs],
            gate_results=gate_results,
            findings=findings,
            summary=f"Process context inspected {len(procs)} process(es) and {len(services)} service(s); verdict {summary.verdict.value}.",
        )
