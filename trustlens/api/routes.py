"""FastAPI routes for v1 scans, history, reports, and settings."""

from __future__ import annotations

import logging
import base64
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

logger = logging.getLogger(__name__)

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from trustlens.api.auth import require_session_token
from trustlens.api.file_picker import run_picker_subprocess
from trustlens.core.branding import APP_NAME, APP_TITLE, APP_VERSION, PERMANENT_DISCLAIMER
from trustlens.core.orchestration.explanations import (
    build_trace_cards,
    humanize_not_checked,
    load_not_checked_labels,
)
from trustlens.core.orchestration.stories import build_stories
from trustlens.core.schemas import Assessment
from trustlens.engines.compliance.mapper import ComplianceMapper
from trustlens.engines.endpoint_posture.engine import EndpointPostureEngine
from trustlens.engines.inspection.document import DocumentLens
from trustlens.engines.inspection.download import DownloadLens
from trustlens.engines.inspection.folder import FolderLens
from trustlens.engines.inspection.network import NetworkLens
from trustlens.engines.investigation.cases import CaseManager
from trustlens.engines.process_context.engine import ProcessContextEngine
from trustlens.engines.relationship_graph.graph import build_relationship_graph
from trustlens.engines.sbom.analyzer import SbomAnalyzer
from trustlens.engines.vulnerability.matcher import OfflineCveMatcher
from trustlens.reporting.export import (
    export_assessment_html,
    export_assessment_json,
    export_case_dossier_html,
    export_case_dossier_json,
    export_compliance_dossier_html,
    export_compliance_dossier_json,
)
from trustlens.storage.db import TrustLensDB
from trustlens.updates.pack_manager import MAX_PACK_SIZE_BYTES, PackError, PackManager
from trustlens.workers.pool import WorkerError, WorkerPool

router = APIRouter(prefix="/api", dependencies=[Depends(require_session_token)])


class FileScanRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)
    purpose_profile: Literal["game", "utility", "document", "remote_admin", "security_tool"] = "utility"


class FolderScanRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)
    max_depth: int = Field(default=5, ge=1, le=20)
    max_files: int = Field(default=5000, ge=1, le=20000)


class SettingsUpdateRequest(BaseModel):
    purpose_profile: Literal["game", "utility", "document", "remote_admin", "security_tool"] | None = None
    ruleset_version: str | None = Field(default=None, min_length=1, max_length=64)


class CreateCaseRequest(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=4096)
    assessment_ids: list[str] = Field(default_factory=list)


class AddNoteRequest(BaseModel):
    body: str = Field(min_length=1, max_length=8192)
    author: str = Field(default="local_analyst", min_length=1, max_length=128)


class ComplianceMapRequest(BaseModel):
    assessment_ids: list[str] = Field(default_factory=list)


class BrowseDialogRequest(BaseModel):
    kind: Literal["file", "folder"] = "file"
    lens: Literal["download", "document", "folder", "sbom", "pack", "all"] = "all"


class PackImportRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)


def _get_live_pack_status(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    pack_mgr: PackManager | None = getattr(request.app.state, "pack_manager", None)
    stored = db.get_setting("pack_status", {})
    last_checked = stored.get("last_checked", "offline") if isinstance(stored, dict) else "offline"

    if pack_mgr is None:
        return {
            "installed_packs": [],
            "unavailable_packs": [],
            "state_errors": ["PackManager is not configured."],
            "consistent": False,
            "authoritative_source": "pack_manager",
            "last_checked": last_checked,
        }

    report = pack_mgr.get_status_report()
    for err in report.get("state_errors", []):
        logger.warning("Pack manager state inconsistency: %s", err)
    return {
        **report,
        "last_checked": last_checked,
    }


def _get_active_cve_matcher(request: Request) -> tuple[OfflineCveMatcher | None, int]:
    from datetime import datetime, timezone

    pack_mgr: PackManager | None = getattr(request.app.state, "pack_manager", None)
    if pack_mgr is None:
        return None, 0
    selected, valid_count, errors = pack_mgr.select_active_cve_pack()
    for err in errors:
        logger.warning("Pack manager CVE selection note: %s", err)
    if selected is None:
        return None, 0
    active_dir, pack_id, pack_ver = selected
    age_days = 0
    try:
        report = pack_mgr.get_status_report()
        for entry in report.get("installed_packs", []):
            if entry.get("pack_id") == pack_id and entry.get("installed_at"):
                inst_dt = datetime.fromisoformat(str(entry["installed_at"]))
                if inst_dt.tzinfo is None:
                    inst_dt = inst_dt.replace(tzinfo=timezone.utc)
                age_days = max(0, (datetime.now(timezone.utc) - inst_dt).days)
                break
    except Exception:
        age_days = 0
    try:
        return (
            OfflineCveMatcher.from_pack_dir(
                active_dir,
                pack_id=pack_id,
                pack_version=pack_ver,
                pack_age_days=age_days,
            ),
            valid_count,
        )
    except Exception as exc:
        logger.warning("Failed to load active CVE feed for '%s' (%s): %s", pack_id, pack_ver, exc)
        return None, 0


def _finalize_and_store(db: TrustLensDB, assessment: Assessment) -> dict[str, Any]:
    stories = build_stories(assessment.findings)
    final = assessment.model_copy(update={"stories": stories})
    db.save_assessment(final)
    graph = build_relationship_graph([final]).to_dict()
    return {
        "assessment": final.model_dump(mode="json"),
        "trace_cards": build_trace_cards(final),
        "not_checked_labels": humanize_not_checked(final.not_checked),
        "graph": graph,
    }


@router.get("/ui/labels")
def get_ui_labels() -> dict[str, Any]:
    return {"not_checked_labels": load_not_checked_labels()}


@router.get("/health")
def api_health(request: Request) -> dict[str, Any]:
    pool: WorkerPool = request.app.state.worker_pool
    return {
        "status": "ok",
        "app_name": APP_NAME,
        "app_title": APP_TITLE,
        "app_version": APP_VERSION,
        "disclaimer": PERMANENT_DISCLAIMER,
        "workers_active": len(pool.active_pids()),
        "worker_isolation": pool.worker_diagnostics(),
    }


@router.post("/dialog/browse")
def browse_local_path(req: BrowseDialogRequest, request: Request) -> dict[str, Any]:
    picker = getattr(request.app.state, "picker_fn", None) or run_picker_subprocess
    try:
        return picker(kind=req.kind, lens=req.lens)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Could not open file/folder dialog: {exc}",
        ) from exc


@router.post("/scan/download")
def scan_download(req: FileScanRequest, request: Request) -> dict[str, Any]:
    pool: WorkerPool = request.app.state.worker_pool
    db: TrustLensDB = request.app.state.db
    catalog_path: Path | None = request.app.state.catalog_path
    lens = DownloadLens(worker_pool=pool, catalog_path=catalog_path)
    assessment = lens.inspect_file(Path(req.path), purpose_profile=req.purpose_profile)
    return _finalize_and_store(db, assessment)


@router.post("/scan/document")
def scan_document(req: FileScanRequest, request: Request) -> dict[str, Any]:
    pool: WorkerPool = request.app.state.worker_pool
    db: TrustLensDB = request.app.state.db
    lens = DocumentLens(worker_pool=pool)
    assessment = lens.inspect_file(Path(req.path))
    return _finalize_and_store(db, assessment)


@router.post("/scan/folder")
def scan_folder(req: FolderScanRequest, request: Request) -> dict[str, Any]:
    pool: WorkerPool = request.app.state.worker_pool
    db: TrustLensDB = request.app.state.db
    catalog_path: Path | None = request.app.state.catalog_path
    lens = FolderLens(worker_pool=pool, catalog_path=catalog_path)
    assessment = lens.inspect_folder(
        Path(req.path),
        max_depth=req.max_depth,
        max_files=req.max_files,
    )
    return _finalize_and_store(db, assessment)


@router.post("/scan/network")
def scan_network(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    lens = NetworkLens()
    assessment = lens.inspect_network()
    return _finalize_and_store(db, assessment)


@router.post("/scan/posture")
def scan_posture(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    engine = EndpointPostureEngine()
    assessment = engine.inspect_posture()
    return _finalize_and_store(db, assessment)


@router.post("/scan/processes")
def scan_processes(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    pool: WorkerPool = request.app.state.worker_pool
    engine = ProcessContextEngine(worker_pool=pool)
    assessment = engine.inspect_processes()
    return _finalize_and_store(db, assessment)


@router.post("/scan/sbom")
def scan_sbom(req: FileScanRequest, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    pool: WorkerPool = request.app.state.worker_pool
    cve_matcher, cve_count = _get_active_cve_matcher(request)
    analyzer = SbomAnalyzer(
        worker_pool=pool,
        cve_matcher=cve_matcher,
        cve_packs_loaded=cve_count,
    )
    assessment = analyzer.inspect_sbom(Path(req.path))
    return _finalize_and_store(db, assessment)


@router.post("/compliance/map")
def map_compliance(req: ComplianceMapRequest, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    ids = req.assessment_ids or [item["id"] for item in db.list_assessments(limit=50)]
    assessments = [a for aid in ids if (a := db.get_assessment(aid)) is not None]
    mapper = ComplianceMapper()
    return mapper.map_assessments(assessments, pack_status=_get_live_pack_status(request))


@router.get("/compliance/dossier")
def export_compliance_dossier(
    request: Request,
    format: Literal["html", "json"] = Query(default="html"),
):
    db: TrustLensDB = request.app.state.db
    ids = [item["id"] for item in db.list_assessments(limit=50)]
    assessments = [a for aid in ids if (a := db.get_assessment(aid)) is not None]
    mapped = ComplianceMapper().map_assessments(
        assessments, pack_status=_get_live_pack_status(request)
    )
    mapped["generated_at"] = datetime.now(timezone.utc).isoformat()
    mapped["assessment_ids"] = [str(assessment.id) for assessment in assessments]
    if format == "json":
        return PlainTextResponse(
            content=export_compliance_dossier_json(mapped),
            media_type="application/json",
        )
    return HTMLResponse(content=export_compliance_dossier_html(mapped))


@router.post("/packs/import")
def import_signed_pack(req: PackImportRequest, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    pack_mgr: PackManager | None = getattr(request.app.state, "pack_manager", None)
    if pack_mgr is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="PackManager is not configured.",
        )
    pool: WorkerPool = request.app.state.worker_pool
    parsed: dict[str, Any] = {}
    payload_buffers: dict[str, bytearray] = {}
    next_sequences: dict[str, int] = {}
    total_payload_bytes = 0

    def collect_pack_event(event: dict[str, Any]) -> None:
        nonlocal total_payload_bytes
        event_type = event.get("event")
        if event_type == "manifest":
            if parsed:
                raise WorkerError("Isolated parser returned duplicate manifest event")
            parsed.update(
                manifest=event.get("manifest"),
                signature=event.get("signature"),
                source=event.get("source"),
            )
        elif event_type == "payload_start":
            path = event.get("path")
            if not isinstance(path, str) or path in payload_buffers:
                raise WorkerError("Isolated parser returned duplicate or invalid payload path")
            payload_buffers[path] = bytearray()
            next_sequences[path] = 0
        elif event_type == "payload_chunk":
            path = event.get("path")
            if path not in payload_buffers or event.get("seq") != next_sequences.get(path):
                raise WorkerError("Isolated parser returned an invalid payload sequence")
            try:
                chunk = base64.b64decode(str(event.get("data", "")), validate=True)
            except (ValueError, TypeError) as exc:
                raise WorkerError("Isolated parser returned malformed payload data") from exc
            total_payload_bytes += len(chunk)
            if total_payload_bytes > MAX_PACK_SIZE_BYTES:
                raise WorkerError("Isolated parser payload exceeded the pack size bound")
            payload_buffers[path].extend(chunk)
            next_sequences[path] += 1

    try:
        pool.execute_stream(
            "inspect_pack",
            {"path": req.path},
            collect_pack_event,
            timeout_seconds=30.0,
            max_total_bytes=(MAX_PACK_SIZE_BYTES * 3 // 2) + (4 * 1024 * 1024),
        )
        if not parsed or not isinstance(parsed.get("manifest"), dict) or not isinstance(parsed.get("signature"), str):
            raise WorkerError("Isolated parser returned incomplete pack metadata")
        info = pack_mgr.import_pack(
            Path(str(parsed.get("source") or Path(req.path).name)),
            parsed_bundle=(
                parsed["manifest"],
                parsed["signature"],
                {name: bytes(contents) for name, contents in payload_buffers.items()},
            ),
            source_label=str(parsed.get("source") or Path(req.path).name),
        )
    except (PackError, WorkerError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    live_status = _get_live_pack_status(request)
    live_status["last_checked"] = info.installed_at
    db.set_setting("pack_status", live_status)
    return {
        "imported": True,
        "pack_id": info.pack_id,
        "pack_version": info.pack_version,
        "pack_status": live_status,
    }


@router.get("/history")
def list_history(request: Request, limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    return {"items": db.list_assessments(limit=limit)}


@router.get("/history/{assessment_id}")
def get_history_item(assessment_id: str, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    assessment = db.get_assessment(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    return {
        "assessment": assessment.model_dump(mode="json"),
        "trace_cards": build_trace_cards(assessment),
        "not_checked_labels": humanize_not_checked(assessment.not_checked),
        "graph": build_relationship_graph([assessment]).to_dict(),
    }


@router.get("/graph/{assessment_id}")
def get_assessment_graph(assessment_id: str, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    assessment = db.get_assessment(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    return build_relationship_graph([assessment]).to_dict()


@router.post("/cases")
def create_case(req: CreateCaseRequest, request: Request) -> dict[str, Any]:
    from uuid import UUID

    db: TrustLensDB = request.app.state.db
    mgr = CaseManager(db)
    parsed_ids = [UUID(x) for x in req.assessment_ids]
    case = mgr.create_case(title=req.title, description=req.description, assessment_ids=parsed_ids)
    return {"case": case.model_dump(mode="json")}


@router.get("/cases")
def list_cases(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    return {"items": [c.model_dump(mode="json") for c in db.list_cases()]}


@router.get("/cases/{case_id}")
def get_case(case_id: str, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    mgr = CaseManager(db)
    case = db.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    assessments = mgr.load_case_assessments(case)
    graph = build_relationship_graph(assessments).to_dict()
    timeline = mgr.build_case_timeline(case_id)
    return {
        "case": case.model_dump(mode="json"),
        "graph": graph,
        "timeline": timeline,
    }


@router.post("/cases/{case_id}/notes")
def add_case_note(case_id: str, req: AddNoteRequest, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    mgr = CaseManager(db)
    updated = mgr.add_note(case_id, body=req.body, author=req.author)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return {"case": updated.model_dump(mode="json")}


@router.post("/cases/{case_id}/assessments/{assessment_id}")
def attach_case_assessment(case_id: str, assessment_id: str, request: Request) -> dict[str, Any]:
    from uuid import UUID

    db: TrustLensDB = request.app.state.db
    if db.get_assessment(assessment_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    mgr = CaseManager(db)
    updated = mgr.add_assessment(case_id, UUID(assessment_id))
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    return {"case": updated.model_dump(mode="json")}


@router.get("/cases/{case_id}/dossier")
def export_case_dossier(
    case_id: str,
    request: Request,
    format: Literal["html", "json"] = Query(default="html"),
):
    db: TrustLensDB = request.app.state.db
    mgr = CaseManager(db)
    case = db.get_case(case_id)
    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found")
    assessments = mgr.load_case_assessments(case)
    graph = build_relationship_graph(assessments).to_dict()
    timeline = mgr.build_case_timeline(case_id) or {}
    if format == "json":
        return PlainTextResponse(
            content=export_case_dossier_json(case, assessments, graph, timeline),
            media_type="application/json",
        )
    import html as _html

    comp = ComplianceMapper().map_assessments(
        assessments, pack_status=_get_live_pack_status(request)
    )
    comp_rows = []
    for fw_name, fw_data in comp.get("frameworks", {}).items():
        for c in fw_data.get("controls", []):
            comp_rows.append(
                f"<tr><td>{_html.escape(fw_name)}</td><td><code>{_html.escape(c['control_id'])}</code></td>"
                f"<td>{_html.escape(c['title'])}</td><td><strong>{_html.escape(c['status'])}</strong></td>"
                f"<td>{_html.escape(c['rationale'])}</td></tr>"
            )
    extra_html = (
        "<section><h2>Compliance Evidence Mapping (Not Certification)</h2>"
        f"<p>{_html.escape(comp['disclaimer'])}</p>"
        "<table><thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th><th>Rationale</th></tr></thead>"
        f"<tbody>{''.join(comp_rows)}</tbody></table></section>"
    )
    return HTMLResponse(
        content=export_case_dossier_html(
            case, assessments, graph, timeline, extra_sections_html=extra_html
        )
    )


@router.delete("/history/{assessment_id}")
def delete_history_item(assessment_id: str, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    deleted = db.delete_assessment(assessment_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    return {"deleted": True, "id": assessment_id}


@router.delete("/history")
def clear_history(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    removed = db.delete_history()
    return {"cleared": True, "removed_count": removed}


@router.get("/report/{assessment_id}")
def get_report(
    assessment_id: str,
    request: Request,
    format: Literal["html", "json"] = Query(default="html"),
):
    db: TrustLensDB = request.app.state.db
    assessment = db.get_assessment(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    if format == "json":
        return PlainTextResponse(
            content=export_assessment_json(assessment),
            media_type="application/json",
        )
    return HTMLResponse(content=export_assessment_html(assessment))


@router.get("/settings")
def get_settings(request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    return {
        "purpose_profile": db.get_setting("purpose_profile", "utility"),
        "ruleset_version": db.get_setting("ruleset_version", "1.0.0"),
        "offline_mode": True,
        "pack_status": _get_live_pack_status(request),
    }


@router.put("/settings")
def update_settings(req: SettingsUpdateRequest, request: Request) -> dict[str, Any]:
    db: TrustLensDB = request.app.state.db
    if req.purpose_profile is not None:
        db.set_setting("purpose_profile", req.purpose_profile)
    if req.ruleset_version is not None:
        db.set_setting("ruleset_version", req.ruleset_version)
    return get_settings(request)
