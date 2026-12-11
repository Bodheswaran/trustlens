"""Isolated worker-side SPDX and CycloneDX JSON SBOM parser with strict bounds."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from trustlens.workers.safe_io import safe_read_readonly

MAX_SBOM_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_SBOM_COMPONENTS = 5000
MAX_JSON_DEPTH = 64
MAX_RETURNED_COMPONENTS = 500
MAX_RETURNED_EDGES = 1000
MAX_DEPS_PER_EDGE = 50
MAX_RETURNED_ROOTS = 50
MAX_STRING_FIELD_LEN = 256
MAX_HASHES_PER_COMPONENT = 4
MAX_LICENSES_PER_COMPONENT = 5
MAX_WORKER_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap inside 4 MB worker pipe


def _clip_str(val: Any, max_len: int = MAX_STRING_FIELD_LEN) -> str:
    text = str(val)
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _bound_component(comp: dict[str, Any]) -> dict[str, Any]:
    licenses = [
        _clip_str(lic, 128)
        for lic in (comp.get("licenses") or [])[:MAX_LICENSES_PER_COMPONENT]
        if lic
    ]
    hashes: dict[str, str] = {}
    for alg, digest in list((comp.get("hashes") or {}).items())[:MAX_HASHES_PER_COMPONENT]:
        hashes[_clip_str(alg, 32)] = _clip_str(digest, 128)
    return {
        "ref_id": _clip_str(comp.get("ref_id") or ""),
        "name": _clip_str(comp.get("name") or ""),
        "version": _clip_str(comp["version"], 128) if comp.get("version") is not None else None,
        "vendor": _clip_str(comp["vendor"], 128) if comp.get("vendor") is not None else None,
        "purl": _clip_str(comp["purl"], MAX_STRING_FIELD_LEN) if comp.get("purl") is not None else None,
        "licenses": licenses,
        "hashes": hashes,
    }


def _bound_edges(raw_edges: dict[str, list[str]], max_edges: int) -> tuple[dict[str, list[str]], bool]:
    bounded: dict[str, list[str]] = {}
    edge_truncated = len(raw_edges) > max_edges
    for src, deps in list(raw_edges.items())[:max_edges]:
        if len(deps) > MAX_DEPS_PER_EDGE:
            edge_truncated = True
        bounded[_clip_str(src)] = [_clip_str(d) for d in deps[:MAX_DEPS_PER_EDGE]]
    return bounded, edge_truncated


def _exceeds_nesting_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            return True
        if isinstance(cur, dict):
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
    return False


def _parse_spdx(doc: dict[str, Any]) -> dict[str, Any]:
    packages = doc.get("packages") or []
    if not isinstance(packages, list):
        raise ValueError("SPDX 'packages' must be a list")
    if len(packages) > MAX_SBOM_COMPONENTS:
        raise ValueError(f"SPDX packages count ({len(packages)}) exceeds cap {MAX_SBOM_COMPONENTS}")

    components: list[dict[str, Any]] = []
    id_to_name: dict[str, str] = {}
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        spdx_id = str(pkg.get("SPDXID") or pkg.get("name") or "")
        name = str(pkg.get("name") or spdx_id)
        version = pkg.get("versionInfo")
        purl = None
        for ext in pkg.get("externalRefs") or []:
            if isinstance(ext, dict) and ext.get("referenceType") == "purl":
                purl = ext.get("referenceLocator")
                break
        licenses = []
        for lfield in ("licenseConcluded", "licenseDeclared"):
            lv = pkg.get(lfield)
            if lv and lv not in ("NOASSERTION", "NONE") and lv not in licenses:
                licenses.append(str(lv))
        hashes = {
            str(cs.get("algorithm", "")).lower(): str(cs.get("checksumValue", "")).lower()
            for cs in (pkg.get("checksums") or [])
            if isinstance(cs, dict)
        }
        id_to_name[spdx_id] = name
        components.append(
            {
                "ref_id": spdx_id or name,
                "name": name,
                "version": str(version) if version is not None else None,
                "vendor": pkg.get("supplier") or pkg.get("originator"),
                "purl": purl,
                "licenses": licenses,
                "hashes": hashes,
            }
        )

    edges: dict[str, list[str]] = {}
    roots: list[str] = []
    for doc_desc in doc.get("documentDescribes") or []:
        roots.append(str(doc_desc))

    for rel in doc.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        rtype = str(rel.get("relationshipType", "")).upper()
        src = str(rel.get("spdxElementId", ""))
        dst = str(rel.get("relatedSpdxElement", ""))
        if rtype == "DESCRIBES" and src == "SPDXRef-DOCUMENT":
            roots.append(dst)
        elif rtype in ("DEPENDS_ON", "CONTAINS"):
            edges.setdefault(src, []).append(dst)
        elif rtype == "DEPENDENCY_OF":
            edges.setdefault(dst, []).append(src)

    return {
        "sbom_format": "SPDX",
        "spec_version": str(doc.get("spdxVersion", "")),
        "components": components,
        "edges": edges,
        "roots": list(dict.fromkeys(roots)),
    }


def _parse_cyclonedx(doc: dict[str, Any]) -> dict[str, Any]:
    raw_comps = doc.get("components") or []
    if not isinstance(raw_comps, list):
        raise ValueError("CycloneDX 'components' must be a list")
    if len(raw_comps) > MAX_SBOM_COMPONENTS:
        raise ValueError(
            f"CycloneDX components count ({len(raw_comps)}) exceeds cap {MAX_SBOM_COMPONENTS}"
        )

    components: list[dict[str, Any]] = []
    meta_comp = ((doc.get("metadata") or {}).get("component")) if isinstance(doc.get("metadata"), dict) else None
    all_raw = ([meta_comp] if isinstance(meta_comp, dict) else []) + raw_comps
    roots = [str(meta_comp.get("bom-ref") or meta_comp.get("name"))] if isinstance(meta_comp, dict) else []

    seen_refs: set[str] = set()
    for comp in all_raw:
        if not isinstance(comp, dict):
            continue
        name = str(comp.get("name") or "")
        if not name:
            continue
        ref_id = str(comp.get("bom-ref") or f"{name}@{comp.get('version', '')}")
        if ref_id in seen_refs:
            continue
        seen_refs.add(ref_id)
        licenses: list[str] = []
        for lic in comp.get("licenses") or []:
            if isinstance(lic, dict):
                lobj = lic.get("license") or {}
                lid = lobj.get("id") or lobj.get("name") or lic.get("expression")
                if lid:
                    licenses.append(str(lid))
        hashes = {
            str(h.get("alg", "")).lower(): str(h.get("content", "")).lower()
            for h in (comp.get("hashes") or [])
            if isinstance(h, dict)
        }
        components.append(
            {
                "ref_id": ref_id,
                "name": name,
                "version": str(comp.get("version")) if comp.get("version") is not None else None,
                "vendor": comp.get("publisher") or comp.get("group"),
                "purl": comp.get("purl"),
                "licenses": licenses,
                "hashes": hashes,
            }
        )

    edges: dict[str, list[str]] = {}
    for dep in doc.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        ref = str(dep.get("ref", ""))
        depends_on = [str(d) for d in (dep.get("dependsOn") or [])]
        if ref:
            edges[ref] = depends_on

    return {
        "sbom_format": "CycloneDX",
        "spec_version": str(doc.get("specVersion", "")),
        "components": components,
        "edges": edges,
        "roots": roots,
    }


def inspect_sbom_readonly(file_path: Path) -> dict[str, Any]:
    """Parse SPDX or CycloneDX JSON SBOM strictly read-only inside worker with bounds."""
    read_res = safe_read_readonly(
        file_path,
        max_deep_parse_bytes=MAX_SBOM_BYTES,
        max_hash_bytes=MAX_SBOM_BYTES,
        buffer_bytes=True,
        max_entropy_sample_bytes=64 * 1024,
    )
    if not read_res.ok:
        return {"ok": False, "error": read_res.error or "Failed to open SBOM read-only"}
    if read_res.cannot_inspect or read_res.data is None:
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": read_res.cannot_inspect_reason
            or f"SBOM exceeds 20 MB bound ({read_res.size_bytes} bytes)",
            "size_bytes": read_res.size_bytes,
            "sha256": read_res.sha256,
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    size_bytes = read_res.size_bytes
    raw = read_res.data
    sha256 = read_res.sha256
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": f"Malformed SBOM JSON: {exc}",
            "size_bytes": size_bytes,
            "sha256": sha256,
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    if not isinstance(doc, dict):
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": "SBOM root must be a JSON object",
            "size_bytes": size_bytes,
            "sha256": sha256,
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    if _exceeds_nesting_depth(doc):
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": f"SBOM JSON exceeds max nesting depth ({MAX_JSON_DEPTH})",
            "size_bytes": size_bytes,
            "sha256": sha256,
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    try:
        if "spdxVersion" in doc:
            parsed = _parse_spdx(doc)
        elif doc.get("bomFormat") == "CycloneDX":
            parsed = _parse_cyclonedx(doc)
        else:
            return {
                "ok": True,
                "cannot_inspect": True,
                "cannot_inspect_reason": "Unrecognized SBOM format (expected SPDX or CycloneDX JSON)",
                "size_bytes": size_bytes,
                "sha256": sha256,
                "file_changed_during_read": read_res.file_changed_during_read,
            }
    except Exception as exc:
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": str(exc),
            "size_bytes": size_bytes,
            "sha256": sha256,
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    raw_components = parsed["components"]
    raw_edges = parsed["edges"]
    raw_roots = parsed["roots"]
    total_components = len(raw_components)
    total_edges = len(raw_edges)

    comp_cap = min(total_components, MAX_RETURNED_COMPONENTS)
    edge_cap = min(total_edges, MAX_RETURNED_EDGES)
    bounded_roots = [_clip_str(r) for r in raw_roots[:MAX_RETURNED_ROOTS]]
    roots_truncated = len(raw_roots) > MAX_RETURNED_ROOTS

    response: dict[str, Any] = {}
    while True:
        bounded_comps = [_bound_component(c) for c in raw_components[:comp_cap]]
        bounded_edges, edge_truncated = _bound_edges(raw_edges, edge_cap)
        reasons: list[str] = []
        if total_components > len(bounded_comps):
            reasons.append(f"components capped at {len(bounded_comps)} of {total_components}")
        if edge_truncated or total_edges > len(bounded_edges):
            reasons.append(f"dependency edges capped at {len(bounded_edges)} of {total_edges}")
        if roots_truncated:
            reasons.append(f"roots capped at {len(bounded_roots)} of {len(raw_roots)}")
        truncated = bool(reasons)
        response = {
            "ok": True,
            "cannot_inspect": False,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "filename": file_path.name,
            "sbom_format": parsed["sbom_format"],
            "spec_version": _clip_str(parsed["spec_version"], 64),
            "components": bounded_comps,
            "edges": bounded_edges,
            "roots": bounded_roots,
            "total_components": total_components,
            "returned_components": len(bounded_comps),
            "total_edges": total_edges,
            "returned_edges": len(bounded_edges),
            "truncated": truncated,
            "truncation_reason": "; ".join(reasons) if reasons else None,
            "file_changed_during_read": read_res.file_changed_during_read,
            "limits": {
                "max_sbom_bytes": MAX_SBOM_BYTES,
                "max_sbom_components": MAX_SBOM_COMPONENTS,
                "max_json_depth": MAX_JSON_DEPTH,
                "max_returned_components": MAX_RETURNED_COMPONENTS,
                "max_returned_edges": MAX_RETURNED_EDGES,
                "max_worker_response_bytes": MAX_WORKER_RESPONSE_BYTES,
            },
        }
        encoded_size = len(json.dumps(response, separators=(",", ":")).encode("utf-8"))
        if encoded_size <= MAX_WORKER_RESPONSE_BYTES or (comp_cap <= 10 and edge_cap <= 10):
            break
        comp_cap = max(10, comp_cap // 2)
        edge_cap = max(10, edge_cap // 2)
        if not response["truncated"]:
            response["truncated"] = True
            response["truncation_reason"] = (
                f"worker response capped at {MAX_WORKER_RESPONSE_BYTES} bytes "
                f"(returned {comp_cap} of {total_components} components)"
            )

    return response
