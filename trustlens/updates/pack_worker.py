"""Bounded read-only parsing for untrusted signed pack containers.

This module is invoked only by parser_worker. It streams normalized content back
over the bounded worker pipe; it never activates or writes an intelligence pack.
"""

from __future__ import annotations

import base64
import json
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

MAX_PACK_SIZE_BYTES = 100 * 1024 * 1024
MAX_PACK_FILES = 500
CHUNK_BYTES = 512 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024


def _validate_member_name(name: str) -> str:
    normalized = name.replace("\\", "/")
    if (
        not normalized
        or "\x00" in normalized
        or normalized.startswith("/")
        or (len(normalized) >= 2 and normalized[1] == ":")
        or ".." in PurePosixPath(normalized).parts
    ):
        raise ValueError(f"Unsafe path in pack: {name}")
    lowered = normalized.lower()
    if lowered.endswith((".pem", ".pub")) or "trust_anchor" in lowered:
        raise ValueError(f"Pack may not contain trust anchors or keys: {name}")
    return normalized


def _as_payload_bytes(value: Any) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def _payload_events(path: str, data: bytes) -> Iterator[dict[str, Any]]:
    yield {"event": "payload_start", "path": path}
    for seq, start in enumerate(range(0, len(data), CHUNK_BYTES)):
        yield {
            "event": "payload_chunk",
            "path": path,
            "seq": seq,
            "data": base64.b64encode(data[start : start + CHUNK_BYTES]).decode("ascii"),
        }


def iter_pack_events(pack_path: Path) -> Iterator[dict[str, Any]]:
    """Parse a bounded .zip or signed .json bundle and stream normalized fields."""
    if pack_path.is_symlink() or not pack_path.is_file():
        raise ValueError("Pack must be a regular, non-symlink file")
    if pack_path.stat().st_size > MAX_PACK_SIZE_BYTES:
        raise ValueError("Pack file exceeds maximum size bound")

    if pack_path.suffix.lower() == ".json":
        raw = pack_path.read_bytes()
        bundle = json.loads(raw.decode("utf-8"))
        if not isinstance(bundle, dict):
            raise ValueError("JSON pack bundle must be an object")
        manifest = bundle.get("manifest")
        signature = bundle.get("signature")
        files = bundle.get("files")
        if not isinstance(manifest, dict) or not isinstance(signature, str) or not isinstance(files, dict):
            raise ValueError("JSON pack missing manifest, signature, or files")
        if len(files) > MAX_PACK_FILES:
            raise ValueError(f"Pack exceeds max file count ({MAX_PACK_FILES})")
        normalized_files: list[tuple[str, bytes]] = []
        total_size = 0
        seen: set[str] = set()
        for raw_name, raw_data in files.items():
            name = _validate_member_name(str(raw_name))
            if name in seen:
                raise ValueError(f"Duplicate pack path: {name}")
            seen.add(name)
            data = _as_payload_bytes(raw_data)
            total_size += len(data)
            if total_size > MAX_PACK_SIZE_BYTES:
                raise ValueError("Pack uncompressed size exceeds bound")
            normalized_files.append((name, data))

        yield {"event": "manifest", "manifest": manifest, "signature": signature.strip(), "source": pack_path.name}
        for name, data in normalized_files:
            yield from _payload_events(name, data)
        yield {"event": "complete"}
        return

    with zipfile.ZipFile(pack_path, "r") as archive:
        infos = archive.infolist()
        if len(infos) > MAX_PACK_FILES:
            raise ValueError(f"Pack exceeds max file count ({MAX_PACK_FILES})")

        normalized_by_name: dict[str, zipfile.ZipInfo] = {}
        total_size = 0
        for info in infos:
            if info.is_dir():
                continue
            name = _validate_member_name(info.filename)
            if name in normalized_by_name:
                raise ValueError(f"Duplicate pack path: {name}")
            normalized_by_name[name] = info
            total_size += info.file_size
            if total_size > MAX_PACK_SIZE_BYTES:
                raise ValueError("Pack uncompressed size exceeds bound")

        manifest_info = normalized_by_name.get("manifest.json")
        signature_info = normalized_by_name.get("manifest.sig")
        if manifest_info is None or signature_info is None:
            raise ValueError("Pack missing manifest.json or manifest.sig")
        if manifest_info.file_size > MAX_MANIFEST_BYTES or signature_info.file_size > 4096:
            raise ValueError("Pack manifest or signature exceeds bound")
        manifest = json.loads(archive.read(manifest_info).decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Pack manifest must be a JSON object")
        signature = archive.read(signature_info).decode("utf-8").strip()

        yield {"event": "manifest", "manifest": manifest, "signature": signature, "source": pack_path.name}
        for name, info in normalized_by_name.items():
            if name in {"manifest.json", "manifest.sig"}:
                continue
            yield {"event": "payload_start", "path": name}
            seq = 0
            with archive.open(info, "r") as payload:
                while True:
                    chunk = payload.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    yield {
                        "event": "payload_chunk",
                        "path": name,
                        "seq": seq,
                        "data": base64.b64encode(chunk).decode("ascii"),
                    }
                    seq += 1
        yield {"event": "complete"}
