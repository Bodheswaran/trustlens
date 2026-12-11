"""Isolated read-only parser worker process communicating over newline-delimited JSON.

INVARIANT: Never execute, import, eval, exec, or unpickle any target file bytes.
All file opens use strict read-only binary mode ('rb').
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from trustlens.workers.safe_io import safe_read_readonly

MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB
MAX_DEEP_PARSE_BYTES = 200 * 1024 * 1024  # 200 MB
CHUNK_SIZE = 1024 * 1024  # 1 MB


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_magic_type(header: bytes) -> str:
    """Identify coarse file signature from leading header bytes only."""
    if header.startswith(b"MZ"):
        return "pe_mz"
    if header.startswith(b"%PDF-"):
        return "pdf"
    if header.startswith(b"PK\x03\x04") or header.startswith(b"PK\x05\x06"):
        return "zip_or_ooxml"
    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole2_compound"
    if header.startswith(b"\x7fELF"):
        return "elf"
    if header.startswith(b"#!"):
        return "script_shebang"
    return "unknown_or_text"


def inspect_basic_readonly(file_path: Path) -> dict[str, Any]:
    """Strictly read-only basic artifact inspection inside worker boundary."""
    read_res = safe_read_readonly(
        file_path,
        max_deep_parse_bytes=MAX_DEEP_PARSE_BYTES,
        max_hash_bytes=MAX_HASH_BYTES,
        buffer_bytes=False,
    )
    if not read_res.ok:
        return {"ok": False, "error": read_res.error}

    if read_res.cannot_inspect and read_res.sha256 is None:
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": read_res.cannot_inspect_reason,
            "size_bytes": read_res.size_bytes,
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    magic_type = detect_magic_type(read_res.header)
    entropy = compute_shannon_entropy(read_res.entropy_sample)

    return {
        "ok": True,
        "cannot_inspect": read_res.cannot_inspect,
        "cannot_inspect_reason": read_res.cannot_inspect_reason,
        "size_bytes": read_res.size_bytes,
        "sha256": read_res.sha256,
        "md5": read_res.md5,
        "magic_type": magic_type,
        "entropy": entropy,
        "extension": file_path.suffix.lower(),
        "filename": file_path.name,
        "file_changed_during_read": read_res.file_changed_during_read,
    }


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON worker command."""
    req_id = req.get("id")
    action = req.get("action")

    if action == "ping":
        return {"id": req_id, "ok": True, "pong": True, "pid": os.getpid()}

    if action == "inspect_basic":
        raw_path = req.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            return {"id": req_id, "ok": False, "error": "Missing file path"}
        result = inspect_basic_readonly(Path(raw_path))
        result["id"] = req_id
        return result

    if action == "inspect_download":
        from trustlens.engines.inspection.download_worker import inspect_download_readonly

        raw_path = req.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            return {"id": req_id, "ok": False, "error": "Missing file path"}
        yara_dir_raw = req.get("yara_dir")
        yara_dir = Path(yara_dir_raw) if isinstance(yara_dir_raw, str) and yara_dir_raw else None
        result = inspect_download_readonly(Path(raw_path), yara_dir=yara_dir)
        result["id"] = req_id
        return result

    if action == "inspect_document":
        from trustlens.engines.inspection.document_worker import inspect_document_readonly

        raw_path = req.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            return {"id": req_id, "ok": False, "error": "Missing file path"}
        result = inspect_document_readonly(Path(raw_path))
        result["id"] = req_id
        return result

    if action == "inspect_folder_batch":
        from trustlens.engines.inspection.folder_worker import inspect_folder_batch_readonly

        raw_paths = req.get("paths")
        if not isinstance(raw_paths, list):
            return {"id": req_id, "ok": False, "error": "Missing paths list"}
        yara_dir_raw = req.get("yara_dir")
        yara_dir = Path(yara_dir_raw) if isinstance(yara_dir_raw, str) and yara_dir_raw else None
        result = inspect_folder_batch_readonly(
            [str(p) for p in raw_paths],
            yara_dir=yara_dir,
        )
        result["id"] = req_id
        return result

    if action == "inspect_sbom":
        from trustlens.engines.sbom.sbom_worker import inspect_sbom_readonly

        raw_path = req.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            return {"id": req_id, "ok": False, "error": "Missing file path"}
        result = inspect_sbom_readonly(Path(raw_path))
        result["id"] = req_id
        return result

    if action == "hang_for_test" and os.environ.get("TRUSTLENS_ALLOW_TEST_ACTIONS") == "1":
        seconds = float(req.get("seconds", 10.0))
        time.sleep(seconds)
        return {"id": req_id, "ok": True, "slept": seconds}

    if action == "oversized_for_test" and os.environ.get("TRUSTLENS_ALLOW_TEST_ACTIONS") == "1":
        size = int(req.get("bytes", 5 * 1024 * 1024))
        return {"id": req_id, "ok": True, "blob": "x" * size}

    if action == "stderr_flood_for_test" and os.environ.get("TRUSTLENS_ALLOW_TEST_ACTIONS") == "1":
        lines = int(req.get("lines", 500))
        line_bytes = int(req.get("line_bytes", 512))
        chunk = ("W" * line_bytes) + "\n"
        for _ in range(lines):
            sys.stderr.write(chunk)
        sys.stderr.flush()
        return {"id": req_id, "ok": True, "wrote_lines": lines}

    return {"id": req_id, "ok": False, "error": f"Unknown action: {action}"}


def main() -> int:
    """Run persistent newline-delimited JSON loop on stdin/stdout."""
    while True:
        raw_line = sys.stdin.readline()
        if not raw_line:
            break
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                resp = {"ok": False, "error": "Request must be a JSON object"}
            elif req.get("action") == "inspect_pack":
                from trustlens.updates.pack_worker import iter_pack_events

                req_id = req.get("id")
                raw_path = req.get("path")
                if not isinstance(raw_path, str) or not raw_path:
                    raise ValueError("Missing file path")
                try:
                    for event in iter_pack_events(Path(raw_path)):
                        event["id"] = req_id
                        sys.stdout.write(json.dumps(event, separators=(",", ":")) + "\n")
                        sys.stdout.flush()
                except Exception as exc:
                    error_event = {"id": req_id, "event": "error", "ok": False, "error": str(exc)}
                    sys.stdout.write(json.dumps(error_event, separators=(",", ":")) + "\n")
                    sys.stdout.flush()
                continue
            else:
                resp = handle_request(req)
        except Exception as exc:
            resp = {"ok": False, "error": f"Worker error: {exc}"}

        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
