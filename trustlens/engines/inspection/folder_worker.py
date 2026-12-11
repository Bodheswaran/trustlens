"""Isolated worker-side batch triage for Folder Lens (FOL-001..FOL-007)."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path
from typing import Any

from trustlens.engines.inspection.download_worker import (
    DECOY_EXTENSIONS,
    EXECUTABLE_EXTENSIONS,
    HIGH_ENTROPY_THRESHOLD,
    MAX_DEEP_PARSE_BYTES,
    MAX_HASH_BYTES,
    _detect_magic,
    _get_yara_scanner,
)
from trustlens.workers.safe_io import safe_read_readonly

SCRIPT_EXTENSIONS = {".ps1", ".vbs", ".bat", ".cmd", ".hta", ".js", ".jse", ".vbe", ".wsf"}
QUICK_YARA_MAX_BYTES = 16 * 1024 * 1024


def _quick_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def inspect_folder_batch_readonly(
    paths: list[str],
    *,
    yara_dir: Path | None = None,
) -> dict[str, Any]:
    """Triage a batch of file paths strictly read-only inside the worker."""
    scanner = _get_yara_scanner(yara_dir)
    items: list[dict[str, Any]] = []

    for raw_path in paths:
        p = Path(raw_path)
        try:
            suffix = p.suffix.lower()
            parts = [part for part in p.name.lower().split(".") if part]
            double_ext = (
                len(parts) >= 3
                and f".{parts[-2]}" in DECOY_EXTENSIONS
                and suffix in EXECUTABLE_EXTENSIONS
            )

            read_res = safe_read_readonly(
                p,
                max_deep_parse_bytes=MAX_DEEP_PARSE_BYTES,
                max_hash_bytes=MAX_HASH_BYTES,
                buffer_bytes=True,
                max_entropy_sample_bytes=512 * 1024,
            )
            if not read_res.ok:
                items.append(
                    {
                        "path": raw_path,
                        "ok": False,
                        "cannot_inspect": True,
                        "reason": read_res.error or "File rejected",
                    }
                )
                continue

            if read_res.cannot_inspect or read_res.data is None:
                items.append(
                    {
                        "path": raw_path,
                        "name": p.name,
                        "ok": True,
                        "cannot_inspect": True,
                        "reason": read_res.cannot_inspect_reason or "File could not be inspected",
                        "size_bytes": read_res.size_bytes,
                        "sha256": read_res.sha256,
                        "extension": suffix,
                        "magic_type": _detect_magic(read_res.header),
                        "double_extension": double_ext,
                        "file_changed_during_read": read_res.file_changed_during_read,
                    }
                )
                continue

            raw = read_res.data
            size_bytes = read_res.size_bytes
            sha256 = read_res.sha256
            magic_type = _detect_magic(read_res.header)

            magic_mismatch = (magic_type == "pe_mz" and suffix in DECOY_EXTENSIONS) or (
                magic_type == "pdf" and suffix in EXECUTABLE_EXTENSIONS
            )

            entropy = 0.0
            if magic_type == "pe_mz" or suffix in EXECUTABLE_EXTENSIONS:
                entropy = _quick_entropy(read_res.entropy_sample)

            yara_hits: list[dict[str, Any]] = []
            if scanner is not None and len(raw) <= QUICK_YARA_MAX_BYTES:
                for m in scanner.scan_bytes(raw):
                    yara_hits.append(
                        {
                            "rule": m.rule_identifier,
                            "tags": list(m.tags),
                            "meta": m.meta,
                            "offset": m.offset,
                            "length": m.length,
                        }
                    )

            items.append(
                {
                    "path": raw_path,
                    "name": p.name,
                    "ok": True,
                    "cannot_inspect": False,
                    "size_bytes": size_bytes,
                    "sha256": sha256,
                    "extension": suffix,
                    "magic_type": magic_type,
                    "double_extension": double_ext,
                    "magic_mismatch": magic_mismatch,
                    "is_exec_or_script": (
                        suffix in EXECUTABLE_EXTENSIONS
                        or suffix in SCRIPT_EXTENSIONS
                        or magic_type == "pe_mz"
                    ),
                    "high_entropy": entropy > HIGH_ENTROPY_THRESHOLD,
                    "entropy": entropy,
                    "yara_hits": yara_hits,
                    "file_changed_during_read": read_res.file_changed_during_read,
                }
            )
        except OSError as exc:
            items.append(
                {
                    "path": raw_path,
                    "ok": False,
                    "cannot_inspect": True,
                    "reason": f"Read error: {exc}",
                }
            )

    return {"ok": True, "items": items}
