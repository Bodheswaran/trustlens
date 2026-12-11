"""Isolated worker-side deep parser for Download Lens (DL-001 through DL-011).

All untrusted file bytes (PE headers, imports, overlays, strings, YARA, archives)
are parsed strictly inside this worker module, never in the FastAPI main process.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

import pefile
from cryptography.hazmat.primitives.serialization import pkcs7

from trustlens.engines.inspection.yara_engine import CompiledYaraScanner
from trustlens.workers.safe_io import safe_read_readonly

MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB
MAX_DEEP_PARSE_BYTES = 200 * 1024 * 1024  # 200 MB
MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_ENTRIES = 1000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_ARCHIVE_RATIO = 100.0
HIGH_ENTROPY_THRESHOLD = 7.2

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".cpl",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".msi",
}

DECOY_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".jpg",
    ".jpeg",
    ".png",
    ".rtf",
    ".csv",
}

KNOWN_PACKER_SECTIONS = ("upx", ".aspack", ".adata", ".themida", ".vmp", ".mpress", ".petite")

CAPABILITY_API_MAP: dict[str, set[str]] = {
    "network": {
        "wsastartup",
        "socket",
        "connect",
        "send",
        "recv",
        "internetopena",
        "internetopenw",
        "internetopenurla",
        "internetopenurlw",
        "httpsendrequesta",
        "httpsendrequestw",
        "winhttpopen",
        "winhttpsendrequest",
        "urldownloadtofilea",
        "urldownloadtofilew",
    },
    "process_injection": {
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntcreatethreadex",
        "queueuserapc",
        "setthreadcontext",
        "openprocess",
    },
    "credential_access": {
        "credenumeratea",
        "credenumeratew",
        "credreada",
        "credreadw",
        "cryptunprotectdata",
        "lsaretrieveprivatedata",
    },
    "persistence": {
        "regsetvalueexa",
        "regsetvalueexw",
        "createservicea",
        "createservicew",
        "startservicea",
        "startservicew",
    },
    "evasion": {
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "virtualprotect",
        "ntqueryinformationprocess",
    },
    "crypto": {
        "cryptencrypt",
        "cryptdecrypt",
        "bcryptencrypt",
        "bcryptdecrypt",
    },
}

CRACK_KEYWORDS = (
    "keygen",
    "crack",
    "patcher",
    "hwid bypass",
    "activator",
    "license keygen",
    "cracked by",
)

SUSPICIOUS_STRING_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("encoded_powershell", re.compile(rb"(?i)-e(?:ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}")),
    ("hidden_window", re.compile(rb"(?i)-windowstyle\s+hidden")),
    ("run_registry_key", re.compile(rb"(?i)software\\microsoft\\windows\\currentversion\\run")),
    ("http_url", re.compile(rb"https?://[A-Za-z0-9._:/?&=+-]{6,120}")),
]

_YARA_CACHE: dict[str, CompiledYaraScanner] = {}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _detect_magic(header: bytes) -> str:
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
    return "unknown_or_text"


def _get_yara_scanner(yara_dir: Path | None) -> CompiledYaraScanner | None:
    if yara_dir is None or not yara_dir.exists():
        return None
    key = str(yara_dir.resolve())
    if key not in _YARA_CACHE:
        cache_file = yara_dir / ".compiled_rules.yrx"
        _YARA_CACHE[key] = CompiledYaraScanner.from_directory(
            yara_dir, cache_path=cache_file
        )
    return _YARA_CACHE[key]


def _check_double_extension_and_mismatch(
    filename: str, magic_type: str
) -> dict[str, Any]:
    lower = filename.lower()
    parts = [p for p in lower.split(".") if p]
    suffix = Path(lower).suffix
    double_ext = False
    decoy_ext = None
    if len(parts) >= 3:
        prev_ext = f".{parts[-2]}"
        if prev_ext in DECOY_EXTENSIONS and suffix in EXECUTABLE_EXTENSIONS:
            double_ext = True
            decoy_ext = prev_ext

    magic_mismatch = False
    if magic_type == "pe_mz" and suffix in DECOY_EXTENSIONS:
        magic_mismatch = True
    elif magic_type == "pdf" and suffix in EXECUTABLE_EXTENSIONS:
        magic_mismatch = True

    return {
        "double_extension": double_ext,
        "decoy_extension": decoy_ext,
        "magic_mismatch": magic_mismatch,
    }


def _inspect_pe_bytes(raw: bytes) -> dict[str, Any]:
    """Parse PE structure, sections, overlay, imports, and signer subject safely."""
    try:
        pe = pefile.PE(data=raw, fast_load=False)
    except Exception as exc:
        return {"is_pe": False, "pe_parse_error": str(exc)}

    try:
        sections: list[dict[str, Any]] = []
        max_section_end = 0
        high_entropy_sections: list[str] = []
        packer_sections: list[str] = []
        section_anomalies: list[str] = []

        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b"\x00").decode("latin-1", errors="replace")
            sec_data = sec.get_data()
            sec_ent = _shannon_entropy(sec_data)
            raw_end = int(sec.PointerToRawData) + int(sec.SizeOfRawData)
            if raw_end > max_section_end:
                max_section_end = raw_end
            if sec_ent > HIGH_ENTROPY_THRESHOLD:
                high_entropy_sections.append(sec_name or "<unnamed>")
            if any(p in sec_name.lower() for p in KNOWN_PACKER_SECTIONS):
                packer_sections.append(sec_name)
            if sec.SizeOfRawData == 0 and sec.Misc_VirtualSize > 4096:
                section_anomalies.append(f"{sec_name}: zero raw size with large virtual size")

            sections.append(
                {
                    "name": sec_name,
                    "virtual_size": int(sec.Misc_VirtualSize),
                    "raw_size": int(sec.SizeOfRawData),
                    "entropy": sec_ent,
                }
            )

        # Security directory (Authenticode) sits outside section bounds at the end
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        ]
        sec_offset = int(sec_dir.VirtualAddress or 0)
        sec_size = int(sec_dir.Size or 0)

        signer_subject: str | None = None
        if sec_offset and sec_size and sec_offset + sec_size <= len(raw):
            try:
                cert_blob = raw[sec_offset + 8 : sec_offset + sec_size]
                certs = pkcs7.load_der_pkcs7_certificates(cert_blob)
                if certs:
                    signer_subject = certs[0].subject.rfc4514_string()
            except Exception:
                signer_subject = None

        image_end = max_section_end
        if sec_offset >= max_section_end and sec_size > 0:
            image_end = max(image_end, sec_offset + sec_size)
        overlay_bytes = max(0, len(raw) - image_end) if max_section_end > 0 else 0

        capabilities: dict[str, list[str]] = {}
        imported_dlls: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("latin-1", errors="replace")
                imported_dlls.append(dll_name)
                for imp in entry.imports:
                    if not imp.name:
                        continue
                    fn_name = imp.name.decode("latin-1", errors="replace")
                    fn_lower = fn_name.lower()
                    for cap, api_set in CAPABILITY_API_MAP.items():
                        if fn_lower in api_set:
                            capabilities.setdefault(cap, [])
                            if fn_name not in capabilities[cap]:
                                capabilities[cap].append(fn_name)

        return {
            "is_pe": True,
            "sections": sections,
            "high_entropy_sections": high_entropy_sections,
            "packer_sections": packer_sections,
            "section_anomalies": section_anomalies,
            "overlay_bytes": overlay_bytes,
            "overlay_offset": image_end if overlay_bytes > 0 else None,
            "has_authenticode_dir": bool(sec_offset and sec_size),
            "signer_subject": signer_subject,
            "imported_dlls": imported_dlls[:100],
            "capabilities": capabilities,
        }
    finally:
        pe.close()


def _extract_suspicious_strings(raw: bytes) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    scan_buf = raw[: 16 * 1024 * 1024]  # Bound string regex scanning to 16 MB
    for label, pattern in SUSPICIOUS_STRING_PATTERNS:
        for match in pattern.finditer(scan_buf):
            hits.append(
                {
                    "category": label,
                    "offset": int(match.start()),
                    "length": int(match.end() - match.start()),
                    "snippet": match.group(0).decode("latin-1", errors="replace")[:120],
                }
            )
            if len(hits) >= 25:
                return hits
    return hits


def _is_unsafe_archive_member_path(member_name: str) -> bool:
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    parts = PurePosixPath(normalized).parts
    return ".." in parts


def _inspect_zip_bytes(
    raw: bytes, *, depth: int = 1
) -> dict[str, Any]:
    """Inspect a ZIP archive strictly in-memory with depth, ratio, size, and path bounds."""
    if depth > MAX_ARCHIVE_DEPTH:
        return {
            "blocked": True,
            "reason": f"Archive nesting exceeded max depth {MAX_ARCHIVE_DEPTH}",
            "entries_count": 0,
            "suspicious_entries": [],
        }

    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except zipfile.BadZipFile as exc:
        return {
            "blocked": True,
            "reason": f"Malformed or unreadable archive: {exc}",
            "entries_count": 0,
            "suspicious_entries": [],
        }

    total_uncompressed = 0
    total_compressed = 0
    suspicious_entries: list[str] = []
    entries_count = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            return {
                "blocked": True,
                "reason": f"Archive entry count {len(infos)} exceeds cap {MAX_ARCHIVE_ENTRIES}",
                "entries_count": len(infos),
                "suspicious_entries": [],
            }

        for info in infos:
            entries_count += 1
            if _is_unsafe_archive_member_path(info.filename):
                return {
                    "blocked": True,
                    "reason": f"Unsafe path traversal entry rejected: {info.filename}",
                    "entries_count": entries_count,
                    "suspicious_entries": [info.filename],
                }
            if info.flag_bits & 0x1:
                return {
                    "blocked": True,
                    "reason": f"Encrypted archive entry cannot be inspected: {info.filename}",
                    "entries_count": entries_count,
                    "suspicious_entries": [info.filename],
                }

            total_uncompressed += int(info.file_size)
            total_compressed += max(1, int(info.compress_size))
            if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                return {
                    "blocked": True,
                    "reason": (
                        f"Archive uncompressed size ({total_uncompressed} bytes) exceeds "
                        f"{MAX_ARCHIVE_UNCOMPRESSED_BYTES} byte limit (zip-bomb protection)"
                    ),
                    "entries_count": entries_count,
                    "suspicious_entries": suspicious_entries,
                }
            if (
                info.file_size > 1024 * 1024
                and (info.file_size / max(1, info.compress_size)) > MAX_ARCHIVE_RATIO
            ):
                return {
                    "blocked": True,
                    "reason": (
                        f"Archive entry {info.filename} compression ratio exceeds "
                        f"{MAX_ARCHIVE_RATIO}:1 zip-bomb limit"
                    ),
                    "entries_count": entries_count,
                    "suspicious_entries": [info.filename],
                }

            lower_name = info.filename.lower()
            if Path(lower_name).suffix in EXECUTABLE_EXTENSIONS:
                suspicious_entries.append(info.filename)

            if lower_name.endswith(".zip") and info.file_size <= 10 * 1024 * 1024:
                # Bounded read for nested archive check
                nested_bytes = zf.read(info.filename)
                if len(nested_bytes) > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    return {
                        "blocked": True,
                        "reason": "Nested archive exceeded uncompressed cap",
                        "entries_count": entries_count,
                        "suspicious_entries": suspicious_entries,
                    }
                nested_res = _inspect_zip_bytes(nested_bytes, depth=depth + 1)
                if nested_res.get("blocked"):
                    return nested_res
                suspicious_entries.extend(nested_res.get("suspicious_entries", []))

    return {
        "blocked": False,
        "reason": None,
        "entries_count": entries_count,
        "total_uncompressed_bytes": total_uncompressed,
        "suspicious_entries": suspicious_entries[:50],
    }


def inspect_download_readonly(
    file_path: Path,
    *,
    yara_dir: Path | None = None,
) -> dict[str, Any]:
    """Perform full read-only static inspection for Download Lens inside worker."""
    read_res = safe_read_readonly(
        file_path,
        max_deep_parse_bytes=MAX_DEEP_PARSE_BYTES,
        max_hash_bytes=MAX_HASH_BYTES,
        buffer_bytes=True,
    )
    if not read_res.ok:
        return {"ok": False, "error": read_res.error}

    if read_res.cannot_inspect or read_res.data is None:
        return {
            "ok": True,
            "cannot_inspect": True,
            "cannot_inspect_reason": read_res.cannot_inspect_reason,
            "size_bytes": read_res.size_bytes,
            "sha256": read_res.sha256,
            "md5": read_res.md5,
            "magic_type": _detect_magic(read_res.header),
            "filename": file_path.name,
            "extension": file_path.suffix.lower(),
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    raw = read_res.data
    size_bytes = read_res.size_bytes
    header = read_res.header
    magic_type = _detect_magic(header)
    entropy = _shannon_entropy(read_res.entropy_sample)
    ext_info = _check_double_extension_and_mismatch(file_path.name, magic_type)

    yara_matches: list[dict[str, Any]] = []
    scanner = _get_yara_scanner(yara_dir)
    if scanner is not None:
        for m in scanner.scan_bytes(raw):
            yara_matches.append(
                {
                    "rule": m.rule_identifier,
                    "namespace": m.namespace,
                    "tags": list(m.tags),
                    "meta": m.meta,
                    "offset": m.offset,
                    "length": m.length,
                }
            )

    pe_info: dict[str, Any] = {"is_pe": False}
    if magic_type == "pe_mz":
        pe_info = _inspect_pe_bytes(raw)

    archive_info: dict[str, Any] | None = None
    if magic_type == "zip_or_ooxml" and file_path.suffix.lower() in {".zip"}:
        archive_info = _inspect_zip_bytes(raw, depth=1)

    string_hits = _extract_suspicious_strings(raw)

    lower_name = file_path.name.lower()
    lower_sample = raw[: 2 * 1024 * 1024].lower()
    crack_hits = [
        kw
        for kw in CRACK_KEYWORDS
        if kw in lower_name or kw.encode("ascii") in lower_sample
    ]

    # Packing / high-entropy cannot_inspect check
    has_packer_yara = any("packer" in m.get("tags", []) for m in yara_matches)
    packed_blocked = False
    cannot_inspect_reason: str | None = None

    if archive_info and archive_info.get("blocked"):
        packed_blocked = True
        cannot_inspect_reason = str(archive_info.get("reason"))
    elif pe_info.get("is_pe"):
        has_high_ent = bool(pe_info.get("high_entropy_sections")) or entropy > HIGH_ENTROPY_THRESHOLD
        has_packer_marker = bool(pe_info.get("packer_sections")) or bool(pe_info.get("section_anomalies")) or has_packer_yara
        if has_high_ent and has_packer_marker:
            packed_blocked = True
            cannot_inspect_reason = (
                "High-entropy (>7.2) packed or structurally anomalous executable cannot be reliably inspected"
            )
    elif magic_type == "pe_mz" and pe_info.get("pe_parse_error") and entropy > HIGH_ENTROPY_THRESHOLD:
        packed_blocked = True
        cannot_inspect_reason = f"Malformed high-entropy PE artifact: {pe_info['pe_parse_error']}"

    return {
        "ok": True,
        "cannot_inspect": packed_blocked,
        "cannot_inspect_reason": cannot_inspect_reason,
        "size_bytes": size_bytes,
        "sha256": read_res.sha256,
        "md5": read_res.md5,
        "magic_type": magic_type,
        "entropy": entropy,
        "filename": file_path.name,
        "extension": file_path.suffix.lower(),
        "extension_check": ext_info,
        "yara_matches": yara_matches,
        "pe_info": pe_info,
        "archive_info": archive_info,
        "string_hits": string_hits,
        "crack_hits": crack_hits,
        "file_changed_during_read": read_res.file_changed_during_read,
    }
