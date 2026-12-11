"""Isolated worker-side Document Lens parser (DOC-001..DOC-008).

Uses oletools and pypdf strictly inside the worker subprocess on read-only bytes.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from pathlib import Path
from typing import Any

from oletools.olevba import VBA_Parser
from pypdf import PdfReader

from trustlens.workers.safe_io import safe_read_readonly

MAX_DOC_PARSE_BYTES = 200 * 1024 * 1024  # 200 MB
MAX_XML_UNCOMPRESSED_BYTES = 25 * 1024 * 1024  # 25 MB per XML/OOXML scan

AUTO_EXEC_KEYWORDS = {
    "autoopen",
    "auto_open",
    "autoclose",
    "auto_close",
    "autoexec",
    "document_open",
    "documentopen",
    "workbook_open",
    "workbookopen",
}

SUSPICIOUS_MACRO_KEYWORDS = (
    "shell",
    "wscript.shell",
    "createobject",
    "powershell",
    "urldownloadtofile",
    "msxml2.xmlhttp",
    "winhttp.winhttprequest",
    "cmd.exe",
    "environ",
)

PDF_ACTIVE_KEYWORDS = (
    b"/JavaScript",
    b"/JS",
    b"/OpenAction",
    b"/Launch",
    b"/EmbeddedFile",
    b"/URI",
)

DDE_PATTERN = re.compile(rb"(?i)(?:DDEAUTO|DDE\s+[^\x00]{1,40}|=cmd\|)")
EXTERNAL_REL_PATTERN = re.compile(
    rb"""TargetMode\s*=\s*["']External["'][^>]*Target\s*=\s*["']([^"']+)["']|Target\s*=\s*["']([^"']+)["'][^>]*TargetMode\s*=\s*["']External["']""",
    re.IGNORECASE,
)


def _inspect_pdf_bytes(raw: bytes) -> dict[str, Any]:
    """Scan PDF structure with pypdf + raw keyword scanner."""
    try:
        reader = PdfReader(io.BytesIO(raw), strict=False)
    except Exception as exc:
        return {
            "doc_type": "pdf",
            "cannot_inspect": True,
            "cannot_inspect_reason": f"Malformed or unreadable PDF: {exc}",
        }

    if reader.is_encrypted:
        return {
            "doc_type": "pdf",
            "cannot_inspect": True,
            "cannot_inspect_reason": "PDF is encrypted / password-protected and cannot be inspected",
            "is_encrypted": True,
        }

    try:
        page_count = len(reader.pages)
    except Exception as exc:
        return {
            "doc_type": "pdf",
            "cannot_inspect": True,
            "cannot_inspect_reason": f"PDF page tree failed to parse: {exc}",
        }

    keyword_hits: list[dict[str, Any]] = []
    for kw in PDF_ACTIVE_KEYWORDS:
        idx = raw.find(kw)
        if idx != -1:
            keyword_hits.append(
                {
                    "keyword": kw.decode("ascii"),
                    "offset": int(idx),
                    "length": len(kw),
                }
            )

    return {
        "doc_type": "pdf",
        "cannot_inspect": False,
        "page_count": page_count,
        "pdf_keywords": keyword_hits,
    }


def _inspect_office_bytes(raw: bytes, filename: str) -> dict[str, Any]:
    """Scan OLE2 or OOXML documents via oletools + bounded OOXML XML/rels checks."""
    has_macros = False
    auto_exec_hits: list[str] = []
    suspicious_macro_hits: list[str] = []
    remote_templates: list[str] = []
    embedded_objects: list[str] = []
    dde_hits: list[str] = []

    # 1. VBA/XLM macro inspection via oletools
    vba_parser = None
    try:
        vba_parser = VBA_Parser(filename=filename, data=raw)
        if vba_parser.detect_vba_macros():
            has_macros = True
            for _subfile, _stream_path, _vba_fn, vba_code in vba_parser.extract_macros():
                code_lower = (vba_code or "").lower()
                for kw in AUTO_EXEC_KEYWORDS:
                    if kw in code_lower and kw not in auto_exec_hits:
                        auto_exec_hits.append(kw)
                for kw in SUSPICIOUS_MACRO_KEYWORDS:
                    if kw in code_lower and kw not in suspicious_macro_hits:
                        suspicious_macro_hits.append(kw)
            for kw_type, keyword, _desc in vba_parser.analyze_macros() or []:
                kw_l = str(keyword).lower()
                if "autoexec" in str(kw_type).lower() and kw_l not in auto_exec_hits:
                    auto_exec_hits.append(kw_l)
                elif "suspicious" in str(kw_type).lower() and kw_l not in suspicious_macro_hits:
                    suspicious_macro_hits.append(kw_l)
    except Exception as exc:
        # Check for encrypted OLE2 / malformed container
        msg = str(exc).lower()
        if "encrypt" in msg or "password" in msg:
            return {
                "doc_type": "office",
                "cannot_inspect": True,
                "cannot_inspect_reason": f"Encrypted Office document cannot be inspected: {exc}",
            }
    finally:
        if vba_parser is not None:
            try:
                vba_parser.close()
            except Exception:
                pass

    # 2. If OOXML (ZIP container), check .rels external targets, embeddings, DDE, encryption
    if raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                total_read = 0
                for info in zf.infolist():
                    lower_name = info.filename.lower()
                    if ".." in lower_name or lower_name.startswith("/"):
                        return {
                            "doc_type": "ooxml",
                            "cannot_inspect": True,
                            "cannot_inspect_reason": f"Unsafe OOXML entry path: {info.filename}",
                        }
                    if lower_name in {"encryptedpackage", "encryptioninfo"}:
                        return {
                            "doc_type": "ooxml",
                            "cannot_inspect": True,
                            "cannot_inspect_reason": "Encrypted OOXML package cannot be inspected",
                        }
                    if "embeddings/" in lower_name or "oleobject" in lower_name:
                        embedded_objects.append(info.filename)
                    if lower_name.endswith(".rels") or lower_name.endswith(".xml"):
                        if info.file_size > MAX_XML_UNCOMPRESSED_BYTES:
                            continue
                        total_read += info.file_size
                        if total_read > MAX_XML_UNCOMPRESSED_BYTES:
                            break
                        xml_bytes = zf.read(info.filename)
                        if lower_name.endswith(".rels"):
                            for m in EXTERNAL_REL_PATTERN.finditer(xml_bytes):
                                target = (m.group(1) or m.group(2) or b"").decode(
                                    "utf-8", errors="replace"
                                )
                                if target and target not in remote_templates:
                                    remote_templates.append(target)
                        for dm in DDE_PATTERN.finditer(xml_bytes):
                            snippet = dm.group(0).decode("utf-8", errors="replace")[:80]
                            if snippet not in dde_hits:
                                dde_hits.append(snippet)
        except zipfile.BadZipFile as exc:
            return {
                "doc_type": "ooxml",
                "cannot_inspect": True,
                "cannot_inspect_reason": f"Malformed OOXML archive: {exc}",
            }
    elif raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        # Basic OLE2 check for EncryptedPackage / DDE / ObjectPool markers
        if b"EncryptedPackage" in raw or b"EncryptionInfo" in raw:
            return {
                "doc_type": "ole2",
                "cannot_inspect": True,
                "cannot_inspect_reason": "Encrypted OLE2 document cannot be inspected",
            }
        if b"ObjectPool" in raw or b"\x01Ole10Native" in raw:
            embedded_objects.append("OLE2:ObjectPool")
        for dm in DDE_PATTERN.finditer(raw[: 8 * 1024 * 1024]):
            snippet = dm.group(0).decode("latin-1", errors="replace")[:80]
            if snippet not in dde_hits:
                dde_hits.append(snippet)

    return {
        "doc_type": "office",
        "cannot_inspect": False,
        "has_macros": has_macros,
        "auto_exec_hits": auto_exec_hits,
        "suspicious_macro_hits": suspicious_macro_hits,
        "remote_templates": remote_templates,
        "embedded_objects": embedded_objects,
        "dde_hits": dde_hits,
    }


def inspect_document_readonly(file_path: Path) -> dict[str, Any]:
    """Inspect a PDF or Office document strictly read-only inside worker."""
    read_res = safe_read_readonly(
        file_path,
        max_deep_parse_bytes=MAX_DOC_PARSE_BYTES,
        max_hash_bytes=MAX_DOC_PARSE_BYTES,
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
            "file_changed_during_read": read_res.file_changed_during_read,
        }

    raw = read_res.data
    size_bytes = read_res.size_bytes
    sha256 = read_res.sha256
    md5 = read_res.md5
    suffix = file_path.suffix.lower()

    if raw.startswith(b"%PDF-") or suffix == ".pdf":
        parsed = _inspect_pdf_bytes(raw)
    elif (
        raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
        or raw.startswith(b"PK\x03\x04")
        or suffix in {".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pptm", ".rtf"}
    ):
        parsed = _inspect_office_bytes(raw, file_path.name)
    else:
        parsed = {
            "doc_type": "unknown",
            "cannot_inspect": True,
            "cannot_inspect_reason": f"Unsupported or unrecognized document header ({suffix or 'no extension'})",
        }

    return {
        "ok": True,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "md5": md5,
        "filename": file_path.name,
        "extension": suffix,
        "file_changed_during_read": read_res.file_changed_during_read,
        **parsed,
    }
