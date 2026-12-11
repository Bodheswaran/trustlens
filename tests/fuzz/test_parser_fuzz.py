"""Hypothesis fuzz tests targeting PE, OLE/OOXML, PDF, archive, and SBOM worker parsers."""

from __future__ import annotations

import hashlib
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from trustlens.engines.inspection.document_worker import inspect_document_readonly
from trustlens.engines.inspection.download_worker import inspect_download_readonly
from trustlens.engines.sbom.sbom_worker import inspect_sbom_readonly
from trustlens.workers.pool import WorkerPool


@settings(max_examples=25, deadline=None)
@given(payload=st.binary(min_size=0, max_size=4096))
def test_fuzz_pe_and_download_parser_never_crashes_or_mutates(tmp_path_factory, payload: bytes):
    d = tmp_path_factory.mktemp("fuzz_pe")
    target = d / "fuzzed.exe"
    raw = b"MZ" + payload
    target.write_bytes(raw)
    before = hashlib.sha256(raw).hexdigest()

    res = inspect_download_readonly(target)
    assert res["ok"] is True
    assert hashlib.sha256(target.read_bytes()).hexdigest() == before


@settings(max_examples=25, deadline=None)
@given(payload=st.binary(min_size=0, max_size=4096))
def test_fuzz_zip_archive_parser_never_crashes(tmp_path_factory, payload: bytes):
    d = tmp_path_factory.mktemp("fuzz_zip")
    target = d / "fuzzed.zip"
    target.write_bytes(b"PK\x03\x04" + payload)

    res = inspect_download_readonly(target)
    assert res["ok"] is True


@settings(max_examples=25, deadline=None)
@given(payload=st.binary(min_size=0, max_size=4096))
def test_fuzz_pdf_and_ooxml_document_parsers(tmp_path_factory, payload: bytes):
    d = tmp_path_factory.mktemp("fuzz_doc")
    pdf_file = d / "fuzzed.pdf"
    pdf_file.write_bytes(b"%PDF-1.7\n" + payload)
    res_pdf = inspect_document_readonly(pdf_file)
    assert res_pdf["ok"] is True

    docx_file = d / "fuzzed.docx"
    docx_file.write_bytes(b"PK\x03\x04" + payload)
    res_docx = inspect_document_readonly(docx_file)
    assert res_docx["ok"] is True


@settings(max_examples=25, deadline=None)
@given(text=st.text(min_size=0, max_size=4096))
def test_fuzz_sbom_parser_never_crashes(tmp_path_factory, text: str):
    d = tmp_path_factory.mktemp("fuzz_sbom")
    sbom_file = d / "fuzzed.sbom.json"
    sbom_file.write_text(text, encoding="utf-8", errors="replace")

    res = inspect_sbom_readonly(sbom_file)
    assert res["ok"] is True


def test_fuzz_samples_roundtrip_inside_isolated_worker_pool(tmp_path: Path):
    f_exe = tmp_path / "fuzz_pool.exe"
    f_exe.write_bytes(b"MZ\x90\x00" + b"\xff" * 256)
    f_pdf = tmp_path / "fuzz_pool.pdf"
    f_pdf.write_bytes(b"%PDF-1.4\nGARBAGE")
    f_sbom = tmp_path / "fuzz_pool.json"
    f_sbom.write_text('{"bomFormat":"CycloneDX","components":"invalid"}', encoding="utf-8")

    with WorkerPool(pool_size=2, timeout_seconds=10.0) as pool:
        r1 = pool.execute("inspect_download", {"path": str(f_exe)})
        r2 = pool.execute("inspect_document", {"path": str(f_pdf)})
        r3 = pool.execute("inspect_sbom", {"path": str(f_sbom)})
        assert r1["ok"] is True
        assert r2["ok"] is True and r2["cannot_inspect"] is True
        assert r3["ok"] is True and r3["cannot_inspect"] is True
