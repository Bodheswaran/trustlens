"""Integration tests for Milestone 2 Download Lens (DL-001..DL-011) and Gates G1-G6."""

from __future__ import annotations

import hashlib
import io
import os
import struct
import zipfile
from pathlib import Path

import pytest

from trustlens.core.schemas import GateId, GateStatus, Severity, Verdict
from trustlens.engines.inspection.download import DownloadLens
from trustlens.platform.base import NOT_AVAILABLE_MSG, get_platform_adapter
from trustlens.storage.catalog import CatalogEntry, KnownGoodCatalog
from trustlens.workers.pool import WorkerPool


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_synthetic_pe(
    *,
    section_name: bytes = b"UPX0\x00\x00\x00\x00",
    section_payload: bytes | None = None,
) -> bytes:
    """Construct a minimal valid 32-bit PE header + 1 section for safe testing."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)  # e_lfanew = 0x80

    pe_sig = b"PE\x00\x00"
    # IMAGE_FILE_HEADER (20 bytes): Machine=0x14c (x86), NumberOfSections=1, SizeOfOptionalHeader=0xE0
    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0103)

    # Minimal Optional Header (224 bytes, Magic=0x10B PE32)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<I", opt, 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)  # FileAlignment
    struct.pack_into("<I", opt, 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)  # Subsystem=CUI
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes

    payload = section_payload or (b"\x90" * 512)
    raw_size = ((len(payload) + 511) // 512) * 512
    padded_payload = payload.ljust(raw_size, b"\x00")

    # Section header (40 bytes)
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        section_name[:8].ljust(8, b"\x00"),
        max(raw_size, 0x1000),  # VirtualSize
        0x1000,  # VirtualAddress
        raw_size,  # SizeOfRawData
        0x200,  # PointerToRawData
        0,
        0,
        0,
        0,
        0xE0000020,
    )

    headers = bytes(dos) + pe_sig + coff + bytes(opt) + sec_hdr
    headers = headers.ljust(0x200, b"\x00")
    return headers + padded_payload


def test_eicar_test_file_triggers_critical_unverified(tmp_path: Path):
    # Construct EICAR in memory so host AV does not quarantine the test source file.
    part_a = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    part_b = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    eicar_bytes = part_a + part_b

    # 1. Verify the shipped baseline.yar EICAR_Test_File rule matches EICAR bytes deterministically.
    from trustlens.engines.inspection.yara_engine import CompiledYaraScanner

    scanner = CompiledYaraScanner.from_directory(Path("data/yara"))
    yara_hits = scanner.scan_bytes(eicar_bytes)
    assert any(h.rule_identifier == "EICAR_Test_File" for h in yara_hits)

    # 2. Verify end-to-end DownloadLens worker -> YARA malware_family -> unverified (critical).
    # If host Defender blocks raw EICAR on disk, use a synthetic malware_family YARA rule on disk.
    sample = tmp_path / "eicar_or_synthetic.bin"
    yara_dir = Path("data/yara")
    try:
        sample.write_bytes(eicar_bytes)
        before = _sha256(sample)
    except OSError:
        custom_yara = tmp_path / "yara"
        custom_yara.mkdir()
        (custom_yara / "synthetic.yar").write_text(
            """
rule Synthetic_Malware_Test : malware_family
{
    meta:
        rule_id = "DL-008"
        severity = "critical"
        malware_family = "true"
        description = "Harmless synthetic malware-family test marker"
    strings:
        $m = "TRUSTLENS_SYNTHETIC_MALWARE_TEST_MARKER" ascii
    condition:
        $m
}
""",
            encoding="utf-8",
        )
        sample.write_bytes(b"HEADER-" + b"TRUSTLENS_SYNTHETIC_MALWARE_TEST_MARKER")
        before = _sha256(sample)
        yara_dir = custom_yara

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        lens = DownloadLens(worker_pool=pool, yara_dir=yara_dir)
        assessment = lens.inspect_file(sample)

    assert _sha256(sample) == before
    assert assessment.verdict == Verdict.UNVERIFIED
    assert assessment.severity == Severity.CRITICAL
    assert any(f.rule_id == "DL-008" for f in assessment.findings)
    g6 = next(g for g in assessment.gate_results if g.gate_id == GateId.G6)
    assert g6.status == GateStatus.FAILED


@pytest.mark.skipif(
    not Path(r"C:\Windows\explorer.exe").exists(),
    reason="Requires Windows signed binary C:\\Windows\\explorer.exe",
)
def test_signed_windows_binary_verified_and_tampered_copy_fails_g2(tmp_path: Path):
    signed_bin = Path(r"C:\Windows\explorer.exe")
    before_orig = _sha256(signed_bin)

    # Create a tampered copy with 1 byte flipped inside the signed file
    tampered = tmp_path / "explorer_tampered.exe"
    data = bytearray(signed_bin.read_bytes())
    # Flip a byte in the middle of the binary (within code/data, keeping MZ/PE header valid)
    flip_idx = min(len(data) - 1024, 4096)
    data[flip_idx] ^= 0xFF
    tampered.write_bytes(bytes(data))
    before_tampered = _sha256(tampered)

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        lens = DownloadLens(worker_pool=pool)
        ok_res = lens.inspect_file(signed_bin)
        bad_res = lens.inspect_file(tampered)

    assert _sha256(signed_bin) == before_orig
    assert _sha256(tampered) == before_tampered

    assert ok_res.verdict == Verdict.VERIFIED_SOURCE
    assert all(g.status == GateStatus.PASSED for g in ok_res.gate_results)

    assert bad_res.verdict == Verdict.UNVERIFIED
    assert bad_res.modified_score > 0
    g2 = next(g for g in bad_res.gate_results if g.gate_id == GateId.G2)
    assert g2.status == GateStatus.FAILED
    assert any(f.rule_id == "DL-002" for f in bad_res.findings)


def test_packed_high_entropy_pe_returns_cannot_inspect(tmp_path: Path):
    # High entropy (>7.2) + UPX packer marker
    high_entropy_bytes = os.urandom(8192)
    packed_pe = _build_synthetic_pe(
        section_name=b"UPX0",
        section_payload=high_entropy_bytes + b"UPX1",
    )
    sample = tmp_path / "packed_sample.exe"
    sample.write_bytes(packed_pe)

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        lens = DownloadLens(worker_pool=pool)
        assessment = lens.inspect_file(sample)

    assert assessment.verdict == Verdict.CANNOT_INSPECT
    g4 = next(g for g in assessment.gate_results if g.gate_id == GateId.G4)
    assert g4.status == GateStatus.FAILED


def test_double_extension_and_crack_indicators(tmp_path: Path):
    sample = tmp_path / "invoice_keygen.pdf.exe"
    sample.write_bytes(_build_synthetic_pe(section_name=b".text", section_payload=b"CRACKED BY TEST\x00" * 32))

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        lens = DownloadLens(worker_pool=pool)
        assessment = lens.inspect_file(sample)

    assert assessment.verdict == Verdict.UNVERIFIED
    rule_ids = {f.rule_id for f in assessment.findings}
    assert "DL-003" in rule_ids
    assert "DL-010" in rule_ids
    assert assessment.modified_score > 0
    g1 = next(g for g in assessment.gate_results if g.gate_id == GateId.G1)
    assert g1.status == GateStatus.FAILED


def test_synthetic_zip_bomb_and_path_traversal_blocked_safely(tmp_path: Path):
    # 1. Zip bomb: 6 MB of zeros compresses > 100:1
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (6 * 1024 * 1024))

    # 2. Path traversal zip
    trav_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(trav_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../outside.txt", b"escape attempt")

    # 3. Depth-4 nested zip (exceeds max depth 3)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.txt", b"hello")
    nested_bytes = buf.getvalue()
    for level in range(3):
        next_buf = io.BytesIO()
        with zipfile.ZipFile(next_buf, "w") as zf:
            zf.writestr(f"layer{level}.zip", nested_bytes)
        nested_bytes = next_buf.getvalue()
    deep_zip = tmp_path / "deep.zip"
    deep_zip.write_bytes(nested_bytes)

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        lens = DownloadLens(worker_pool=pool)
        bomb_res = lens.inspect_file(bomb_zip)
        trav_res = lens.inspect_file(trav_zip)
        deep_res = lens.inspect_file(deep_zip)

    for res in (bomb_res, trav_res, deep_res):
        assert res.verdict == Verdict.CANNOT_INSPECT
        assert any(f.rule_id == "DL-009" for f in res.findings)


def test_known_good_catalog_and_motw_and_linux_stub(tmp_path: Path):
    sample = tmp_path / "tool.bin"
    sample.write_bytes(b"Plain deterministic utility payload")
    sha = _sha256(sample)

    cat_path = tmp_path / "known_good.sqlite"
    with KnownGoodCatalog(cat_path) as cat:
        cat.upsert(
            CatalogEntry(
                sha256=sha,
                filename="tool.bin",
                publisher="Internal Baseline",
                source="unit_test",
            )
        )

    # Linux stub explicitly reports "not available on this platform"
    linux_adapter = get_platform_adapter("linux")
    assert linux_adapter.read_motw_zone(sample).message == NOT_AVAILABLE_MSG
    assert (
        linux_adapter.verify_authenticode_batch([sample])[str(sample)].message
        == NOT_AVAILABLE_MSG
    )

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        lens = DownloadLens(
            worker_pool=pool,
            catalog_path=cat_path,
            platform_adapter=linux_adapter,
        )
        res = lens.inspect_file(sample)

    assert any(f.rule_id == "DL-001" for f in res.findings)
    assert res.verdict == Verdict.NO_KNOWN_THREATS
