"""Four-Verdict Showcase & clean-file benchmark runner for TrustLens."""

from __future__ import annotations

import json
import os
import statistics
import struct
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psutil
from pypdf import PdfWriter

from trustlens.core.schemas import Verdict
from trustlens.engines.inspection.document import DocumentLens
from trustlens.engines.inspection.download import DownloadLens
from trustlens.workers.pool import WorkerPool

SAMPLES_DIR = ROOT / "benchmark" / "samples"
RESULTS_DIR = ROOT / "benchmark" / "results"


def _build_synthetic_pe(section_name: bytes, payload: bytes) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0103)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x010B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 28, 0x00400000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<I", opt, 56, 0x3000)
    struct.pack_into("<I", opt, 60, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 92, 16)
    raw_size = ((len(payload) + 511) // 512) * 512
    padded = payload.ljust(raw_size, b"\x00")
    sec = struct.pack(
        "<8sIIIIIIHHI",
        section_name[:8].ljust(8, b"\x00"),
        max(raw_size, 0x1000),
        0x1000,
        raw_size,
        0x200,
        0,
        0,
        0,
        0,
        0xE0000020,
    )
    headers = (bytes(dos) + pe_sig + coff + bytes(opt) + sec).ljust(0x200, b"\x00")
    return headers + padded


def prepare_showcase_samples() -> dict[str, Path]:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. no_known_threats (plain PDF + clean text)
    clean_pdf = SAMPLES_DIR / "clean_doc.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    with clean_pdf.open("wb") as fh:
        writer.write(fh)

    clean_txt = SAMPLES_DIR / "readme_sample.txt"
    clean_txt.write_text("TrustLens safe synthetic text benchmark sample.\n", encoding="utf-8")

    # 2. unverified (double extension + crack marker)
    unverified_bin = SAMPLES_DIR / "invoice_patcher.pdf.exe"
    unverified_bin.write_bytes(
        _build_synthetic_pe(b".text", b"CRACKED BY BENCHMARK\x00" * 32)
    )

    # 3. cannot_inspect (packed high-entropy PE + encrypted PDF + zip bomb)
    packed_bin = SAMPLES_DIR / "packed_high_entropy.exe"
    packed_bin.write_bytes(
        _build_synthetic_pe(b"UPX0", os.urandom(8192) + b"UPX1")
    )

    bomb_zip = SAMPLES_DIR / "zip_bomb_sample.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (4 * 1024 * 1024))

    enc_pdf = SAMPLES_DIR / "encrypted_doc.pdf"
    ew = PdfWriter()
    ew.add_blank_page(width=200, height=200)
    ew.encrypt("benchmark-pass")
    with enc_pdf.open("wb") as fh:
        ew.write(fh)

    clean_set_dir = SAMPLES_DIR / "clean_set"
    clean_set_dir.mkdir(exist_ok=True)
    for idx in range(20):
        (clean_set_dir / f"clean_note_{idx:02d}.txt").write_text(
            f"Clean synthetic benchmark document #{idx}\n",
            encoding="utf-8",
        )

    return {
        "clean_pdf": clean_pdf,
        "clean_txt": clean_txt,
        "unverified_bin": unverified_bin,
        "packed_bin": packed_bin,
        "bomb_zip": bomb_zip,
        "enc_pdf": enc_pdf,
        "clean_set_dir": clean_set_dir,
    }


def run_benchmark() -> dict:
    paths = prepare_showcase_samples()
    proc = psutil.Process()
    timings_ms: list[float] = []
    showcase_results: list[dict] = []

    with WorkerPool(pool_size=2, timeout_seconds=15.0) as pool:
        dl = DownloadLens(worker_pool=pool)
        doc = DocumentLens(worker_pool=pool)

        cases: list[tuple[str, str, Path, Verdict]] = []
        win_signed = Path(r"C:\Windows\explorer.exe")
        if win_signed.exists():
            cases.append(("verified_source", "download", win_signed, Verdict.VERIFIED_SOURCE))
        cases.extend(
            [
                ("no_known_threats_pdf", "document", paths["clean_pdf"], Verdict.NO_KNOWN_THREATS),
                ("no_known_threats_txt", "download", paths["clean_txt"], Verdict.NO_KNOWN_THREATS),
                ("unverified_double_ext", "download", paths["unverified_bin"], Verdict.UNVERIFIED),
                ("cannot_inspect_packed", "download", paths["packed_bin"], Verdict.CANNOT_INSPECT),
                ("cannot_inspect_zip_bomb", "download", paths["bomb_zip"], Verdict.CANNOT_INSPECT),
                ("cannot_inspect_encrypted_pdf", "document", paths["enc_pdf"], Verdict.CANNOT_INSPECT),
            ]
        )

        for label, lens_kind, sample_path, expected in cases:
            t0 = time.perf_counter()
            res = dl.inspect_file(sample_path) if lens_kind == "download" else doc.inspect_file(sample_path)
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            timings_ms.append(dt_ms)
            showcase_results.append(
                {
                    "case": label,
                    "lens": lens_kind,
                    "target": sample_path.name,
                    "expected_verdict": expected.value,
                    "actual_verdict": res.verdict.value,
                    "matched_expected": res.verdict == expected,
                    "severity": res.severity.value,
                    "elapsed_ms": dt_ms,
                }
            )

        # Clean-set false positive check (20 clean text files)
        false_positives = 0
        clean_times_ms: list[float] = []
        for clean_file in sorted(paths["clean_set_dir"].glob("*.txt")):
            t0 = time.perf_counter()
            res = dl.inspect_file(clean_file)
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            clean_times_ms.append(dt_ms)
            timings_ms.append(dt_ms)
            if res.verdict == Verdict.UNVERIFIED:
                false_positives += 1

    rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    median_ms = round(statistics.median(timings_ms), 2)
    clean_median_ms = round(statistics.median(clean_times_ms), 2)

    report = {
        "showcase": showcase_results,
        "clean_set_count": len(clean_times_ms),
        "false_positives": false_positives,
        "overall_median_ms": median_ms,
        "clean_set_median_ms": clean_median_ms,
        "main_process_rss_mb": rss_mb,
    }

    (RESULTS_DIR / "latest_benchmark.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    md_lines = [
        "# TrustLens Benchmark Results",
        "",
        f"- **Overall median scan time:** {median_ms} ms",
        f"- **Clean-set (20 files) median scan time:** {clean_median_ms} ms",
        f"- **Clean-set false positives:** {false_positives} / {len(clean_times_ms)}",
        f"- **Main process RSS memory:** {rss_mb} MB",
        "",
        "## Four-Verdict Showcase",
        "",
        "| Case | Lens | Expected | Actual | Severity | Time (ms) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in showcase_results:
        md_lines.append(
            f"| {row['case']} | {row['lens']} | `{row['expected_verdict']}` | `{row['actual_verdict']}` | {row['severity']} | {row['elapsed_ms']} |"
        )
    (RESULTS_DIR / "latest_benchmark.md").write_text(
        "\n".join(md_lines) + "\n", encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    out = run_benchmark()
    print(json.dumps(out, indent=2))
