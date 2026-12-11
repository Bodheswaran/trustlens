"""Populate data/catalog/known_good.sqlite from clean local OS binaries (read-only)."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from trustlens.storage.catalog import CatalogEntry, KnownGoodCatalog


def _hash_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def build_baseline_catalog(
    *,
    source_dirs: list[Path],
    output_db: Path,
    extensions: tuple[str, ...] = (".exe", ".dll", ".sys"),
    max_files: int = 500,
    publisher: str = "Local OS Baseline",
) -> int:
    """Hash clean binaries in source_dirs and store them into known_good.sqlite."""
    entries: list[CatalogEntry] = []
    ext_set = {e.lower() for e in extensions}

    for src_dir in source_dirs:
        if not src_dir.exists() or not src_dir.is_dir():
            continue
        for candidate in sorted(src_dir.iterdir()):
            if len(entries) >= max_files:
                break
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if candidate.suffix.lower() not in ext_set:
                continue
            try:
                sha = _hash_file_sha256(candidate)
            except OSError:
                continue
            entries.append(
                CatalogEntry(
                    sha256=sha,
                    filename=candidate.name,
                    publisher=publisher,
                    source=str(src_dir),
                )
            )
        if len(entries) >= max_files:
            break

    with KnownGoodCatalog(output_db) as cat:
        return cat.upsert_many(entries)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build offline TrustLens known_good.sqlite baseline catalog."
    )
    parser.add_argument(
        "--source",
        action="append",
        default=[],
        help="Directory to index (defaults to C:\\Windows\\System32)",
    )
    parser.add_argument(
        "--output",
        default="data/catalog/known_good.sqlite",
        help="Output SQLite catalog path",
    )
    parser.add_argument("--max-files", type=int, default=300)
    args = parser.parse_args()

    sources = [Path(s) for s in args.source] if args.source else [Path(r"C:\Windows\System32")]
    count = build_baseline_catalog(
        source_dirs=sources,
        output_db=Path(args.output),
        max_files=args.max_files,
    )
    print(f"Indexed {count} baseline file(s) into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
