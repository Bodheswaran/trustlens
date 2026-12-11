"""SQLite WAL known-good SHA-256 catalog for fast folder and download triage."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CatalogEntry:
    sha256: str
    filename: str
    publisher: str
    source: str
    notes: str = ""


class KnownGoodCatalog:
    """Indexed SHA-256 known-good catalog stored in SQLite WAL mode."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA synchronous = NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS known_good (
                sha256 TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                publisher TEXT NOT NULL,
                source TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                added_at TEXT NOT NULL DEFAULT (datetime('now'))
            )
            """
        )

    def upsert(self, entry: CatalogEntry) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO known_good (sha256, filename, publisher, source, notes)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    entry.sha256.lower(),
                    entry.filename,
                    entry.publisher,
                    entry.source,
                    entry.notes,
                ),
            )

    def upsert_many(self, entries: list[CatalogEntry]) -> int:
        with self._conn:
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO known_good (sha256, filename, publisher, source, notes)
                VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (e.sha256.lower(), e.filename, e.publisher, e.source, e.notes)
                    for e in entries
                ],
            )
        return len(entries)

    def lookup(self, sha256: str) -> CatalogEntry | None:
        row = self._conn.execute(
            "SELECT sha256, filename, publisher, source, notes FROM known_good WHERE sha256 = ?",
            (sha256.lower(),),
        ).fetchone()
        if not row:
            return None
        return CatalogEntry(
            sha256=row["sha256"],
            filename=row["filename"],
            publisher=row["publisher"],
            source=row["source"],
            notes=row["notes"],
        )

    def count(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM known_good").fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> KnownGoodCatalog:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
