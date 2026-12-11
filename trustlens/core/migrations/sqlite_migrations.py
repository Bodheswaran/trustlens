"""Versioned SQLite migrations for TrustLens storage."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="initial_v1_v3_core_tables",
        sql="""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS assessments (
            id TEXT PRIMARY KEY,
            schema_version TEXT NOT NULL,
            scope TEXT NOT NULL,
            target TEXT NOT NULL,
            verdict TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            modified_score INTEGER NOT NULL,
            malicious_score INTEGER NOT NULL,
            ruleset_version TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_assessments_completed
            ON assessments (completed_at DESC);

        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            asset_type TEXT NOT NULL,
            name TEXT NOT NULL,
            path TEXT,
            sha256 TEXT,
            platform TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_assets_assessment
            ON assets (assessment_id);
        CREATE INDEX IF NOT EXISTS idx_assets_sha256
            ON assets (sha256);

        CREATE TABLE IF NOT EXISTS observations (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            asset_id TEXT,
            collector_id TEXT NOT NULL,
            observation_type TEXT NOT NULL,
            collection_status TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_observations_assessment
            ON observations (assessment_id);

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            asset_id TEXT,
            rule_id TEXT NOT NULL,
            lens TEXT NOT NULL,
            severity TEXT NOT NULL,
            modified_score INTEGER NOT NULL,
            malicious_score INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_findings_assessment
            ON findings (assessment_id);

        CREATE TABLE IF NOT EXISTS relationships (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            source_asset_id TEXT NOT NULL,
            target_asset_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            epistemic_label TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_relationships_assessment
            ON relationships (assessment_id);

        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        """,
    ),
)


def apply_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply pending migrations inside transactions and return applied version numbers."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    existing = {
        row[0]
        for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    applied: list[int] = []
    for migration in MIGRATIONS:
        if migration.version in existing:
            continue
        with conn:
            conn.executescript(migration.sql)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, datetime('now'))",
                (migration.version, migration.name),
            )
        applied.append(migration.version)
    return applied
