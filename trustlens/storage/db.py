"""SQLite WAL storage for immutable Assessments, separate Observations/Findings, Cases, and Settings."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator
from uuid import UUID

from trustlens.core.migrations.sqlite_migrations import apply_migrations
from trustlens.core.schemas import Assessment, Case, Finding, Observation


class TrustLensDB:
    """Thread-safe SQLite WAL repository."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._configure()
            apply_migrations(self._conn)

    def _configure(self) -> None:
        self._conn.execute("PRAGMA busy_timeout = 30000;")
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.execute("PRAGMA synchronous = NORMAL;")

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def journal_mode(self) -> str:
        row = self._conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row else ""

    def schema_versions(self) -> list[int]:
        rows = self._conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
        return [int(r[0]) for r in rows]

    def save_assessment(self, assessment: Assessment) -> None:
        """Persist an immutable Assessment and its normalized child records."""
        payload_json = assessment.model_dump_json()
        with self._transaction():
            self._conn.execute(
                """
                INSERT INTO assessments (
                    id, schema_version, scope, target, verdict, severity, confidence,
                    modified_score, malicious_score, ruleset_version, started_at,
                    completed_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(assessment.id),
                    assessment.schema_version,
                    assessment.scope,
                    assessment.target,
                    assessment.verdict.value,
                    assessment.severity.value,
                    assessment.confidence.value,
                    assessment.modified_score,
                    assessment.malicious_score,
                    assessment.ruleset_version,
                    assessment.started_at.isoformat(),
                    assessment.completed_at.isoformat(),
                    payload_json,
                ),
            )
            for asset in assessment.assets:
                self._conn.execute(
                    """
                    INSERT INTO assets (
                        id, assessment_id, asset_type, name, path, sha256, platform, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(asset.id),
                        str(assessment.id),
                        asset.asset_type.value,
                        asset.name,
                        asset.path,
                        asset.hashes.sha256,
                        asset.platform,
                        asset.model_dump_json(),
                    ),
                )
            for obs in assessment.observations:
                self._conn.execute(
                    """
                    INSERT INTO observations (
                        id, assessment_id, asset_id, collector_id, observation_type,
                        collection_status, timestamp, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(obs.id),
                        str(assessment.id),
                        str(obs.asset_id) if obs.asset_id else None,
                        obs.collector_id,
                        obs.observation_type,
                        obs.collection_status.value,
                        obs.timestamp.isoformat(),
                        obs.model_dump_json(),
                    ),
                )
            for finding in assessment.findings:
                self._conn.execute(
                    """
                    INSERT INTO findings (
                        id, assessment_id, asset_id, rule_id, lens, severity,
                        modified_score, malicious_score, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(finding.id),
                        str(assessment.id),
                        str(finding.asset_id) if finding.asset_id else None,
                        finding.rule_id,
                        finding.lens,
                        finding.severity.value,
                        finding.modified_score,
                        finding.malicious_score,
                        finding.model_dump_json(),
                    ),
                )
            for rel in assessment.relationships:
                self._conn.execute(
                    """
                    INSERT INTO relationships (
                        id, assessment_id, source_asset_id, target_asset_id,
                        relationship_type, epistemic_label, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(rel.id),
                        str(assessment.id),
                        str(rel.source_asset_id),
                        str(rel.target_asset_id),
                        rel.relationship_type,
                        rel.epistemic_label.value,
                        rel.model_dump_json(),
                    ),
                )

    def get_assessment(self, assessment_id: UUID | str) -> Assessment | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM assessments WHERE id = ?",
                (str(assessment_id),),
            ).fetchone()
        if not row:
            return None
        return Assessment.model_validate_json(row["payload_json"])

    def list_assessments(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, scope, target, verdict, severity, confidence,
                       modified_score, malicious_score, ruleset_version,
                       started_at, completed_at
                FROM assessments
                ORDER BY completed_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_observations(self, assessment_id: UUID | str) -> list[Observation]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM observations WHERE assessment_id = ?",
                (str(assessment_id),),
            ).fetchall()
        return [Observation.model_validate_json(r["payload_json"]) for r in rows]

    def list_findings(self, assessment_id: UUID | str) -> list[Finding]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM findings WHERE assessment_id = ?",
                (str(assessment_id),),
            ).fetchall()
        return [Finding.model_validate_json(r["payload_json"]) for r in rows]

    def delete_assessment(self, assessment_id: UUID | str) -> bool:
        with self._transaction():
            cur = self._conn.execute(
                "DELETE FROM assessments WHERE id = ?",
                (str(assessment_id),),
            )
            return cur.rowcount > 0

    def delete_history(self) -> int:
        """Delete all stored assessments (and cascading observations/findings/assets/relationships)."""
        with self._transaction():
            cur = self._conn.execute("DELETE FROM assessments")
            return cur.rowcount

    def save_case(self, case: Case) -> None:
        with self._transaction():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO cases (id, title, created_at, updated_at, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(case.id),
                    case.title,
                    case.created_at.isoformat(),
                    case.updated_at.isoformat(),
                    case.model_dump_json(),
                ),
            )

    def get_case(self, case_id: UUID | str) -> Case | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM cases WHERE id = ?",
                (str(case_id),),
            ).fetchone()
        if not row:
            return None
        return Case.model_validate_json(row["payload_json"])

    def list_cases(self) -> list[Case]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM cases ORDER BY updated_at DESC"
            ).fetchall()
        return [Case.model_validate_json(r["payload_json"]) for r in rows]

    def set_setting(self, key: str, value: Any) -> None:
        with self._transaction():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO settings (key, value_json, updated_at)
                VALUES (?, ?, datetime('now'))
                """,
                (key, json.dumps(value)),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM settings WHERE key = ?",
                (key,),
            ).fetchone()
        if not row:
            return default
        return json.loads(row["value_json"])

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> TrustLensDB:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
