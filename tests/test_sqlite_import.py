from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from vre.config import settings
from vre.migrate_sqlite import import_sqlite_database
from vre.core.models import ResearchReport
from vre.storage import save_report


def _create_legacy_database(path: Path) -> None:
    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            CREATE TABLE projects (
                project_id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT,
                status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE engagements (
                engagement_id TEXT PRIMARY KEY, project_id TEXT NOT NULL,
                name TEXT NOT NULL, objective TEXT NOT NULL, status TEXT NOT NULL,
                assessment_profile TEXT NOT NULL, operating_mode TEXT NOT NULL,
                scope_json TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
                parser TEXT NOT NULL, service_count INTEGER NOT NULL,
                finding_count INTEGER NOT NULL, vulnerability_count INTEGER NOT NULL,
                report_json TEXT NOT NULL, engagement_id TEXT
            );
            CREATE TABLE recommendation_statuses (
                recommendation_id TEXT PRIMARY KEY, status TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE engagement_recommendation_statuses (
                engagement_id TEXT NOT NULL, recommendation_id TEXT NOT NULL,
                status TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY (engagement_id, recommendation_id)
            );
            CREATE TABLE engagement_recommendations (
                engagement_id TEXT NOT NULL, recommendation_id TEXT NOT NULL,
                recommendation_json TEXT NOT NULL, status TEXT NOT NULL,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                occurrence_count INTEGER NOT NULL, last_report_id INTEGER NOT NULL,
                PRIMARY KEY (engagement_id, recommendation_id)
            );
            """
        )
        timestamp = "2026-12-04T00:00:00+00:00"
        connection.execute(
            "INSERT INTO projects VALUES (?, ?, ?, ?, ?, ?)",
            ("project-legacy-000000000000000001", "Legacy", None, "active", timestamp, timestamp),
        )
        connection.execute(
            "INSERT INTO engagements VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "engagement-legacy-000000000000001",
                "project-legacy-000000000000000001",
                "Old assessment",
                "Migration test",
                "active",
                "black_box",
                "manual",
                json.dumps({"include": ["example.test"]}),
                timestamp,
                timestamp,
            ),
        )
        connection.execute(
            "INSERT INTO reports VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                42,
                timestamp,
                "nmap",
                0,
                0,
                0,
                json.dumps({"parser": "nmap", "services": []}),
                "engagement-legacy-000000000000001",
            ),
        )
        connection.execute(
            "INSERT INTO recommendation_statuses VALUES (?, ?, ?)",
            ("legacy-global", "completed", timestamp),
        )
        connection.execute(
            "INSERT INTO engagement_recommendation_statuses VALUES (?, ?, ?, ?)",
            ("engagement-legacy-000000000000001", "legacy-engagement", "executed", timestamp),
        )
        connection.execute(
            "INSERT INTO engagement_recommendations VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "engagement-legacy-000000000000001",
                "legacy-engagement",
                json.dumps({"recommendation_id": "legacy-engagement"}),
                "executed",
                timestamp,
                timestamp,
                3,
                42,
            ),
        )


def test_sqlite_import_preserves_workspace_reports_and_statuses(tmp_path: Path) -> None:
    source = tmp_path / "legacy.db"
    _create_legacy_database(source)

    counts = import_sqlite_database(source)

    assert counts == {
        "projects": 1,
        "engagements": 1,
        "reports": 1,
        "recommendation_statuses": 1,
        "engagement_recommendation_statuses": 1,
        "engagement_recommendations": 1,
    }
    engine = create_engine(settings.database_url)
    try:
        with engine.connect() as connection:
            report = connection.execute(
                text("SELECT id, report_json, engagement_id FROM reports WHERE id = 42")
            ).mappings().one()
            assert report["id"] == 42
            assert report["report_json"] == {"parser": "nmap", "services": []}
            assert report["engagement_id"] == "engagement-legacy-000000000000001"
            engagement = connection.execute(
                text("SELECT scope_json FROM engagements")
            ).scalar_one()
            assert engagement == {"include": ["example.test"]}
            registry = connection.execute(
                text("SELECT occurrence_count FROM engagement_recommendations")
            ).scalar_one()
            assert registry == 3
    finally:
        engine.dispose()

    next_id = save_report(ResearchReport(parser="nmap", services=[]))
    assert next_id == 43


def test_sqlite_import_refuses_to_merge_into_nonempty_database(tmp_path: Path) -> None:
    source = tmp_path / "legacy.db"
    _create_legacy_database(source)
    import_sqlite_database(source)

    with pytest.raises(ValueError, match="not empty"):
        import_sqlite_database(source)


def test_sqlite_import_dry_run_does_not_write_to_postgresql(tmp_path: Path) -> None:
    source = tmp_path / "legacy.db"
    _create_legacy_database(source)

    counts = import_sqlite_database(source, dry_run=True)

    assert counts["reports"] == 1
    engine = create_engine(settings.database_url)
    try:
        with engine.connect() as connection:
            assert connection.execute(text("SELECT count(*) FROM reports")).scalar_one() == 0
    finally:
        engine.dispose()
