"""One-time, transactional import from legacy SQLite files into PostgreSQL."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text

from vre.config import settings

TABLES = (
    "projects",
    "engagements",
    "reports",
    "recommendation_statuses",
    "engagement_recommendation_statuses",
    "engagement_recommendations",
)


def _json_value(value: Any) -> Any:
    if value is None:
        return None
    return json.loads(value) if isinstance(value, (str, bytes, bytearray)) else value


def _timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        raise ValueError(f"Expected ISO timestamp, received {type(value).__name__}")
    return datetime.fromisoformat(value)


def _read_sqlite(source: Path) -> dict[str, list[dict[str, Any]]]:
    if not source.is_file():
        raise FileNotFoundError(f"SQLite source database does not exist: {source}")
    uri = f"{source.resolve().as_uri()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        connection.row_factory = sqlite3.Row
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if "reports" not in tables:
            raise ValueError("SQLite source does not contain a reports table")
        result: dict[str, list[dict[str, Any]]] = {}
        for table in TABLES:
            if table not in tables:
                result[table] = []
                continue
            result[table] = [
                dict(row) for row in connection.execute(f'SELECT * FROM "{table}"')
            ]
        return result


def _assert_empty_target(connection: Any) -> None:
    for table in TABLES:
        count = connection.execute(text(f'SELECT count(*) FROM "{table}"')).scalar_one()
        if count:
            raise ValueError(
                f"PostgreSQL table {table!r} is not empty; refusing to merge "
                "legacy data into an existing APTT database"
            )


def _insert_rows(connection: Any, table: str, rows: list[dict[str, Any]]) -> None:
    statements = {
        "projects": """
            INSERT INTO projects
                (project_id, name, description, status, created_at, updated_at)
            VALUES
                (:project_id, :name, :description, :status, :created_at, :updated_at)
        """,
        "engagements": """
            INSERT INTO engagements
                (engagement_id, project_id, name, objective, status,
                 assessment_profile, operating_mode, scope_json, created_at, updated_at)
            VALUES
                (:engagement_id, :project_id, :name, :objective, :status,
                 :assessment_profile, :operating_mode, CAST(:scope_json AS JSONB),
                 :created_at, :updated_at)
        """,
        "reports": """
            INSERT INTO reports
                (id, created_at, parser, service_count, finding_count,
                 vulnerability_count, report_json, engagement_id)
            VALUES
                (:id, :created_at, :parser, :service_count, :finding_count,
                 :vulnerability_count, CAST(:report_json AS JSONB), :engagement_id)
        """,
        "recommendation_statuses": """
            INSERT INTO recommendation_statuses
                (recommendation_id, status, updated_at)
            VALUES (:recommendation_id, :status, :updated_at)
        """,
        "engagement_recommendation_statuses": """
            INSERT INTO engagement_recommendation_statuses
                (engagement_id, recommendation_id, status, updated_at)
            VALUES (:engagement_id, :recommendation_id, :status, :updated_at)
        """,
        "engagement_recommendations": """
            INSERT INTO engagement_recommendations
                (engagement_id, recommendation_id, recommendation_json, status,
                 first_seen, last_seen, occurrence_count, last_report_id)
            VALUES
                (:engagement_id, :recommendation_id,
                 CAST(:recommendation_json AS JSONB), :status,
                 :first_seen, :last_seen, :occurrence_count, :last_report_id)
        """,
    }
    for row in rows:
        values = dict(row)
        for key in ("created_at", "updated_at", "first_seen", "last_seen"):
            if key in values and values[key] is not None:
                values[key] = _timestamp(values[key])
        for key in ("scope_json", "report_json", "recommendation_json"):
            if key in values:
                encoded = _json_value(values[key])
                values[key] = (
                    json.dumps(encoded, ensure_ascii=False) if encoded is not None else None
                )
        if table == "reports":
            values.setdefault("engagement_id", None)
        connection.execute(text(statements[table]), values)


def import_sqlite_database(
    source: Path,
    *,
    dry_run: bool = False,
) -> dict[str, int]:
    """Import all known legacy records in one transaction into an empty PostgreSQL DB."""
    rows = _read_sqlite(source)
    counts = {table: len(rows[table]) for table in TABLES}
    if dry_run:
        return counts
    if not settings.database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        raise ValueError("APTT_DATABASE_URL must point to PostgreSQL")

    engine = create_engine(settings.database_url, pool_pre_ping=True)
    try:
        with engine.begin() as connection:
            _assert_empty_target(connection)
            for table in TABLES:
                _insert_rows(connection, table, rows[table])
            connection.execute(
                text(
                    "SELECT setval(pg_get_serial_sequence('reports', 'id'), "
                    "COALESCE((SELECT MAX(id) FROM reports), 1), "
                    "EXISTS (SELECT 1 FROM reports))"
                )
            )
    finally:
        engine.dispose()
    return counts


def run(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="aptt-import-sqlite",
        description="One-time import of a legacy SQLite APTT database into PostgreSQL.",
    )
    parser.add_argument("source", type=Path, help="Path to the legacy SQLite database.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and count source records without writing to PostgreSQL.",
    )
    args = parser.parse_args(argv)
    try:
        counts = import_sqlite_database(args.source, dry_run=args.dry_run)
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"aptt-import-sqlite: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    action = "Would import" if args.dry_run else "Imported"
    print(action + " legacy SQLite records:")
    for table, count in counts.items():
        print(f"  {table}: {count}")
    if not args.dry_run:
        print("Import committed. Keep the SQLite source file as a backup until verified.")


if __name__ == "__main__":
    run()
