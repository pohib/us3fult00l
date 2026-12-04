"""SQLite-backed report history for standalone APTT use."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from vre.config import settings
from vre.core.models import ResearchReport


def _database_path() -> str:
    url = settings.database_url
    prefix = "sqlite:///"
    if not url.startswith(prefix):
        raise ValueError(
            "APTT currently supports SQLite database URLs only; "
            "set APTT_DATABASE_URL=sqlite:///./data/aptt.db"
        )
    path = url[len(prefix):]
    if path == ":memory:":
        raise ValueError("APTT report history requires a persistent SQLite file path.")
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    return str(target)


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    database_path = _database_path()
    connection = sqlite3.connect(database_path, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        if database_path != ":memory:":
            connection.execute("PRAGMA journal_mode=WAL")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS recommendation_statuses (
                recommendation_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                parser TEXT NOT NULL,
                service_count INTEGER NOT NULL,
                finding_count INTEGER NOT NULL,
                vulnerability_count INTEGER NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        connection.commit()
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def save_report(report: ResearchReport) -> int:
    """Persist a complete report and return its stable local history ID."""
    payload = report.model_dump(mode="json")
    with _connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO reports (
                created_at, parser, service_count, finding_count,
                vulnerability_count, report_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                report.generated_at.isoformat(),
                report.parser,
                len(report.services),
                len(report.findings),
                sum(len(item.candidates) for item in report.services)
                + len(report.vulnerabilities),
                json.dumps(payload, ensure_ascii=False),
            ),
        )
        report_id = int(cursor.lastrowid)
        report.report_id = report_id
        connection.execute(
            "UPDATE reports SET report_json = ? WHERE id = ?",
            (json.dumps(report.model_dump(mode="json"), ensure_ascii=False), report_id),
        )
        return report_id


def list_reports(limit: int = 20) -> list[dict[str, Any]]:
    """Return newest report summaries without loading full report payloads."""
    bounded_limit = max(1, min(limit, 200))
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT id, created_at, parser, service_count, finding_count,
                   vulnerability_count
            FROM reports ORDER BY id DESC LIMIT ?
            """,
            (bounded_limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_report(report_id: int) -> ResearchReport | None:
    """Load a previously saved report by its local history ID."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT id, report_json FROM reports WHERE id = ?", (report_id,)
        ).fetchone()
    if row is None:
        return None
    report = ResearchReport.model_validate(json.loads(row["report_json"]))
    if report.report_id is None:
        # Backfill the identifier in memory for reports saved before report_id existed.
        report.report_id = int(row["id"])
    return report



def get_recommendation_statuses(
    recommendation_ids: list[str],
) -> dict[str, str]:
    """Return persisted analyst statuses for the supplied stable recommendation IDs."""
    if not recommendation_ids:
        return {}
    placeholders = ",".join("?" for _ in recommendation_ids)
    with _connect() as connection:
        rows = connection.execute(
            "SELECT recommendation_id, status FROM recommendation_statuses "
            f"WHERE recommendation_id IN ({placeholders})",
            recommendation_ids,
        ).fetchall()
    return {row["recommendation_id"]: row["status"] for row in rows}


def update_recommendation_status(recommendation_id: str, status: str) -> None:
    """Persist an analyst-updated status for a stable recommendation ID."""
    from datetime import UTC, datetime

    allowed = {"suggested", "executed", "inconclusive", "completed"}
    if status not in allowed:
        raise ValueError(f"Unsupported recommendation status: {status}")
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO recommendation_statuses (
                recommendation_id, status, updated_at
            ) VALUES (?, ?, ?)
            ON CONFLICT(recommendation_id) DO UPDATE SET
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (recommendation_id, status, datetime.now(UTC).isoformat()),
        )


def recommendation_exists(recommendation_id: str) -> bool:
    """Check whether a stable recommendation ID appears in a saved report."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT report_json FROM reports ORDER BY id DESC"
        ).fetchall()
    for row in rows:
        payload = json.loads(row["report_json"])
        if any(
            item.get("recommendation_id") == recommendation_id
            for item in payload.get("recommendations", [])
        ):
            return True
    return False
