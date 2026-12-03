"""SQLite-backed report history for standalone VRE use."""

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
            "VRE currently supports SQLite database URLs only; "
            "set VRE_DATABASE_URL=sqlite:///./data/vre.db"
        )
    path = url[len(prefix):]
    if path == ":memory:":
        raise ValueError("VRE report history requires a persistent SQLite file path.")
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
        return int(cursor.lastrowid)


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
            "SELECT report_json FROM reports WHERE id = ?", (report_id,)
        ).fetchone()
    if row is None:
        return None
    return ResearchReport.model_validate(json.loads(row["report_json"]))
