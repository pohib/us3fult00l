"""SQLite-backed report history for standalone APTT use."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from vre.config import settings
from vre.core.models import EngagementRecord, ProjectRecord, ResearchReport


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
            CREATE TABLE IF NOT EXISTS projects (
                project_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS engagements (
                engagement_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL REFERENCES projects(project_id),
                name TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL,
                assessment_profile TEXT NOT NULL,
                operating_mode TEXT NOT NULL,
                scope_json TEXT,
                created_at TEXT NOT NULL,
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
                report_json TEXT NOT NULL,
                engagement_id TEXT REFERENCES engagements(engagement_id)
            )
            """
        )
        report_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(reports)")
        }
        if "engagement_id" not in report_columns:
            connection.execute(
                "ALTER TABLE reports ADD COLUMN engagement_id TEXT "
                "REFERENCES engagements(engagement_id)"
            )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS engagement_recommendation_statuses (
                engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
                recommendation_id TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (engagement_id, recommendation_id)
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_engagements_project "
            "ON engagements(project_id, created_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_reports_engagement "
            "ON reports(engagement_id, id)"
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
        if report.engagement_id is not None:
            engagement = connection.execute(
                """
                SELECT e.status AS engagement_status, p.status AS project_status
                FROM engagements AS e
                JOIN projects AS p ON p.project_id = e.project_id
                WHERE e.engagement_id = ?
                """,
                (report.engagement_id,),
            ).fetchone()
            if engagement is None:
                raise ValueError(f"Unknown engagement: {report.engagement_id}")
            if engagement["engagement_status"] != "active":
                raise ValueError("Cannot save a report to a non-active engagement")
            if engagement["project_status"] != "active":
                raise ValueError("Cannot save a report to an archived project")
        cursor = connection.execute(
            """
            INSERT INTO reports (
                created_at, parser, service_count, finding_count,
                vulnerability_count, report_json, engagement_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.generated_at.isoformat(),
                report.parser,
                len(report.services),
                len(report.findings),
                sum(len(item.candidates) for item in report.services)
                + len(report.vulnerabilities),
                json.dumps(payload, ensure_ascii=False),
                report.engagement_id,
            ),
        )
        report_id = int(cursor.lastrowid)
        report.report_id = report_id
        connection.execute(
            "UPDATE reports SET report_json = ? WHERE id = ?",
            (json.dumps(report.model_dump(mode="json"), ensure_ascii=False), report_id),
        )
        return report_id


def list_reports(
    limit: int = 20, engagement_id: str | None = None
) -> list[dict[str, Any]]:
    """Return newest report summaries, optionally isolated to one engagement."""
    bounded_limit = max(1, min(limit, 200))
    with _connect() as connection:
        if engagement_id is None:
            rows = connection.execute(
                """
                SELECT id, created_at, parser, service_count, finding_count,
                       vulnerability_count, engagement_id
                FROM reports ORDER BY id DESC LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT id, created_at, parser, service_count, finding_count,
                       vulnerability_count, engagement_id
                FROM reports WHERE engagement_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (engagement_id, bounded_limit),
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
    recommendation_ids: list[str], engagement_id: str | None = None
) -> dict[str, str]:
    """Return recommendation states globally for legacy reports or per engagement."""
    if not recommendation_ids:
        return {}
    placeholders = ",".join("?" for _ in recommendation_ids)
    with _connect() as connection:
        if engagement_id is None:
            rows = connection.execute(
                "SELECT recommendation_id, status FROM recommendation_statuses "
                f"WHERE recommendation_id IN ({placeholders})",
                recommendation_ids,
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT recommendation_id, status "
                "FROM engagement_recommendation_statuses "
                f"WHERE engagement_id = ? AND recommendation_id IN ({placeholders})",
                [engagement_id, *recommendation_ids],
            ).fetchall()
    return {row["recommendation_id"]: row["status"] for row in rows}


def update_recommendation_status(
    recommendation_id: str, status: str, engagement_id: str | None = None
) -> None:
    """Persist a recommendation state globally for legacy use or per engagement."""
    allowed = {"suggested", "executed", "inconclusive", "completed"}
    if status not in allowed:
        raise ValueError(f"Unsupported recommendation status: {status}")
    updated_at = datetime.now(UTC).isoformat()
    with _connect() as connection:
        if engagement_id is not None:
            engagement = connection.execute(
                "SELECT status FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if engagement is None or engagement["status"] != "active":
                raise ValueError("Engagement was not found or is not active")
        if engagement_id is None:
            connection.execute(
                """
                INSERT INTO recommendation_statuses (
                    recommendation_id, status, updated_at
                ) VALUES (?, ?, ?)
                ON CONFLICT(recommendation_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (recommendation_id, status, updated_at),
            )
        else:
            connection.execute(
                """
                INSERT INTO engagement_recommendation_statuses (
                    engagement_id, recommendation_id, status, updated_at
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(engagement_id, recommendation_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at
                """,
                (engagement_id, recommendation_id, status, updated_at),
            )


def recommendation_exists(
    recommendation_id: str, engagement_id: str | None = None
) -> bool:
    """Check whether a recommendation exists globally or in one engagement."""
    with _connect() as connection:
        if engagement_id is None:
            rows = connection.execute(
                "SELECT report_json FROM reports WHERE engagement_id IS NULL "
                "ORDER BY id DESC"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT report_json FROM reports WHERE engagement_id = ? ORDER BY id DESC",
                (engagement_id,),
            ).fetchall()
    for row in rows:
        payload = json.loads(row["report_json"])
        if any(
            item.get("recommendation_id") == recommendation_id
            for item in payload.get("recommendations", [])
        ):
            return True
    return False


def create_project(name: str, description: str | None = None) -> ProjectRecord:
    """Create a project record with a stable UUID."""
    normalized_name = name.strip()
    if not normalized_name:
        raise ValueError("Project name cannot be empty")
    now = datetime.now(UTC)
    project = ProjectRecord(
        project_id=str(uuid4()),
        name=normalized_name,
        description=description.strip() if description else None,
        created_at=now,
        updated_at=now,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO projects (
                project_id, name, description, status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                project.project_id,
                project.name,
                project.description,
                project.status,
                project.created_at.isoformat(),
                project.updated_at.isoformat(),
            ),
        )
    return project


def get_project(project_id: str) -> ProjectRecord | None:
    """Load one project by its stable identifier."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
    if row is None:
        return None
    return ProjectRecord(
        **{
            **dict(row),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
    )


def list_projects() -> list[ProjectRecord]:
    """List projects newest first."""
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM projects ORDER BY created_at DESC"
        ).fetchall()
    return [
        ProjectRecord(
            **{
                **dict(row),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }
        )
        for row in rows
    ]


def create_engagement(
    project_id: str,
    name: str,
    objective: str = "",
    assessment_profile: Literal["black_box", "gray_box", "white_box", "mixed"] = "black_box",
    operating_mode: Literal["manual", "assisted", "automated"] = "manual",
    scope: dict[str, list[str]] | None = None,
) -> EngagementRecord:
    """Create an engagement under an existing, active project."""
    project = get_project(project_id)
    if project is None:
        raise ValueError(f"Unknown project: {project_id}")
    if project.status != "active":
        raise ValueError("Cannot create an engagement in an archived project")
    normalized_name = name.strip()
    if not normalized_name:
        raise ValueError("Engagement name cannot be empty")
    now = datetime.now(UTC)
    engagement = EngagementRecord(
        engagement_id=str(uuid4()),
        project_id=project_id,
        name=normalized_name,
        objective=objective.strip(),
        assessment_profile=assessment_profile,
        operating_mode=operating_mode,
        scope=scope,
        created_at=now,
        updated_at=now,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO engagements (
                engagement_id, project_id, name, objective, status,
                assessment_profile, operating_mode, scope_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement.engagement_id,
                engagement.project_id,
                engagement.name,
                engagement.objective,
                engagement.status,
                engagement.assessment_profile,
                engagement.operating_mode,
                json.dumps(engagement.scope, ensure_ascii=False)
                if engagement.scope is not None else None,
                engagement.created_at.isoformat(),
                engagement.updated_at.isoformat(),
            ),
        )
    return engagement


def get_engagement(engagement_id: str) -> EngagementRecord | None:
    """Load an engagement and its declared context."""
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
    if row is None:
        return None
    return EngagementRecord(
        engagement_id=row["engagement_id"],
        project_id=row["project_id"],
        name=row["name"],
        objective=row["objective"],
        status=row["status"],
        assessment_profile=row["assessment_profile"],
        operating_mode=row["operating_mode"],
        scope=json.loads(row["scope_json"]) if row["scope_json"] else None,
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def list_engagements(project_id: str | None = None) -> list[EngagementRecord]:
    """List engagements, optionally restricted to one project."""
    with _connect() as connection:
        if project_id is None:
            rows = connection.execute(
                "SELECT engagement_id FROM engagements ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT engagement_id FROM engagements WHERE project_id = ? "
                "ORDER BY created_at DESC",
                (project_id,),
            ).fetchall()
    return [
        engagement
        for row in rows
        if (engagement := get_engagement(row["engagement_id"])) is not None
    ]


def set_engagement_status(
    engagement_id: str, status: Literal["active", "closed", "archived"]
) -> None:
    """Close or archive an engagement without deleting its records."""
    if status not in {"active", "closed", "archived"}:
        raise ValueError(f"Unsupported engagement status: {status}")
    with _connect() as connection:
        current = connection.execute(
            "SELECT status FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if current is None:
            raise ValueError(f"Unknown engagement: {engagement_id}")
        if current["status"] == "archived" and status != "archived":
            raise ValueError("Archived engagements cannot be reopened")
        connection.execute(
            "UPDATE engagements SET status = ?, updated_at = ? WHERE engagement_id = ?",
            (status, datetime.now(UTC).isoformat(), engagement_id),
        )


def set_project_status(project_id: str, status: Literal["active", "archived"]) -> None:
    """Archive a project only after all of its engagements are closed."""
    if status not in {"active", "archived"}:
        raise ValueError(f"Unsupported project status: {status}")
    with _connect() as connection:
        current = connection.execute(
            "SELECT status FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if current is None:
            raise ValueError(f"Unknown project: {project_id}")
        if current["status"] == "archived" and status != "archived":
            raise ValueError("Archived projects cannot be reopened")
        if status == "archived":
            active = connection.execute(
                "SELECT 1 FROM engagements WHERE project_id = ? AND status = 'active' LIMIT 1",
                (project_id,),
            ).fetchone()
            if active is not None:
                raise ValueError(
                    "Close or archive all active engagements before archiving a project"
                )
        connection.execute(
            "UPDATE projects SET status = ?, updated_at = ? WHERE project_id = ?",
            (status, datetime.now(UTC).isoformat(), project_id),
        )
