"""Persistent PoC Engine operations backed by PostgreSQL."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from vre.core.poc import (
    MAX_POC_SOURCE_CHARS,
    PoCOrigin,
    PoCRecord,
    PoCRevisionRecord,
    PoCValidationRecord,
    source_sha256,
    validate_poc_source,
)
from vre.storage import _connect, _json_load, get_engagement, get_engagement_findings


def _revision_from_row(row: Any) -> PoCRevisionRecord:
    data = dict(row)
    data["source_reference"] = _json_load(data.pop("source_reference_json"))
    return PoCRevisionRecord.model_validate(data)


def _poc_from_row(row: Any) -> PoCRecord:
    data = dict(row)
    data["cve_ids"] = _json_load(data.pop("cve_ids_json"))
    data["cwe_ids"] = _json_load(data.pop("cwe_ids_json"))
    return PoCRecord.model_validate(data)


def _insert_revision(connection: Any, revision: PoCRevisionRecord) -> None:
    connection.execute(
        """
        INSERT INTO poc_revisions (
            revision_id, poc_id, revision_number, parent_revision_number,
            source_code, source_sha256, author, rationale, source_reference_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            revision.revision_id, revision.poc_id, revision.revision_number,
            revision.parent_revision_number, revision.source_code, revision.source_sha256,
            revision.author, revision.rationale,
            json.dumps(revision.source_reference, ensure_ascii=False),
            revision.created_at.isoformat(),
        ),
    )


def create_poc(
    *, title: str, purpose: str, origin: PoCOrigin, language: str, source_code: str,
    author: str, runtime: str | None = None, engagement_id: str | None = None,
    finding_id: str | None = None, cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
    source_reference: dict[str, object] | None = None,
) -> PoCRecord:
    """Create a PoC identity and its first immutable source revision."""
    title, purpose, author, language = (
        title.strip(), purpose.strip(), author.strip(), language.strip()
    )
    if not title or len(title) > 256:
        raise ValueError("PoC title must contain 1 to 256 characters.")
    if not purpose or len(purpose) > 4000:
        raise ValueError("PoC purpose must contain 1 to 4000 characters.")
    if not author or len(author) > 256:
        raise ValueError("PoC author must contain 1 to 256 characters.")
    if not language or len(language) > 64:
        raise ValueError("PoC language must contain 1 to 64 characters.")
    if not source_code or len(source_code) > MAX_POC_SOURCE_CHARS:
        raise ValueError(f"PoC source must contain 1 to {MAX_POC_SOURCE_CHARS} characters.")
    if finding_id and not engagement_id:
        raise ValueError("A finding-linked PoC must belong to an Engagement.")
    if engagement_id:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Engagement not found.")
        if engagement.status != "active":
            raise ValueError("PoCs cannot be created in a closed Engagement.")
        if finding_id and not any(
            item.finding_id == finding_id for item in get_engagement_findings(engagement_id)
        ):
            raise ValueError("Finding does not belong to the selected Engagement.")
    now = datetime.now(UTC)
    record = PoCRecord(
        poc_id=str(uuid4()), title=title, purpose=purpose, origin=origin,
        language=language, runtime=runtime.strip() if runtime else None,
        engagement_id=engagement_id, finding_id=finding_id,
        cve_ids=sorted({item.strip().upper() for item in (cve_ids or []) if item.strip()}),
        cwe_ids=sorted({item.strip().upper() for item in (cwe_ids or []) if item.strip()}),
        current_revision=1, created_by=author, created_at=now, updated_at=now,
    )
    revision = PoCRevisionRecord(
        revision_id=str(uuid4()), poc_id=record.poc_id, revision_number=1,
        source_code=source_code, source_sha256=source_sha256(source_code),
        author=author, source_reference=source_reference or {}, created_at=now,
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO poc_definitions (
                poc_id, title, purpose, origin, language, runtime, engagement_id,
                finding_id, cve_ids_json, cwe_ids_json, current_revision, created_by,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.poc_id, record.title, record.purpose, record.origin,
                record.language, record.runtime, record.engagement_id, record.finding_id,
                json.dumps(record.cve_ids), json.dumps(record.cwe_ids),
                record.current_revision, record.created_by, now.isoformat(), now.isoformat(),
            ),
        )
        _insert_revision(connection, revision)
    return record


def get_poc(poc_id: str) -> PoCRecord | None:
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM poc_definitions WHERE poc_id = ?", (poc_id,)
        ).fetchone()
    return _poc_from_row(row) if row else None


def list_pocs(
    *, engagement_id: str | None = None, finding_id: str | None = None, limit: int = 100
) -> list[PoCRecord]:
    bounded_limit = max(1, min(limit, 500))
    clauses: list[str] = []
    parameters: list[Any] = []
    if engagement_id is not None:
        clauses.append("engagement_id = ?")
        parameters.append(engagement_id)
    if finding_id is not None:
        clauses.append("finding_id = ?")
        parameters.append(finding_id)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    parameters.append(bounded_limit)
    with _connect() as connection:
        rows = connection.execute(
            f"SELECT * FROM poc_definitions{where} ORDER BY updated_at DESC LIMIT ?",
            parameters,
        ).fetchall()
    return [_poc_from_row(row) for row in rows]


def get_poc_revision(poc_id: str, revision_number: int) -> PoCRevisionRecord | None:
    with _connect() as connection:
        row = connection.execute(
            "SELECT * FROM poc_revisions WHERE poc_id = ? AND revision_number = ?",
            (poc_id, revision_number),
        ).fetchone()
    return _revision_from_row(row) if row else None


def list_poc_revisions(poc_id: str) -> list[PoCRevisionRecord]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT * FROM poc_revisions WHERE poc_id = ? ORDER BY revision_number DESC",
            (poc_id,),
        ).fetchall()
    return [_revision_from_row(row) for row in rows]


def add_poc_revision(
    poc_id: str, source_code: str, *, author: str, rationale: str,
    source_reference: dict[str, object] | None = None,
) -> PoCRevisionRecord:
    """Append a new immutable revision with a locked parent revision."""
    author, rationale = author.strip(), rationale.strip()
    if not author or len(author) > 256:
        raise ValueError("PoC author must contain 1 to 256 characters.")
    if not rationale or len(rationale) > 4000:
        raise ValueError("Revision rationale must contain 1 to 4000 characters.")
    if not source_code or len(source_code) > MAX_POC_SOURCE_CHARS:
        raise ValueError(f"PoC source must contain 1 to {MAX_POC_SOURCE_CHARS} characters.")
    now = datetime.now(UTC)
    with _connect() as connection:
        current = connection.execute(
            "SELECT current_revision FROM poc_definitions WHERE poc_id = ? FOR UPDATE",
            (poc_id,),
        ).fetchone()
        if current is None:
            raise ValueError("PoC not found.")
        parent_number = int(current["current_revision"])
        revision = PoCRevisionRecord(
            revision_id=str(uuid4()), poc_id=poc_id,
            revision_number=parent_number + 1, parent_revision_number=parent_number,
            source_code=source_code, source_sha256=source_sha256(source_code),
            author=author, rationale=rationale,
            source_reference=source_reference or {}, created_at=now,
        )
        _insert_revision(connection, revision)
        connection.execute(
            "UPDATE poc_definitions SET current_revision = ?, updated_at = ? WHERE poc_id = ?",
            (revision.revision_number, now.isoformat(), poc_id),
        )
    return revision


def validate_poc(poc_id: str, *, revision_number: int | None = None) -> PoCValidationRecord:
    """Run deterministic, non-executing validation and persist its result."""
    record = get_poc(poc_id)
    if record is None:
        raise ValueError("PoC not found.")
    selected_revision = revision_number or record.current_revision
    revision = get_poc_revision(poc_id, selected_revision)
    if revision is None:
        raise ValueError("PoC revision not found.")
    result = validate_poc_source(
        revision, language=record.language, title=record.title, purpose=record.purpose
    )
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO poc_validation_runs (
                validation_id, poc_id, revision_number, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                result.validation_id, result.poc_id, result.revision_number,
                json.dumps(result.model_dump(mode="json"), ensure_ascii=False),
                result.created_at.isoformat(),
            ),
        )
    return result


def list_poc_validations(poc_id: str) -> list[PoCValidationRecord]:
    with _connect() as connection:
        rows = connection.execute(
            "SELECT result_json FROM poc_validation_runs "
            "WHERE poc_id = ? ORDER BY created_at DESC, validation_id",
            (poc_id,),
        ).fetchall()
    return [
        PoCValidationRecord.model_validate(_json_load(row["result_json"]))
        for row in rows
    ]
