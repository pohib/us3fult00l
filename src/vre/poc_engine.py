"""Persistent PoC Engine operations backed by PostgreSQL."""
from __future__ import annotations

import json
import re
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
from vre.storage import (
    _connect,
    _json_load,
    get_engagement,
    get_engagement_cwe_hypotheses,
    get_engagement_findings,
    get_report,
    get_task,
)


def _normalize_identifiers(
    values: list[str] | None,
    *,
    pattern: str,
    label: str,
    strict: bool,
) -> list[str]:
    normalized = sorted({
        str(value).strip().upper()
        for value in (values or [])
        if str(value).strip()
    })
    invalid = [value for value in normalized if re.fullmatch(pattern, value) is None]
    if invalid and strict:
        raise ValueError(f"Invalid {label} identifier(s): {', '.join(invalid)}")
    return [value for value in normalized if value not in invalid]


def resolve_poc_context(
    *,
    engagement_id: str | None = None,
    finding_id: str | None = None,
    cve_ids: list[str] | None = None,
    cwe_ids: list[str] | None = None,
) -> dict[str, object]:
    """Resolve independent CVE and CWE context for one PoC without deriving either.

    CVE detail is taken only from the Finding's declared CVE IDs and its linked
    report. CWE detail is taken only from scanner-declared CWE IDs and persisted
    finding-scoped CWE hypotheses. Explicit operator IDs are retained separately.
    """
    if finding_id and not engagement_id:
        raise ValueError("A finding-linked PoC context requires an Engagement.")
    explicit_cves = _normalize_identifiers(
        cve_ids, pattern=r"CVE-\d{4}-\d{4,}", label="CVE", strict=True
    )
    explicit_cwes = _normalize_identifiers(
        cwe_ids, pattern=r"CWE-\d+", label="CWE", strict=True
    )
    finding_record = None
    report = None
    hypotheses = []
    finding_context: dict[str, object] | None = None
    scanner_cves: list[str] = []
    scanner_cwes: list[str] = []
    if engagement_id:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Engagement not found.")
        if finding_id:
            finding_record = next(
                (
                    item for item in get_engagement_findings(engagement_id)
                    if item.finding_id == finding_id
                ),
                None,
            )
            if finding_record is None:
                raise ValueError("Finding does not belong to the selected Engagement.")
            finding = finding_record.finding
            scanner_cves = _normalize_identifiers(
                finding.cve_ids,
                pattern=r"CVE-\d{4}-\d{4,}",
                label="CVE",
                strict=False,
            )
            scanner_cwes = _normalize_identifiers(
                finding.cwe_ids,
                pattern=r"CWE-\d+",
                label="CWE",
                strict=False,
            )
            last_report_id = finding_record.last_report_id
            report = (
                get_report(int(last_report_id))
                if last_report_id is not None
                else None
            )
            # A Finding's report link is engagement-scoped. Never expose CVE
            # metadata from a report whose ownership contradicts that link.
            report_linkage_mismatch = False
            if report is not None:
                report_engagement_id = getattr(report, "engagement_id", None)
                report_linkage_mismatch = (
                    report_engagement_id is not None
                    and str(report_engagement_id) != engagement_id
                )
                origin_task_id = getattr(report, "origin_task_id", None)
                if origin_task_id and not report_linkage_mismatch:
                    origin_task = get_task(str(origin_task_id))
                    report_linkage_mismatch = (
                        origin_task is None
                        or str(getattr(origin_task, "engagement_id", "")) != engagement_id
                    )
                if report_linkage_mismatch:
                    report = None
            hypotheses = get_engagement_cwe_hypotheses(engagement_id, finding_id)
            finding_context = {
                "finding_id": finding_record.finding_id,
                "title": finding.title,
                "source": finding.source,
                "host": finding.host,
                "port": finding.port,
                "matched_at": finding.matched_at,
                "severity": finding.severity,
                "cvss_score": finding.cvss_score,
                "references": list(finding.references),
                "last_report_id": (
                    None if report_linkage_mismatch else finding_record.last_report_id
                ),
                "occurrence_count": finding_record.occurrence_count,
            }

    cve_values = sorted(set(explicit_cves) | set(scanner_cves))
    active_hypotheses = [
        item for item in hypotheses
        if item.status not in {"rejected", "superseded"}
    ]
    hypothesis_cwes = [item.cwe_id for item in active_hypotheses]
    cwe_values = sorted(set(explicit_cwes) | set(scanner_cwes) | set(hypothesis_cwes))

    report_candidates = {
        item.cve_id: item
        for item in (getattr(report, "vulnerabilities", []) if report is not None else [])
        if item.cve_id in cve_values
    }
    cve_candidates = [
        report_candidates[item].model_dump(mode="json")
        for item in sorted(report_candidates)
    ]
    unresolved_cves = sorted(set(cve_values) - set(report_candidates))
    known_hypothesis_ids = {item.cwe_id for item in active_hypotheses}
    unresolved_cwes = sorted(
        set(explicit_cwes) - set(scanner_cwes) - known_hypothesis_ids
    )
    report_id = (
        None
        if finding_record is not None and report_linkage_mismatch
        else getattr(report, "report_id", None)
        if report is not None
        else getattr(finding_record, "last_report_id", None)
    )
    source_report = (
        {
            "report_id": report_id,
            "source_name": getattr(report, "source_name", None),
            "source_sha256": getattr(report, "source_sha256", None),
            "origin_task_id": getattr(report, "origin_task_id", None),
            "origin_task_attempt": getattr(report, "origin_task_attempt", None),
        }
        if report_id is not None
        else None
    )
    evidence_refs = set(
        str(value)
        for value in (finding_context or {}).get("references", [])
        if value
    )
    if report_id is not None:
        evidence_refs.add(f"report:{report_id}")
    for hypothesis in hypotheses:
        evidence_refs.update(hypothesis.evidence_refs)
        evidence_refs.update(hypothesis.contradictory_evidence_refs)

    missing_context: list[str] = []
    if finding_record is not None and report_linkage_mismatch:
        missing_context.append(
            "The Finding's linked report belongs to a different Engagement; "
            "its vulnerability details were excluded."
        )
    if unresolved_cves:
        missing_context.append(
            "No matching CVE candidate details were found in the Finding's latest linked report "
            "for: " + ", ".join(unresolved_cves)
        )
    if unresolved_cwes:
        missing_context.append(
            "No active finding-scoped CWE hypothesis was found for explicit IDs: "
            + ", ".join(unresolved_cwes)
        )
    return {
        "schema_version": 1,
        "engagement_id": engagement_id,
        "finding": finding_context,
        "source_report": source_report,
        "cve": {
            "ids": cve_values,
            "explicit_ids": explicit_cves,
            "scanner_declared_ids": scanner_cves,
            "candidates": cve_candidates,
            "unresolved_ids": unresolved_cves,
        },
        "cwe": {
            "ids": cwe_values,
            "explicit_ids": explicit_cwes,
            "scanner_declared_ids": scanner_cwes,
            "hypotheses": [
                item.model_dump(mode="json") for item in hypotheses
            ],
            "active_hypothesis_ids": [
                item.hypothesis_id for item in active_hypotheses
            ],
            "unresolved_ids": unresolved_cwes,
        },
        "evidence_refs": sorted(evidence_refs),
        "missing_context": missing_context,
        "relationship": (
            "CVE and CWE context are independently sourced. No CVE is inferred from a CWE, "
            "and no CWE is inferred from a CVE."
        ),
        "source_code_retrieved": False,
        "source_code_executed": False,
    }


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
    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
        cve_ids=cve_ids,
        cwe_ids=cwe_ids,
    )
    revision_source_reference = dict(source_reference or {})
    if "aptt_context" in revision_source_reference:
        raise ValueError("The source_reference key 'aptt_context' is reserved by APTT.")
    revision_source_reference["aptt_context"] = context
    now = datetime.now(UTC)
    record = PoCRecord(
        poc_id=str(uuid4()), title=title, purpose=purpose, origin=origin,
        language=language, runtime=runtime.strip() if runtime else None,
        engagement_id=engagement_id, finding_id=finding_id,
        cve_ids=list(context["cve"]["ids"]),
        cwe_ids=list(context["cwe"]["ids"]),
        current_revision=1, created_by=author, created_at=now, updated_at=now,
    )
    revision = PoCRevisionRecord(
        revision_id=str(uuid4()), poc_id=record.poc_id, revision_number=1,
        source_code=source_code, source_sha256=source_sha256(source_code),
        author=author, source_reference=revision_source_reference, created_at=now,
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
        parent_revision = connection.execute(
            """
            SELECT source_reference_json FROM poc_revisions
            WHERE poc_id = ? AND revision_number = ?
            """,
            (poc_id, parent_number),
        ).fetchone()
        if parent_revision is None:
            raise ValueError("Current PoC revision not found.")
        revision_source_reference = dict(
            _json_load(parent_revision["source_reference_json"]) or {}
        )
        if source_reference and "aptt_context" in source_reference:
            raise ValueError("The source_reference key 'aptt_context' is reserved by APTT.")
        revision_source_reference.update(source_reference or {})
        revision = PoCRevisionRecord(
            revision_id=str(uuid4()), poc_id=poc_id,
            revision_number=parent_number + 1, parent_revision_number=parent_number,
            source_code=source_code, source_sha256=source_sha256(source_code),
            author=author, rationale=rationale,
            source_reference=revision_source_reference, created_at=now,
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
        revision,
        language=record.language,
        title=record.title,
        purpose=record.purpose,
        origin=record.origin,
        source_reference=revision.source_reference,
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
