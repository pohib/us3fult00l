"""PoC Engine domain records and non-executing source validation."""
from __future__ import annotations

import ast
import hashlib
import re
from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

MAX_POC_SOURCE_CHARS = 1_000_000
PoCOrigin = Literal["user_authored", "imported", "generated_diagnostic", "generated_exploit"]
PoCValidationStatus = Literal["passed", "warning", "failed"]
PoCCheckStatus = Literal["passed", "warning", "failed", "not_run"]


class PoCRecord(BaseModel):
    """Reusable PoC identity; source snapshots live in immutable revisions."""
    poc_id: str = Field(min_length=36, max_length=36)
    title: str = Field(min_length=1, max_length=256)
    purpose: str = Field(min_length=1, max_length=4000)
    origin: PoCOrigin
    language: str = Field(min_length=1, max_length=64)
    runtime: str | None = Field(default=None, max_length=128)
    engagement_id: str | None = Field(default=None, min_length=36, max_length=36)
    finding_id: str | None = Field(default=None, min_length=24, max_length=24)
    cve_ids: list[str] = Field(default_factory=list, max_length=100)
    cwe_ids: list[str] = Field(default_factory=list, max_length=100)
    current_revision: int = Field(ge=1)
    created_by: str = Field(min_length=1, max_length=256)
    created_at: datetime
    updated_at: datetime


class PoCRevisionRecord(BaseModel):
    """Immutable, content-addressed PoC source snapshot."""
    revision_id: str = Field(min_length=36, max_length=36)
    poc_id: str = Field(min_length=36, max_length=36)
    revision_number: int = Field(ge=1)
    parent_revision_number: int | None = Field(default=None, ge=1)
    source_code: str = Field(max_length=MAX_POC_SOURCE_CHARS)
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    author: str = Field(min_length=1, max_length=256)
    rationale: str | None = Field(default=None, max_length=4000)
    source_reference: dict[str, object] = Field(default_factory=dict)
    created_at: datetime


class PoCCheck(BaseModel):
    """One deterministic check in a validation run."""
    check_id: str
    status: PoCCheckStatus
    summary: str
    details: list[str] = Field(default_factory=list)


class PoCValidationRecord(BaseModel):
    """Persisted validation result bound to one exact immutable revision."""
    validation_id: str = Field(min_length=36, max_length=36)
    poc_id: str = Field(min_length=36, max_length=36)
    revision_number: int = Field(ge=1)
    status: PoCValidationStatus
    validator_version: str
    checks: list[PoCCheck]
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    created_at: datetime


def source_sha256(source_code: str) -> str:
    """Hash the exact UTF-8 source snapshot stored by a revision."""
    return hashlib.sha256(source_code.encode("utf-8")).hexdigest()


def validate_poc_source(
    revision: PoCRevisionRecord, *, language: str, title: str, purpose: str
) -> PoCValidationRecord:
    """Validate metadata, Python syntax and risky source patterns without execution."""
    source = revision.source_code
    checks: list[PoCCheck] = []
    metadata_ok = bool(title.strip() and purpose.strip() and revision.author.strip())
    checks.append(PoCCheck(
        check_id="metadata",
        status="passed" if metadata_ok else "failed",
        summary="Title, purpose and author are present." if metadata_ok
        else "Required PoC metadata is missing.",
    ))
    checks.append(PoCCheck(
        check_id="source_nonempty",
        status="passed" if source.strip() else "failed",
        summary=f"Source snapshot contains {len(source)} characters."
        if source.strip() else "Source code is empty.",
    ))
    normalized_language = language.strip().lower()
    if normalized_language in {"python", "py", "python3"}:
        try:
            ast.parse(source or "", filename=f"poc-{revision.poc_id}.py")
        except SyntaxError as exc:
            checks.append(PoCCheck(
                check_id="python_syntax",
                status="failed",
                summary="Python syntax validation failed.",
                details=[f"line {exc.lineno or '?'}: {exc.msg}"],
            ))
        else:
            checks.append(PoCCheck(
                check_id="python_syntax",
                status="passed",
                summary="Python source parses successfully; it was not executed.",
            ))
    else:
        checks.append(PoCCheck(
            check_id="syntax",
            status="not_run",
            summary=f"No syntax validator is registered for language '{language}'.",
        ))

    patterns = (
        (r"\b(eval|exec)\s*\(", "Dynamic code evaluation"),
        (r"\b(subprocess\.(run|Popen|call)|os\.system)\s*\(", "Process execution"),
        (r"\b(shutil\.rmtree|os\.remove|os\.unlink)\s*\(", "Filesystem deletion"),
        (r"\b(socket|requests|httpx|urllib)\.", "Network communication"),
        (r"(?i)(password|passwd|api[_-]?key|token)\s*=\s*['\"][^'\"]{6,}['\"]",
         "Possible hard-coded credential"),
        (r"(?i)\b(rm\s+-rf|mkfs\.|dd\s+if=)", "Potentially destructive shell command"),
    )
    warnings = [label for pattern, label in patterns if re.search(pattern, source)]
    checks.append(PoCCheck(
        check_id="static_indicators",
        status="warning" if warnings else "passed",
        summary="Review potentially sensitive behavior before any use."
        if warnings else "No configured high-risk source indicators were detected.",
        details=warnings,
    ))
    statuses = {item.status for item in checks}
    overall: PoCValidationStatus = (
        "failed" if "failed" in statuses
        else "warning" if "warning" in statuses or "not_run" in statuses
        else "passed"
    )
    return PoCValidationRecord(
        validation_id=str(uuid4()), poc_id=revision.poc_id,
        revision_number=revision.revision_number, status=overall,
        validator_version="aptt-poc-static-1", checks=checks,
        source_sha256=revision.source_sha256, created_at=datetime.now(UTC),
    )
