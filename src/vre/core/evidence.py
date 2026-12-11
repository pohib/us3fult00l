"""Immutable, engagement-scoped evidence records."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

EvidenceSubjectKind = Literal["asset", "relationship", "finding", "path_claim"]
EvidenceKind = Literal["observation", "validation", "contradiction", "review"]
EvidenceOutcome = Literal["observed", "validated", "contradicted", "inconclusive"]


class EvidenceRecord(BaseModel):
    """Append-only evidence metadata referencing immutable source artifacts."""

    record_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    subject_kind: EvidenceSubjectKind
    subject_id: str = Field(min_length=1, max_length=128)
    evidence_kind: EvidenceKind
    outcome: EvidenceOutcome
    source: str = Field(min_length=1, max_length=128)
    source_version: str | None = Field(default=None, max_length=128)
    task_id: str | None = Field(default=None, min_length=36, max_length=36)
    source_ref: str | None = Field(default=None, max_length=512)
    artifact_id: str | None = Field(default=None, min_length=36, max_length=36)
    artifact_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    artifact_size_bytes: int | None = Field(default=None, ge=0, le=64_000_000)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    actor: str = Field(min_length=1, max_length=256)
    context: dict[str, object] = Field(default_factory=dict)
    supersedes_id: str | None = Field(default=None, min_length=36, max_length=36)
