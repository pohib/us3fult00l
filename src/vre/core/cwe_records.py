"""Persistent CWE hypothesis and audit records."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

CweHypothesisStatus = Literal[
    "proposed", "needs_evidence", "validated", "rejected", "superseded"
]
CweMappingSource = Literal["scanner", "deterministic", "manual"]
CweConfidence = Literal["low", "medium", "high"]


class CweComponentContext(BaseModel):
    """Structured component identity extracted from scanner evidence."""

    name: str | None = Field(default=None, max_length=512)
    version: str | None = Field(default=None, max_length=256)
    ecosystem: str | None = Field(default=None, max_length=128)
    package_url: str | None = Field(default=None, max_length=2048)
    cpe: str | None = Field(default=None, max_length=512)
    location: str | None = Field(default=None, max_length=2048)
    source_fields: list[str] = Field(default_factory=list, max_length=20)


class CweHypothesisRecord(BaseModel):
    hypothesis_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    finding_id: str = Field(min_length=24, max_length=24)
    cwe_id: str = Field(pattern=r"^CWE-[0-9]+$")
    cwe_name: str = Field(min_length=1, max_length=256)
    cwe_list_version: str | None = Field(
        default=None, max_length=32, pattern=r"^\d+\.\d+(?:\.\d+)?$"
    )
    mapping_source: CweMappingSource
    rationale: str = Field(min_length=1, max_length=4000)
    confidence: CweConfidence = "low"
    status: CweHypothesisStatus = "proposed"
    evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    contradictory_evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    missing_evidence: list[str] = Field(default_factory=list, max_length=100)
    validation_guidance: list[str] = Field(default_factory=list, max_length=100)
    component_context: list[CweComponentContext] = Field(default_factory=list, max_length=20)
    domain: Literal[
        "web_api", "network", "linux_windows", "identity_ad", "mobile", "wireless",
        "cloud", "containers", "database", "source_code", "iot_firmware",
        "network_appliance", "general",
    ] = "general"
    affected_assets: list[str] = Field(default_factory=list, max_length=100)
    preconditions: list[str] = Field(default_factory=list, max_length=100)
    alternative_explanations: list[str] = Field(default_factory=list, max_length=100)
    created_by: str = Field(min_length=1, max_length=256)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CweHypothesisEventRecord(BaseModel):
    event_id: int = Field(ge=1)
    hypothesis_id: str = Field(min_length=36, max_length=36)
    from_status: CweHypothesisStatus | None = None
    to_status: CweHypothesisStatus
    actor: str = Field(min_length=1, max_length=256)
    note: str | None = Field(default=None, max_length=2000)
    created_at: datetime
