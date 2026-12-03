"""Normalized scan and research result models."""

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field


class ServiceFingerprint(BaseModel):
    host: str
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    service: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    cpe: list[str] = Field(default_factory=list)
    source: str = "unknown"


class ScanInput(BaseModel):
    raw_text: str | None = Field(default=None, max_length=2_000_000)
    format: Literal["auto", "nmap", "nmap_xml", "json"] = "auto"
    source_name: str | None = None


class ParseResult(BaseModel):
    parser: str
    services: list[ServiceFingerprint]
    warnings: list[str] = Field(default_factory=list)


class SourceEvidence(BaseModel):
    source: str
    url: str
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    note: str | None = None


class VulnerabilityCandidate(BaseModel):
    cve_id: str
    description: str = ""
    published: str | None = None
    last_modified: str | None = None
    cvss_score: float | None = None
    severity: str | None = None
    affected: Literal["affected", "not_affected", "unknown"] = "unknown"
    kev: bool = False
    public_poc: bool = False
    poc_validated: bool = False
    exploitation_status: Literal["known_exploited", "not_listed", "unknown"] = "unknown"
    confidence: Literal["high", "medium", "low", "unverified"] = "unverified"
    evidence: list[SourceEvidence] = Field(default_factory=list)


class ServiceResearch(BaseModel):
    fingerprint: ServiceFingerprint
    candidates: list[VulnerabilityCandidate] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ResearchReport(BaseModel):
    schema_version: str = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    parser: str
    services: list[ServiceResearch]
    warnings: list[str] = Field(default_factory=list)
    sources_queried: list[str] = Field(default_factory=list)
