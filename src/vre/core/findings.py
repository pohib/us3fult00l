"""Engagement-scoped finding identity and lifecycle records."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from vre.core.models import Finding

FindingStatus = Literal["new", "confirmed", "false_positive", "accepted", "fixed"]


def stable_finding_id(finding: Finding) -> str:
    """Deduplicate exact CVE/target matches across scanners; keep other findings source-specific."""
    cve_ids = sorted({item.strip().upper() for item in finding.cve_ids if item.strip()})
    if cve_ids and (finding.host or finding.matched_at):
        identity = {
            "vulnerability_ids": cve_ids,
            "host": (finding.host or "").strip().lower(),
            "port": finding.port,
            "matched_at": (
                (finding.matched_at or "").strip().lower() if not finding.host else ""
            ),
        }
    else:
        identity = {
            "source": finding.source.strip().lower(),
            "scanner_id": (
                finding.template_id
                or finding.matcher_name
                or finding.finding_id
                or finding.title
            ).strip().lower(),
            "host": (finding.host or "").strip().lower(),
            "port": finding.port,
            "matched_at": (finding.matched_at or "").strip(),
            "cve_ids": cve_ids,
            "cwe_ids": sorted(set(item.upper() for item in finding.cwe_ids)),
        }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:24]


class EngagementFindingRecord(BaseModel):
    """One finding tracked across reports within a single engagement."""

    engagement_id: str = Field(min_length=36, max_length=36)
    finding_id: str = Field(min_length=24, max_length=24)
    finding: Finding
    status: FindingStatus = "new"
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    occurrence_count: int = Field(ge=1)
    last_report_id: int = Field(ge=1)


class FindingEventRecord(BaseModel):
    """Append-only audit event for a finding lifecycle transition."""

    event_id: int = Field(ge=1)
    engagement_id: str = Field(min_length=36, max_length=36)
    finding_id: str = Field(min_length=24, max_length=24)
    from_status: FindingStatus | None = None
    to_status: FindingStatus
    actor: str = Field(min_length=1, max_length=256)
    note: str | None = Field(default=None, max_length=2000)
    created_at: datetime
