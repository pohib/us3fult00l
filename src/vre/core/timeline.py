"""Unified engagement timeline event model."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

TimelineEventType = Literal[
    "report_saved",
    "task_event",
    "poc_execution",
    "scope_decision",
    "asset_observed",
    "finding_lifecycle",
    "evidence_recorded",
    "attack_path_claimed",
]


class EngagementTimelineEvent(BaseModel):
    """Normalized timeline item from an engagement-owned event source."""

    event_id: str = Field(min_length=1, max_length=128)
    occurred_at: datetime
    event_type: TimelineEventType
    entity_type: str = Field(min_length=1, max_length=64)
    entity_id: str = Field(min_length=1, max_length=128)
    actor: str = Field(min_length=1, max_length=256)
    summary: str = Field(min_length=1, max_length=512)
    details: dict[str, object] = Field(default_factory=dict)
