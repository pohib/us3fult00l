"""Canonical campaign assessment-stage progress records and transitions."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

StageStatus = Literal["not_started", "in_progress", "completed", "skipped"]
StageEventType = Literal["started", "completed", "skipped", "reopened"]

ASSESSMENT_STAGE_IDS = (
    "engagement_setup", "external_reconnaissance", "vulnerability_research",
    "poc_engineering", "initial_access", "internal_reconnaissance",
    "privilege_escalation_research", "persistence_research",
    "post_exploitation_research", "lateral_movement_pivot_research",
    "cleanup_recovery", "reporting",
)


class EngagementStageProgress(BaseModel):
    engagement_id: str = Field(min_length=36, max_length=36)
    stage_id: str
    status: StageStatus = "not_started"
    visit_count: int = Field(default=0, ge=0)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    skipped_at: datetime | None = None
    updated_at: datetime


class EngagementStageEvent(BaseModel):
    event_id: int = Field(ge=1)
    engagement_id: str = Field(min_length=36, max_length=36)
    stage_id: str
    previous_status: StageStatus | None = None
    new_status: StageStatus
    event_type: StageEventType
    actor: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="", max_length=2000)
    created_at: datetime


def validate_stage_id(stage_id: str) -> str:
    value = stage_id.strip()
    if value not in ASSESSMENT_STAGE_IDS:
        raise ValueError(f"Unknown assessment stage: {stage_id}")
    return value


def validate_stage_transition(
    current: StageStatus, action: str
) -> tuple[StageStatus, StageEventType]:
    transitions = {
        ("not_started", "start"): ("in_progress", "started"),
        ("in_progress", "start"): ("in_progress", "started"),
        ("completed", "start"): ("in_progress", "reopened"),
        ("skipped", "start"): ("in_progress", "reopened"),
        ("in_progress", "complete"): ("completed", "completed"),
        ("not_started", "complete"): ("completed", "completed"),
        ("in_progress", "skip"): ("skipped", "skipped"),
        ("not_started", "skip"): ("skipped", "skipped"),
    }
    try:
        return transitions[(current, action)]
    except KeyError as exc:
        raise ValueError(f"Cannot {action} a stage with status '{current}'.") from exc
