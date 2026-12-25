"""Task lifecycle state machine shared by API, CLI, GUI, and workers."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from vre.core.operating import StealthStrategy


class TaskStatus(StrEnum):
    AWAITING_OPERATOR = "awaiting_operator"
    AWAITING_APPROVAL = "awaiting_approval"
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLATION_REQUESTED = "cancellation_requested"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED = "blocked"


class TaskAction(StrEnum):
    OPERATOR_START = "operator_start"
    OPERATOR_COMPLETE = "operator_complete"
    OPERATOR_FAIL = "operator_fail"
    OPERATOR_CANCEL = "operator_cancel"
    APPROVE = "approve"
    DISPATCH = "dispatch"
    BLOCK = "block"
    COMPLETE = "complete"
    FAIL = "fail"
    RETRY = "retry"
    CANCEL = "cancel"
    CONFIRM_CANCEL = "confirm_cancel"


class TaskTransition(BaseModel):
    model_config = ConfigDict(frozen=True)

    previous: TaskStatus
    current: TaskStatus
    action: TaskAction
    attempt: int = Field(ge=0)
    reason: str


def transition_task(
    status: TaskStatus | str,
    action: TaskAction | str,
    *,
    attempt: int = 0,
    approval_required: bool = False,
) -> TaskTransition:
    """Validate one legal task transition; persistence and side effects are external."""
    current = TaskStatus(status)
    requested = TaskAction(action)
    if attempt < 0:
        raise ValueError("Task attempt counter cannot be negative.")

    if requested is TaskAction.OPERATOR_START and current is TaskStatus.AWAITING_OPERATOR:
        next_status = (
            TaskStatus.AWAITING_APPROVAL if approval_required else TaskStatus.QUEUED
        )
        reason = "Operator explicitly started the task."
    elif requested is TaskAction.OPERATOR_COMPLETE and current is TaskStatus.AWAITING_OPERATOR:
        next_status = TaskStatus.SUCCEEDED
        reason = "Operator recorded the PoC execution result."
    elif requested is TaskAction.OPERATOR_FAIL and current is TaskStatus.AWAITING_OPERATOR:
        next_status = TaskStatus.FAILED
        reason = "Operator recorded a failed PoC execution result."
    elif requested is TaskAction.OPERATOR_CANCEL and current is TaskStatus.AWAITING_OPERATOR:
        next_status = TaskStatus.CANCELLED
        reason = "Operator cancelled the linked PoC execution attempt."
    elif requested is TaskAction.APPROVE and current is TaskStatus.AWAITING_APPROVAL:
        next_status = TaskStatus.QUEUED
        reason = "Required operator approval was recorded."
    elif requested is TaskAction.DISPATCH and current is TaskStatus.QUEUED:
        next_status = TaskStatus.RUNNING
        reason = "Worker claimed the queued task."
    elif requested is TaskAction.BLOCK and current in {
        TaskStatus.QUEUED, TaskStatus.RUNNING
    }:
        next_status = TaskStatus.BLOCKED
        reason = "Task was blocked by an execution or engagement-state failure."
    elif requested is TaskAction.COMPLETE and current is TaskStatus.RUNNING:
        next_status = TaskStatus.SUCCEEDED
        reason = "Worker reported successful completion."
    elif requested is TaskAction.FAIL and current is TaskStatus.RUNNING:
        next_status = TaskStatus.FAILED
        reason = "Worker reported task failure."
    elif requested is TaskAction.RETRY and current in {
        TaskStatus.FAILED, TaskStatus.BLOCKED
    }:
        next_status = TaskStatus.QUEUED
        reason = "Task was requeued for an operator-selected retry."
    elif requested is TaskAction.CANCEL and current in {
        TaskStatus.AWAITING_OPERATOR,
        TaskStatus.AWAITING_APPROVAL,
        TaskStatus.QUEUED,
        TaskStatus.FAILED,
        TaskStatus.BLOCKED,
    }:
        next_status = TaskStatus.CANCELLED
        reason = "Task was cancelled before execution or between attempts."
    elif requested is TaskAction.CANCEL and current is TaskStatus.RUNNING:
        next_status = TaskStatus.CANCELLATION_REQUESTED
        reason = "Cancellation was requested; worker must stop and acknowledge."
    elif (
        requested is TaskAction.CONFIRM_CANCEL
        and current is TaskStatus.CANCELLATION_REQUESTED
    ):
        next_status = TaskStatus.CANCELLED
        reason = "Worker acknowledged cancellation."
    else:
        raise ValueError(
            f"Task action '{requested.value}' is invalid from status '{current.value}'."
        )

    next_attempt = attempt + 1 if requested is TaskAction.DISPATCH else attempt
    return TaskTransition(
        previous=current,
        current=next_status,
        action=requested,
        attempt=next_attempt,
        reason=reason,
    )



class TaskRecord(BaseModel):
    """Persistent task snapshot with immutable task identity and lineage."""

    task_id: str = Field(default_factory=lambda: str(uuid4()), min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    task_type: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=2048)
    action: str = Field(min_length=1, max_length=64)
    tool_id: str = Field(min_length=1, max_length=128)
    priority: int = Field(default=50, ge=0, le=100)
    operating_mode: Literal["manual", "assisted", "automated"]
    execution_impact_profile: Literal["passive", "low_impact", "active", "intrusive"]
    stealth_strategy: StealthStrategy = Field(default_factory=StealthStrategy)
    stealth_strategy_version: int = Field(default=1, ge=1)
    status: TaskStatus
    scope_decision_id: str | None = Field(default=None, min_length=36, max_length=36)
    idempotency_key: str = Field(min_length=1, max_length=128)
    input: dict[str, object] = Field(
        default_factory=dict,
        description=(
            "Immutable task inputs. Optional finding_ids links evidence produced by this "
            "task to canonical Findings in the same engagement."
        ),
    )
    result: dict[str, object] | None = None
    error: str | None = None
    attempt: int = Field(default=0, ge=0)
    approval_required: bool = False
    created_by: str = Field(min_length=1, max_length=256)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    started_at: datetime | None = None
    finished_at: datetime | None = None
    worker_id: str | None = None
    lease_expires_at: datetime | None = None
    heartbeat_at: datetime | None = None


class TaskEventRecord(BaseModel):
    """Append-only event describing one task lifecycle transition."""

    event_id: int = Field(ge=1)
    task_id: str = Field(min_length=36, max_length=36)
    event_type: str = Field(min_length=1, max_length=64)
    from_status: TaskStatus | None = None
    to_status: TaskStatus
    actor: str = Field(min_length=1, max_length=256)
    payload: dict[str, object] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
