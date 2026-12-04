"""Task lifecycle state machine shared by API, CLI, GUI, and workers."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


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
    APPROVE = "approve"
    DISPATCH = "dispatch"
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
    max_attempts: int = 1,
    approval_required: bool = False,
) -> TaskTransition:
    """Validate one legal task transition; persistence and side effects are external."""
    current = TaskStatus(status)
    requested = TaskAction(action)
    if attempt < 0 or max_attempts < 1 or attempt > max_attempts:
        raise ValueError("Task attempt counters are outside the configured bounds.")

    if requested is TaskAction.OPERATOR_START and current is TaskStatus.AWAITING_OPERATOR:
        next_status = (
            TaskStatus.AWAITING_APPROVAL if approval_required else TaskStatus.QUEUED
        )
        reason = "Operator explicitly started the task."
    elif requested is TaskAction.APPROVE and current is TaskStatus.AWAITING_APPROVAL:
        next_status = TaskStatus.QUEUED
        reason = "Required operator approval was recorded."
    elif requested is TaskAction.DISPATCH and current is TaskStatus.QUEUED:
        next_status = TaskStatus.RUNNING
        reason = "Worker claimed the queued task."
    elif requested is TaskAction.COMPLETE and current in {
        TaskStatus.RUNNING,
        TaskStatus.CANCELLATION_REQUESTED,
    }:
        next_status = TaskStatus.SUCCEEDED
        reason = "Worker reported successful completion."
    elif requested is TaskAction.FAIL and current in {
        TaskStatus.RUNNING,
        TaskStatus.CANCELLATION_REQUESTED,
    }:
        next_status = TaskStatus.FAILED
        reason = "Worker reported task failure."
    elif requested is TaskAction.RETRY and current is TaskStatus.FAILED:
        if attempt >= max_attempts:
            raise ValueError("Task retry limit has been reached.")
        next_status = TaskStatus.QUEUED
        reason = "Task was requeued for an allowed retry."
    elif requested is TaskAction.CANCEL and current in {
        TaskStatus.AWAITING_OPERATOR,
        TaskStatus.AWAITING_APPROVAL,
        TaskStatus.QUEUED,
        TaskStatus.FAILED,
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

    next_attempt = attempt + 1 if requested is TaskAction.RETRY else attempt
    return TaskTransition(
        previous=current,
        current=next_status,
        action=requested,
        attempt=next_attempt,
        reason=reason,
    )
