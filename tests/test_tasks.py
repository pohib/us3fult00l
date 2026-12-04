import pytest

from vre.core.tasks import (
    TaskAction,
    TaskStatus,
    transition_task,
)


def test_manual_task_waits_for_operator_then_enters_queue() -> None:
    result = transition_task(
        TaskStatus.AWAITING_OPERATOR,
        TaskAction.OPERATOR_START,
    )

    assert result.current is TaskStatus.QUEUED


def test_manual_start_keeps_separate_approval_gate() -> None:
    result = transition_task(
        TaskStatus.AWAITING_OPERATOR,
        TaskAction.OPERATOR_START,
        approval_required=True,
    )

    assert result.current is TaskStatus.AWAITING_APPROVAL


def test_approval_and_worker_dispatch_are_separate_transitions() -> None:
    approved = transition_task(
        TaskStatus.AWAITING_APPROVAL,
        TaskAction.APPROVE,
    )
    dispatched = transition_task(approved.current, TaskAction.DISPATCH)

    assert approved.current is TaskStatus.QUEUED
    assert dispatched.current is TaskStatus.RUNNING


def test_running_cancellation_requires_worker_acknowledgement() -> None:
    requested = transition_task(TaskStatus.RUNNING, TaskAction.CANCEL)
    confirmed = transition_task(
        requested.current,
        TaskAction.CONFIRM_CANCEL,
    )

    assert requested.current is TaskStatus.CANCELLATION_REQUESTED
    assert confirmed.current is TaskStatus.CANCELLED


def test_failed_task_retry_increments_attempt_and_respects_limit() -> None:
    retry = transition_task(
        TaskStatus.FAILED,
        TaskAction.RETRY,
        attempt=1,
        max_attempts=3,
    )

    assert retry.current is TaskStatus.QUEUED
    assert retry.attempt == 1
    dispatched = transition_task(
        retry.current, TaskAction.DISPATCH, attempt=retry.attempt, max_attempts=3
    )
    assert dispatched.attempt == 2

    with pytest.raises(ValueError, match="retry limit"):
        transition_task(
            TaskStatus.FAILED,
            TaskAction.RETRY,
            attempt=3,
            max_attempts=3,
        )


@pytest.mark.parametrize(
    ("status", "action"),
    [
        (TaskStatus.SUCCEEDED, TaskAction.RETRY),
        (TaskStatus.CANCELLED, TaskAction.DISPATCH),
        (TaskStatus.AWAITING_APPROVAL, TaskAction.DISPATCH),
        (TaskStatus.RUNNING, TaskAction.APPROVE),
        (TaskStatus.BLOCKED, TaskAction.DISPATCH),
    ],
)
def test_invalid_task_transitions_are_rejected(
    status: TaskStatus,
    action: TaskAction,
) -> None:
    with pytest.raises(ValueError, match="invalid from status"):
        transition_task(status, action)
