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


def test_operator_can_resume_previously_blocked_task() -> None:
    with pytest.raises(ValueError, match="invalid from status"):
        transition_task(TaskStatus.BLOCKED, TaskAction.OPERATOR_START)
    retried = transition_task(TaskStatus.BLOCKED, TaskAction.RETRY, attempt=7)

    assert retried.current is TaskStatus.QUEUED
    assert retried.attempt == 7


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


def test_failed_task_can_be_retried_indefinitely_and_attempt_is_audit_only() -> None:
    status = TaskStatus.FAILED
    attempt = 0

    for expected_attempt in range(1, 8):
        retry = transition_task(status, TaskAction.RETRY, attempt=attempt)
        assert retry.current is TaskStatus.QUEUED
        assert retry.attempt == attempt

        dispatched = transition_task(
            retry.current, TaskAction.DISPATCH, attempt=retry.attempt
        )
        assert dispatched.current is TaskStatus.RUNNING
        assert dispatched.attempt == expected_attempt

        failed = transition_task(
            dispatched.current, TaskAction.FAIL, attempt=dispatched.attempt
        )
        assert failed.current is TaskStatus.FAILED
        status = failed.current
        attempt = failed.attempt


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


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        (TaskAction.OPERATOR_COMPLETE, TaskStatus.SUCCEEDED),
        (TaskAction.OPERATOR_FAIL, TaskStatus.FAILED),
    ],
)
def test_operator_finalizes_only_waiting_operator_tasks(
    action: TaskAction, expected: TaskStatus
) -> None:
    result = transition_task(TaskStatus.AWAITING_OPERATOR, action)
    assert result.current is expected
    with pytest.raises(ValueError, match="invalid from status"):
        transition_task(TaskStatus.QUEUED, action)


def test_operator_can_cancel_only_an_awaiting_poc_task() -> None:
    cancelled = transition_task(
        TaskStatus.AWAITING_OPERATOR, TaskAction.OPERATOR_CANCEL
    )
    assert cancelled.current is TaskStatus.CANCELLED
    with pytest.raises(ValueError, match="invalid from status"):
        transition_task(TaskStatus.QUEUED, TaskAction.OPERATOR_CANCEL)
