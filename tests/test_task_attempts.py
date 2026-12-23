from types import SimpleNamespace

import pytest

from vre.core.task_attempts import build_task_attempt_history


def _event(event_id, event_type, attempt, *, actor="worker", status="running", payload=None):
    return SimpleNamespace(
        event_id=event_id, event_type=event_type, from_status=None,
        to_status=status, actor=actor,
        created_at=f"2026-12-24T00:00:{event_id:02d}+00:00",
        payload={"attempt": attempt, **(payload or {})},
    )


def test_attempt_history_groups_retries_and_artifacts_by_worker_dispatch():
    task = SimpleNamespace(task_id="task-1", attempt=2, status="succeeded")
    events = [
        _event(1, "created", 0, status="awaiting_operator"),
        _event(2, "dispatch", 1),
        _event(3, "fail", 1, status="failed", payload={"error": "timeout"}),
        _event(4, "retry", 1, actor="operator", status="queued"),
        _event(5, "dispatch", 2),
        _event(6, "complete", 2, status="succeeded"),
    ]
    artifacts = [
        {"artifact_id": "a1", "attempt": 1, "name": "partial.txt", "sha256": "a"},
        {"artifact_id": "a2", "attempt": 2, "name": "result.xml", "sha256": "b"},
    ]
    result = build_task_attempt_history(task=task, events=events, artifacts=artifacts)
    assert result["attempt_count"] == 2
    assert result["history_complete"] is True
    assert result["summary"]["failed"] == 1
    assert result["summary"]["succeeded"] == 1
    assert result["attempts"][0]["error"] == "timeout"
    assert result["attempts"][0]["retry_actor"] == "operator"
    assert result["attempts"][0]["artifacts"][0]["artifact_id"] == "a1"
    assert result["attempts"][1]["status"] == "succeeded"
    assert result["attempts"][1]["worker_id"] == "worker"


def test_attempt_history_marks_expired_lease_as_uncertain_not_failed():
    task = SimpleNamespace(task_id="task-2", attempt=1, status="failed")
    result = build_task_attempt_history(
        task=task,
        events=[
            _event(1, "dispatch", 1),
            _event(2, "lease_expired", 1, status="failed",
                   payload={"outcome": "uncertain", "automatic_retry": False}),
        ],
        artifacts=[],
    )
    attempt = result["attempts"][0]
    assert attempt["status"] == "uncertain"
    assert attempt["uncertain"] is True
    assert result["summary"]["uncertain"] == 1


def test_attempt_history_rejects_invalid_bound_and_marks_truncated_history():
    task = SimpleNamespace(task_id="task-3", attempt=1, status="running")
    event = _event(1, "dispatch", 1)
    with pytest.raises(ValueError, match="between 1 and 1000"):
        build_task_attempt_history(task=task, events=[event], artifacts=[], max_events=0)
    result = build_task_attempt_history(task=task, events=[event], artifacts=[], max_events=1)
    assert result["history_complete"] is False
