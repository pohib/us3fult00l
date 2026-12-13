from types import SimpleNamespace

import pytest

from vre.core.task_handoff import handoff_core_operation_plan


def _stored_plan(*, operation_id: str, entry_point: str) -> dict[str, object]:
    return {
        "plan_id": "plan-1",
        "plan_sha256": "a" * 64,
        "operation_id": operation_id,
        "entry_point": entry_point,
        "request": {"inputs": {"session_ref": "session-1"}},
        "plan": {
            "status": "ready_for_analysis",
            "stealth_strategy": {},
            "stealth_strategy_version": 1,
        },
    }


def test_wildcard_core_operation_accepts_post_access_entry_point(monkeypatch) -> None:
    created: dict[str, object] = {}

    def create_task(**kwargs):
        created.update(kwargs)
        return SimpleNamespace(
            model_dump=lambda mode="json": {
                "task_id": "task-1",
                "status": "awaiting_operator",
            }
        )

    monkeypatch.setattr("vre.core.task_handoff.create_task", create_task)

    result = handoff_core_operation_plan(
        engagement_id="engagement-1",
        engagement=SimpleNamespace(status="active"),
        stored_plan=_stored_plan(
            operation_id="internal.environment_review",
            entry_point="post_access_context",
        ),
        target="session-1",
        tool_id="operator-review",
        idempotency_key="handoff-1",
        created_by="operator",
    )

    assert result["task"]["task_id"] == "task-1"
    assert result["plan"]["entry_point"] == "post_access_context"
    assert created["input_data"]["aptt_core_operation"]["entry_point"] == (
        "post_access_context"
    )
    assert result["handoff"]["automatic_execution"] is False


def test_explicit_core_operation_entry_points_remain_restricted(monkeypatch) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("Task creation must not happen for an unsupported entry point.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )

    with pytest.raises(ValueError, match="no longer matches"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=SimpleNamespace(status="active"),
            stored_plan=_stored_plan(
                operation_id="network.service_inventory",
                entry_point="post_access_context",
            ),
            target="192.0.2.10",
            tool_id="nmap",
            idempotency_key="handoff-2",
            created_by="operator",
        )
