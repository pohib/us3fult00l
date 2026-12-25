from __future__ import annotations

import pytest

from vre.core.tasks import TaskAction
from vre.storage import (
    add_task_dependencies,
    claim_next_task,
    create_engagement,
    create_project,
    create_task,
    list_task_dependencies,
    transition_task_record,
)


def _task(engagement_id: str, key: str):
    return create_task(
        engagement_id=engagement_id,
        task_type="network_discovery",
        target="198.51.100.91",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key=key,
        created_by="dependency-test",
        third_party=False,
    )


def _engagement(name: str):
    project = create_project(f"{name} project")
    return create_engagement(
        project.project_id,
        name,
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )


def test_worker_skips_dependent_task_until_every_prerequisite_succeeds() -> None:
    engagement = _engagement("Dependency scheduler")
    prerequisite = _task(engagement.engagement_id, "dependency-prerequisite")
    dependent = _task(engagement.engagement_id, "dependency-dependent")
    dependencies = add_task_dependencies(
        dependent.task_id, [prerequisite.task_id], actor="operator"
    )

    assert len(dependencies) == 1
    assert dependencies[0]["satisfied"] is False
    assert claim_next_task(
        worker_id="dependency-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    ).task_id == prerequisite.task_id

    claimed = prerequisite.model_copy(
        update={"worker_id": "dependency-worker", "attempt": 1}
    )
    transition_task_record(
        prerequisite.task_id,
        TaskAction.COMPLETE,
        actor="dependency-worker",
        worker_id=claimed.worker_id,
        expected_attempt=claimed.attempt,
        result={"ok": True},
    )
    assert list_task_dependencies(dependent.task_id)[0]["satisfied"] is True
    assert claim_next_task(
        worker_id="dependency-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    ).task_id == dependent.task_id


def test_task_dependencies_reject_cross_engagement_and_duplicates() -> None:
    first = _engagement("Dependency owner")
    second = _engagement("Dependency foreign")
    task = _task(first.engagement_id, "dependency-owner")
    foreign = _task(second.engagement_id, "dependency-foreign")

    with pytest.raises(ValueError, match="same engagement"):
        add_task_dependencies(task.task_id, [foreign.task_id], actor="operator")
    with pytest.raises(ValueError, match="Duplicate prerequisite"):
        add_task_dependencies(
            task.task_id, [foreign.task_id, foreign.task_id], actor="operator"
        )
    assert list_task_dependencies(task.task_id) == []


def test_task_dependencies_reject_self_reference_and_recursive_cycles() -> None:
    engagement = _engagement("Dependency cycle")
    first = _task(engagement.engagement_id, "dependency-cycle-first")
    second = _task(engagement.engagement_id, "dependency-cycle-second")

    with pytest.raises(ValueError, match="itself"):
        add_task_dependencies(first.task_id, [first.task_id], actor="operator")
    add_task_dependencies(first.task_id, [second.task_id], actor="operator")
    with pytest.raises(ValueError, match="cycle"):
        add_task_dependencies(second.task_id, [first.task_id], actor="operator")
    assert list_task_dependencies(second.task_id) == []
