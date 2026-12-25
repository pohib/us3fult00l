from __future__ import annotations

import threading
import time

import pytest

from vre.core.tasks import TaskAction
from vre.storage import (
    _connect,
    add_task_dependencies,
    claim_next_task,
    create_engagement,
    create_project,
    create_task,
    get_engagement_task_dependency_graph,
    list_task_dependencies,
    list_task_events,
    recover_expired_task_leases,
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
    dependent_claim = claim_next_task(
        worker_id="dependency-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    )
    assert dependent_claim.task_id == dependent.task_id
    transition_task_record(
        dependent.task_id,
        TaskAction.COMPLETE,
        actor="dependency-worker",
        worker_id=dependent_claim.worker_id,
        expected_attempt=dependent_claim.attempt,
        result={"ok": True},
    )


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
    transition_task_record(task.task_id, TaskAction.CANCEL, actor="test-cleanup")
    transition_task_record(foreign.task_id, TaskAction.CANCEL, actor="test-cleanup")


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
    transition_task_record(first.task_id, TaskAction.CANCEL, actor="test-cleanup")
    transition_task_record(second.task_id, TaskAction.CANCEL, actor="test-cleanup")



def test_task_dependency_graph_reports_ready_waiting_and_failed_prerequisites() -> None:
    engagement = _engagement("Dependency graph readiness")
    prerequisite = _task(engagement.engagement_id, "graph-prerequisite")
    waiting = _task(engagement.engagement_id, "graph-waiting")
    failed = _task(engagement.engagement_id, "graph-failed")
    ready = _task(engagement.engagement_id, "graph-ready")
    add_task_dependencies(waiting.task_id, [prerequisite.task_id], actor="operator")
    add_task_dependencies(failed.task_id, [prerequisite.task_id], actor="operator")
    transition_task_record(
        prerequisite.task_id, TaskAction.DISPATCH, actor="operator",
        worker_id="graph-worker",
    )
    transition_task_record(
        prerequisite.task_id, TaskAction.FAIL, actor="graph-worker",
        worker_id="graph-worker", expected_attempt=1,
        error="prerequisite failed before dispatch",
    )
    graph = get_engagement_task_dependency_graph(engagement.engagement_id)
    nodes = {item["task_id"]: item for item in graph["nodes"]}
    assert nodes[ready.task_id]["dispatchable"] is True
    assert nodes[waiting.task_id]["has_failed_prerequisite"] is True
    assert nodes[failed.task_id]["has_failed_prerequisite"] is True
    assert graph["summary"]["dependency_count"] == 2
    assert graph["summary"]["ready_queued"] == 1
    assert graph["summary"]["failed_prerequisite_queued"] == 2
    for task in (waiting, failed, ready):
        transition_task_record(task.task_id, TaskAction.CANCEL, actor="test-cleanup")


def test_task_dependency_graph_is_engagement_isolated_and_bounded() -> None:
    first = _engagement("Dependency graph first")
    second = _engagement("Dependency graph second")
    first_task = _task(first.engagement_id, "graph-first-task")
    second_task = _task(second.engagement_id, "graph-second-task")
    graph = get_engagement_task_dependency_graph(first.engagement_id)
    assert [item["task_id"] for item in graph["nodes"]] == [first_task.task_id]
    with pytest.raises(ValueError, match="between 1 and 5000"):
        get_engagement_task_dependency_graph(first.engagement_id, limit=0)
    transition_task_record(first_task.task_id, TaskAction.CANCEL, actor="test-cleanup")
    transition_task_record(second_task.task_id, TaskAction.CANCEL, actor="test-cleanup")

def test_failed_prerequisite_retry_keeps_dependents_queued_until_success() -> None:
    engagement = _engagement("Dependency retry recovery")
    prerequisite = _task(engagement.engagement_id, "retry-prerequisite")
    dependent = _task(engagement.engagement_id, "retry-dependent")
    add_task_dependencies(dependent.task_id, [prerequisite.task_id], actor="operator")

    first_attempt = claim_next_task(
        worker_id="retry-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    )
    assert first_attempt.task_id == prerequisite.task_id
    transition_task_record(
        prerequisite.task_id,
        TaskAction.FAIL,
        actor="retry-worker",
        worker_id="retry-worker",
        expected_attempt=first_attempt.attempt,
        error="transient tool failure",
    )
    failure_event = list_task_events(dependent.task_id)[-1]
    assert failure_event.event_type == "dependency_prerequisite_changed"
    assert failure_event.payload["prerequisite_status"] == "failed"
    assert failure_event.payload["readiness"] == "blocked"

    assert claim_next_task(
        worker_id="retry-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    ) is None
    assert list_task_dependencies(dependent.task_id)[0]["satisfied"] is False

    transition_task_record(
        prerequisite.task_id,
        TaskAction.RETRY,
        actor="operator",
        retry_acknowledged=True,
        retry_reason=(
            "Retry after reviewing the previous attempt for possible external side effects."
        ),
    )
    retry_attempt = claim_next_task(
        worker_id="retry-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    )
    assert retry_attempt.task_id == prerequisite.task_id
    transition_task_record(
        prerequisite.task_id,
        TaskAction.COMPLETE,
        actor="retry-worker",
        worker_id="retry-worker",
        expected_attempt=retry_attempt.attempt,
        result={"ok": True},
    )
    success_event = list_task_events(dependent.task_id)[-1]
    assert success_event.event_type == "dependency_prerequisite_changed"
    assert success_event.payload["prerequisite_status"] == "succeeded"
    assert success_event.payload["readiness"] == "ready"

    assert list_task_dependencies(dependent.task_id)[0]["satisfied"] is True
    dependent_attempt = claim_next_task(
        worker_id="retry-worker",
        actor="worker",
        engagement_id=engagement.engagement_id,
        tool_id="nmap",
    )
    assert dependent_attempt.task_id == dependent.task_id
    transition_task_record(
        dependent.task_id,
        TaskAction.COMPLETE,
        actor="retry-worker",
        worker_id="retry-worker",
        expected_attempt=dependent_attempt.attempt,
        result={"ok": True},
    )


def test_dependency_chain_unlocks_in_topological_order() -> None:
    engagement = _engagement("Dependency chain")
    first = _task(engagement.engagement_id, "chain-first")
    second = _task(engagement.engagement_id, "chain-second")
    third = _task(engagement.engagement_id, "chain-third")
    add_task_dependencies(second.task_id, [first.task_id], actor="operator")
    add_task_dependencies(third.task_id, [second.task_id], actor="operator")

    for expected in (first.task_id, second.task_id, third.task_id):
        claimed = claim_next_task(
            worker_id="chain-worker",
            actor="worker",
            engagement_id=engagement.engagement_id,
            tool_id="nmap",
        )
        assert claimed.task_id == expected
        transition_task_record(
            expected,
            TaskAction.COMPLETE,
            actor="chain-worker",
            worker_id="chain-worker",
            expected_attempt=claimed.attempt,
            result={"ok": True},
        )
    assert all(
        item["satisfied"]
        for task_id in (second.task_id, third.task_id)
        for item in list_task_dependencies(task_id)
    )




def test_worker_claim_waits_for_dependency_graph_mutation_commit() -> None:
    engagement = _engagement("Dependency graph claim race")
    dependent = _task(engagement.engagement_id, "claim-race-dependent")
    prerequisite = _task(engagement.engagement_id, "claim-race-prerequisite")
    started = threading.Event()
    finished = threading.Event()
    result = {}

    def claim():
        started.set()
        result["task"] = claim_next_task(
            worker_id="claim-race-worker",
            actor="claim-race-worker",
            engagement_id=engagement.engagement_id,
        )
        finished.set()

    with _connect() as connection:
        connection.execute(
            "SELECT task_id FROM tasks WHERE task_id = ? FOR UPDATE",
            (dependent.task_id,),
        )
        thread = threading.Thread(target=claim, daemon=True)
        thread.start()
        assert started.wait(2)
        time.sleep(0.1)
        assert not finished.is_set()
        connection.execute(
            "INSERT INTO task_dependencies "
            "(task_id, depends_on_task_id, created_by, created_at) "
            "VALUES (?, ?, ?, NOW())",
            (dependent.task_id, prerequisite.task_id, "claim-race-test"),
        )

    assert finished.wait(5)
    thread.join(timeout=1)
    claimed = result["task"]
    assert claimed is not None
    assert claimed.task_id == prerequisite.task_id
    assert claimed.task_id != dependent.task_id
    transition_task_record(
        claimed.task_id,
        TaskAction.COMPLETE,
        actor="claim-race-worker",
        worker_id="claim-race-worker",
        expected_attempt=claimed.attempt,
        result={"ok": True},
    )
    dependent_claim = claim_next_task(
        worker_id="claim-race-worker",
        actor="claim-race-worker",
        engagement_id=engagement.engagement_id,
    )
    assert dependent_claim is not None
    assert dependent_claim.task_id == dependent.task_id
    transition_task_record(
        dependent_claim.task_id,
        TaskAction.COMPLETE,
        actor="claim-race-worker",
        worker_id="claim-race-worker",
        expected_attempt=dependent_claim.attempt,
        result={"ok": True},
    )



def test_expired_prerequisite_lease_audits_and_keeps_downstream_blocked() -> None:
    engagement = _engagement("Expired dependency lease")
    prerequisite = _task(engagement.engagement_id, "expired-prerequisite")
    dependent = _task(engagement.engagement_id, "expired-dependent")
    add_task_dependencies(dependent.task_id, [prerequisite.task_id], actor="operator")
    claimed = claim_next_task(
        worker_id="expired-dependency-worker",
        actor="expired-dependency-worker",
        engagement_id=engagement.engagement_id,
    )
    assert claimed is not None and claimed.task_id == prerequisite.task_id

    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
            (
                "2000-01-01T00:00:00+00:00",
                prerequisite.task_id,
            ),
        )
    assert recover_expired_task_leases(actor="lease-recovery") == [
        prerequisite.task_id
    ]
    event = list_task_events(dependent.task_id)[-1]
    assert event.event_type == "dependency_prerequisite_changed"
    assert event.payload["prerequisite_status"] == "failed"
    assert event.payload["terminal_failure_count"] == 1
    assert claim_next_task(
        worker_id="expired-dependency-worker",
        actor="expired-dependency-worker",
        engagement_id=engagement.engagement_id,
    ) is None
