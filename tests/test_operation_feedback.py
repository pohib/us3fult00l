from types import SimpleNamespace

from vre.core import operation_feedback
from vre.core.tasks import TaskStatus


def _completed_task(*, tool_id="nmap", result=None):
    plan = {
        "plan_id": "plan-00000000-0000-0000-0000-000000000001",
        "plan_sha256": "a" * 64,
        "operation_id": "network.service_inventory",
        "entry_point": "ip",
        "request": {
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "inputs": {"target": "192.0.2.10"},
        },
    }
    lineage = {
        "plan_id": plan["plan_id"],
        "plan_sha256": plan["plan_sha256"],
        "operation_id": plan["operation_id"],
        "entry_point": plan["entry_point"],
    }
    task = SimpleNamespace(
        task_id="task-00000000-0000-0000-0000-000000000001",
        engagement_id="engagement-00000000-0000-0000-0000-000000000001",
        status=TaskStatus.SUCCEEDED,
        attempt=3,
        tool_id=tool_id,
        target="192.0.2.10",
        input={"aptt_core_operation": lineage},
        result=result or {"report_id": 41},
    )
    engagement = SimpleNamespace(
        status="active",
        model_dump=lambda mode: {"engagement_id": task.engagement_id},
    )
    task_result = {
        "task_id": task.task_id,
        "status": "succeeded",
        "attempt": task.attempt,
        "result": task.result,
    }
    return task, plan, engagement, task_result


def test_worker_feedback_resolves_target_bound_report_and_deduplicates_candidates(
    monkeypatch,
):
    task, plan, engagement, task_result = _completed_task()
    captured = {}
    monkeypatch.setattr(operation_feedback, "get_task", lambda _id: task)
    monkeypatch.setattr(
        operation_feedback, "get_core_operation_plan", lambda _engagement, _plan: plan
    )
    monkeypatch.setattr(operation_feedback, "list_tasks", lambda _engagement, limit: [task])
    monkeypatch.setattr(
        operation_feedback, "list_core_operation_task_results",
        lambda _engagement, _plan: [task_result],
    )
    monkeypatch.setattr(
        operation_feedback, "get_engagement", lambda _engagement: engagement
    )

    def resolve(_engagement, sources, **_loaders):
        captured["sources"] = list(sources)
        return {
            "network.hosts": {
                "resolver": "engagement_network_report",
                "sources": [{"target": task.target, "integrity_verified": True}],
            }
        }

    monkeypatch.setattr(
        operation_feedback, "resolve_core_evidence_sources", resolve
    )
    monkeypatch.setattr(
        operation_feedback, "resolve_core_task_artifact_evidence", lambda _id: {}
    )

    def build(**kwargs):
        captured["inputs"] = kwargs["inputs_by_operation"]
        captured["verified"] = kwargs["verified_evidence"]
        candidate = {
            "operation_id": "network.service_inventory",
            "title": "Network service inventory",
            "domain": "network",
            "phase": "external_reconnaissance",
            "entry_point": "ip",
            "status": "ready_for_analysis",
            "missing_prerequisites": [],
            "operator_input_requests": [],
            "suggested_branches": [],
            "forward_candidates": [],
            "expected_evidence": ["network.hosts"],
            "plan": {"large": "omitted from event snapshot"},
        }
        return {
            "summary": {"operation_count": 1, "ready_count": 1},
            "ready_operations": ["network.service_inventory"],
            "candidates": [candidate, candidate],
        }

    monkeypatch.setattr(
        operation_feedback, "build_campaign_operation_candidates", build
    )

    def record(*args, **kwargs):
        captured["event_type"] = kwargs["event_type"]
        captured["payload"] = kwargs["payload"]
        return {"event_id": 7, "duplicate": False, **captured}

    monkeypatch.setattr(
        operation_feedback, "record_core_operation_refresh_event", record
    )

    result = operation_feedback.refresh_core_operation_candidates_after_task(
        task.task_id, actor="worker-test"
    )

    assert result["event_id"] == 7
    assert captured["sources"] == [{
        "source_type": "network_report_artifact",
        "source_id": "41",
        "target": "192.0.2.10",
    }]
    assert captured["inputs"]["network.service_inventory"] == {
        "entry_point": "ip",
        "target": "192.0.2.10",
    }
    assert captured["verified"]["network.hosts"]["sources"][0]["integrity_verified"]
    assert captured["event_type"] == "core_operation_candidates_refreshed"
    assert len(captured["payload"]["candidates"]) == 1
    assert "plan" not in captured["payload"]["candidates"][0]
    assert captured["payload"]["automatic_task_creation"] is False
    assert captured["payload"]["automatic_execution"] is False


def test_worker_feedback_does_not_promote_unreviewed_task_artifacts(monkeypatch):
    task, plan, engagement, task_result = _completed_task(
        tool_id="subfinder",
        result={"observations": 12, "artifact": "subfinder.jsonl"},
    )
    captured = {}
    monkeypatch.setattr(operation_feedback, "get_task", lambda _id: task)
    monkeypatch.setattr(
        operation_feedback, "get_core_operation_plan", lambda _engagement, _plan: plan
    )
    monkeypatch.setattr(operation_feedback, "list_tasks", lambda _engagement, limit: [task])
    monkeypatch.setattr(
        operation_feedback, "list_core_operation_task_results",
        lambda _engagement, _plan: [task_result],
    )
    monkeypatch.setattr(
        operation_feedback, "get_engagement", lambda _engagement: engagement
    )
    monkeypatch.setattr(
        operation_feedback, "resolve_core_evidence_sources",
        lambda _engagement, sources, **_loaders: {},
    )
    monkeypatch.setattr(
        operation_feedback, "resolve_core_task_artifact_evidence",
        lambda _id: {},
    )
    monkeypatch.setattr(
        operation_feedback,
        "build_campaign_operation_candidates",
        lambda **kwargs: (
            captured.update(kwargs)
            or {"summary": {}, "ready_operations": [], "candidates": []}
        ),
    )
    monkeypatch.setattr(
        operation_feedback,
        "record_core_operation_refresh_event",
        lambda *_args, **kwargs: {"event_type": kwargs["event_type"], **kwargs},
    )

    result = operation_feedback.refresh_core_operation_candidates_after_task(
        task.task_id, actor="worker-test"
    )

    assert result["event_type"] == "core_operation_candidates_refreshed"
    assert captured["verified_evidence"] == {}
    assert captured["evidence"] == ()


def test_worker_feedback_records_refresh_failure_without_failing_task(monkeypatch):
    task, plan, engagement, task_result = _completed_task()
    captured = {}
    monkeypatch.setattr(operation_feedback, "get_task", lambda _id: task)
    monkeypatch.setattr(
        operation_feedback, "get_core_operation_plan", lambda _engagement, _plan: plan
    )
    monkeypatch.setattr(operation_feedback, "list_tasks", lambda _engagement, limit: [task])
    monkeypatch.setattr(
        operation_feedback, "list_core_operation_task_results",
        lambda _engagement, _plan: [task_result],
    )
    monkeypatch.setattr(
        operation_feedback, "get_engagement", lambda _engagement: engagement
    )
    monkeypatch.setattr(
        operation_feedback,
        "resolve_core_evidence_sources",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError("report integrity mismatch")),
    )
    monkeypatch.setattr(
        operation_feedback, "resolve_core_task_artifact_evidence", lambda _id: {}
    )
    monkeypatch.setattr(
        operation_feedback,
        "record_core_operation_refresh_event",
        lambda *_args, **kwargs: captured.update(kwargs) or kwargs,
    )

    result = operation_feedback.refresh_core_operation_candidates_after_task(
        task.task_id, actor="worker-test"
    )

    assert result["event_type"] == "core_operation_candidates_refresh_failed"
    assert "report integrity mismatch" in result["payload"]["error"]
    assert task.status is TaskStatus.SUCCEEDED


def test_worker_feedback_ignores_tasks_without_core_operation_lineage(monkeypatch):
    task, _plan, _engagement, _result = _completed_task()
    task.input = {}
    monkeypatch.setattr(operation_feedback, "get_task", lambda _id: task)
    monkeypatch.setattr(
        operation_feedback,
        "record_core_operation_refresh_event",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("unexpected event")),
    )

    assert operation_feedback.refresh_core_operation_candidates_after_task(
        task.task_id, actor="worker-test"
    ) is None
