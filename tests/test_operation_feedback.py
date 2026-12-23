from types import SimpleNamespace

import pytest

from vre.core import operation_feedback
from vre.core.tasks import TaskStatus


@pytest.fixture(autouse=True)
def _stub_discovery_snapshot_persistence(monkeypatch):
    from vre.core import discovery_service

    monkeypatch.setattr(
        discovery_service,
        "refresh_campaign_discovery_snapshot",
        lambda engagement_id, *, actor="operator", snapshot_override=None, **_kwargs: {
            "snapshot_id": "snapshot-test",
            "engagement_id": engagement_id,
            "revision": 1,
            "snapshot_sha256": "a" * 64,
            "duplicate": False,
            "snapshot": dict(snapshot_override or {}),
            "summary": (snapshot_override or {}).get("summary", {}),
        },
    )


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
    second_plan = {
        **plan,
        "plan_id": "plan-00000000-0000-0000-0000-000000000002",
        "plan_sha256": "b" * 64,
        "request": {
            **plan["request"],
            "inputs": {"target": "192.0.2.11"},
        },
    }
    second_task_id = "task-00000000-0000-0000-0000-000000000002"
    second_task = SimpleNamespace(
        task_id=second_task_id,
        engagement_id=task.engagement_id,
        status=TaskStatus.SUCCEEDED,
        attempt=1,
        tool_id="subfinder",
        target="192.0.2.11",
        input={"aptt_core_operation": {
            "plan_id": second_plan["plan_id"],
            "plan_sha256": second_plan["plan_sha256"],
            "operation_id": second_plan["operation_id"],
            "entry_point": second_plan["entry_point"],
        }},
        result={},
    )
    second_task_result = {
        "task_id": second_task_id,
        "status": "succeeded",
        "attempt": 1,
        "result": {},
    }
    monkeypatch.setattr(
        operation_feedback, "list_tasks",
        lambda _engagement, limit: [task, second_task],
    )
    monkeypatch.setattr(
        operation_feedback, "list_core_operation_task_results",
        lambda _engagement, plan_id: (
            [
                {
                    **task_result,
                    "attempt": task.attempt - 1,
                    "result": {"report_id": 40},
                },
                task_result,
            ]
            if plan_id == plan["plan_id"] else [second_task_result]
        ),
    )
    monkeypatch.setattr(
        operation_feedback, "get_core_operation_plan",
        lambda _engagement, plan_id: (
            plan if plan_id == plan["plan_id"] else second_plan
        ),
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
    monkeypatch.setattr(operation_feedback, "list_assets", lambda _id: [{"asset_id": "asset-1"}])
    monkeypatch.setattr(operation_feedback, "list_engagement_asset_observations", lambda _id: [])
    monkeypatch.setattr(operation_feedback, "list_asset_relationships", lambda _id: [])
    monkeypatch.setattr(operation_feedback, "list_engagement_stage_progress", lambda _id: [])
    monkeypatch.setattr(operation_feedback, "list_core_operations", lambda: [])
    monkeypatch.setattr(
        operation_feedback, "list_all_engagement_core_operation_refreshes",
        lambda _id, max_events=10_000: [],
    )
    monkeypatch.setattr(
        operation_feedback, "list_all_engagement_core_operation_handoffs",
        lambda _id, max_events=10_000: [
            {"handoff_id": f"handoff-{index}"} for index in range(501)
        ],
    )
    monkeypatch.setattr(
        operation_feedback, "build_campaign_discovery_snapshot",
        lambda **kwargs: (
            captured.update({
                "worker_feedback_events": kwargs.get("worker_feedback_events"),
                "core_operation_handoffs": kwargs.get("core_operation_handoffs"),
            }) or {
                "summary": {"asset_count": 1, "coverage_gap_count": 1},
                "coverage": [{"asset_id": "asset-1", "status": "partial", "gap_id": "gap-1"}],
                "next_actions": [],
                "worker_feedback_candidates": [{
                    "action_id": "action-1",
                    "kind": "worker_feedback_candidate",
                    "operation_id": "network.service_inventory",
                    "title": "Follow-up",
                    "planner_status": "ready_for_analysis",
                    "missing_prerequisites": [],
                    "lifecycle_status": "awaiting_operator",
                    "handoff": {"task_id": "follow-up-task"},
                    "worker_feedback": {"candidate_key": "candidate-1"},
                    "requires_operator_selection": True,
                }],
            }
        ),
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
        task.task_id, actor="worker-test", refresh_revision="review-123"
    )

    assert result["event_id"] == 7
    assert captured["sources"] == [{
        "source_type": "network_report_artifact",
        "source_id": "41",
        "target": "192.0.2.10",
    }]
    assert captured["inputs"]["network.service_inventory"] == [
        {"entry_point": "ip", "target": "192.0.2.10"},
        {"entry_point": "ip", "target": "192.0.2.11"},
    ]
    assert captured["verified"]["network.hosts"]["sources"][0]["integrity_verified"]
    assert captured["event_type"] == "core_operation_candidates_refreshed"
    assert len(captured["payload"]["candidates"]) == 1
    assert "plan" not in captured["payload"]["candidates"][0]
    assert captured["payload"]["automatic_task_creation"] is False
    assert captured["payload"]["automatic_execution"] is False
    assert captured["payload"]["discovery_refresh"]["status"] == "refreshed"
    assert captured["payload"]["discovery_refresh"]["summary"]["asset_count"] == 1
    projected_feedback = captured["payload"]["discovery_refresh"]["worker_feedback_candidates"]
    assert projected_feedback[0]["lifecycle_status"] == "awaiting_operator"
    assert projected_feedback[0]["handoff"]["task_id"] == "follow-up-task"
    assert len(captured["worker_feedback_events"]) == 1
    assert captured["worker_feedback_events"][0]["payload"]["source_attempt"] == task.attempt
    assert len(captured["core_operation_handoffs"]) == 501
    assert captured["core_operation_handoffs"][0]["handoff_id"] == "handoff-0"
    assert captured["core_operation_handoffs"][-1]["handoff_id"] == "handoff-500"
    assert captured["payload"]["refresh_key"].endswith(":review:review-123")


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
    monkeypatch.setattr(operation_feedback, "get_report", lambda _id: None)
    monkeypatch.setattr(
        operation_feedback, "resolve_core_task_artifact_evidence", lambda _id: {}
    )
    monkeypatch.setattr(
        operation_feedback,
        "build_campaign_operation_candidates",
        lambda **_kwargs: {"summary": {}, "ready_operations": [], "candidates": []},
    )
    monkeypatch.setattr(
        operation_feedback,
        "record_core_operation_refresh_event",
        lambda *_args, **kwargs: captured.update(kwargs) or kwargs,
    )

    result = operation_feedback.refresh_core_operation_candidates_after_task(
        task.task_id, actor="worker-test"
    )

    assert result["event_type"] == "core_operation_candidates_refreshed"
    assert result["payload"]["candidate_count"] == 0
    assert result["payload"]["source_resolution_warning_count"] == 1
    warning = result["payload"]["rejected_report_sources"][0]
    assert warning["evidence_promoted"] is False
    assert "report integrity mismatch" in warning["reason"]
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


def test_worker_feedback_uses_lineage_checked_normalized_report_when_raw_source_is_missing(
    monkeypatch,
):
    task, plan, engagement, task_result = _completed_task()
    task.result["parsed"] = {
        "hosts": [{"address": "192.0.2.10"}],
        "services": [{
            "host": "192.0.2.10", "port": 443, "protocol": "tcp",
            "service": "https",
        }],
    }
    task_result["result"] = task.result
    report = {
        "report_id": 41,
        "engagement_id": task.engagement_id,
        "origin_task_id": task.task_id,
        "origin_task_attempt": task.attempt,
        "parser": "nmap_xml",
        "hosts": [{"address": "192.0.2.10"}],
        "services": [{
            "fingerprint": {
                "host": "192.0.2.10", "port": 443, "protocol": "tcp",
                "service": "https",
            },
        }],
    }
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
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            ValueError("Network report evidence was not found in this engagement.")
        ),
    )
    monkeypatch.setattr(operation_feedback, "get_report", lambda _id: report)
    monkeypatch.setattr(
        operation_feedback, "resolve_core_task_artifact_evidence", lambda _id: {}
    )
    monkeypatch.setattr(
        operation_feedback,
        "build_campaign_operation_candidates",
        lambda **kwargs: (
            captured.update(kwargs)
            or {"summary": {"ready_count": 0}, "ready_operations": [], "candidates": []}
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
    assert set(captured["verified_evidence"]) == {"network.hosts", "network.services"}
    provenance = captured["verified_evidence"]["network.services"]["sources"][0]
    assert provenance["task_id"] == task.task_id
    assert provenance["raw_source_integrity_verified"] is False
    assert result["payload"]["normalized_report_fallbacks"][0]["report_id"] == "41"
    assert result["payload"]["rejected_report_sources"] == []


def test_source_input_bindings_exclude_secrets_and_untyped_values() -> None:
    from vre.core.operation_feedback import _source_input_bindings

    operation = {
        "prerequisites": [
            {"kind": "input", "key": "base_url", "asset_types": ["url"]},
            {"kind": "input", "key": "source_ref", "asset_types": ["source_repository"]},
            {"kind": "input", "key": "api_token", "asset_types": ["url"]},
            {"kind": "input", "key": "untyped_context"},
        ],
    }
    bindings = _source_input_bindings(
        operation,
        {
            "base_url": "https://example.test/api",
            "source_ref": "https://user:password@example.test/repo",
            "api_token": "do-not-copy",
            "untyped_context": "also-do-not-copy",
        },
    )
    assert bindings == {
        "base_url": {"value": "https://example.test/api", "asset_types": ["url"]},
    }

    signed = _source_input_bindings(
        operation,
        {"base_url": "https://example.test/api?%61ccess_token=secret"},
    )
    assert signed == {}


def test_source_input_bindings_reject_api_keys_and_session_material() -> None:
    from vre.core.operation_feedback import _source_input_bindings

    operation = {
        "prerequisites": [
            {"kind": "input", "key": "api_key", "asset_types": ["url"]},
            {"kind": "input", "key": "client_secret", "asset_types": ["url"]},
            {"kind": "input", "key": "session_cookie", "asset_types": ["url"]},
            {"kind": "input", "key": "base_url", "asset_types": ["url"]},
        ],
    }
    assert _source_input_bindings(
        operation,
        {
            "api_key": "do-not-copy",
            "client_secret": "do-not-copy",
            "session_cookie": "do-not-copy",
            "base_url": "https://example.test/api?api_key=secret",
        },
    ) == {}


def test_source_input_bindings_rejects_cookie_and_bearer_query_parameters() -> None:
    from vre.core.operation_feedback import _source_input_bindings

    operation = {
        "prerequisites": [
            {"kind": "input", "key": "base_url", "asset_types": ["url"]},
        ],
    }
    for value in (
        "https://example.test/api?session=secret",
        "https://example.test/api?cookie=secret",
        "https://example.test/api?bearer=secret",
    ):
        assert _source_input_bindings(operation, {"base_url": value}) == {}
