from __future__ import annotations

import json
from types import SimpleNamespace

from vre.main import _build_parser


def test_cli_exposes_direct_entry_to_all_twelve_stages():
    parser = _build_parser()
    expected = {
        "engagement_setup",
        "external_reconnaissance",
        "vulnerability_research",
        "poc_engineering",
        "initial_access",
        "internal_reconnaissance",
        "privilege_escalation_research",
        "persistence_research",
        "post_exploitation_research",
        "lateral_movement_pivot_research",
        "cleanup_recovery",
        "reporting",
    }
    for stage_id in expected:
        args = parser.parse_args(["stages", "open", stage_id])
        assert args.command == "stages"
        assert args.stage_action == "open"
        assert args.stage_id == stage_id


def test_cli_can_plan_from_active_standalone_context_without_ids():
    parser = _build_parser()
    args = parser.parse_args([
        "operations", "plan", "--operation-id", "network.service_inventory"
    ])
    assert args.command == "operations"
    assert args.operation_action == "plan"
    assert args.engagement_id is None
    assert args.entry_point is None


def test_cli_stages_list_supports_json_output():
    args = _build_parser().parse_args(["stages", "list", "--json"])
    assert args.command == "stages"
    assert args.stage_action == "list"
    assert args.json is True


 
def test_cli_engagement_setup_stage_prepares_standalone_workspace(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.application import context, standalone
    from vre.main import run

    project = SimpleNamespace(name="Standalone Assessments", project_id="project-1")
    engagement = SimpleNamespace(
        name="Standalone · Engagement Setup",
        engagement_id="engagement-1",
        active_stage_id=None,
        status="active",
        assessment_profile="black_box",
        operating_mode="manual",
        execution_impact_profile="low_impact",
        scope_mode="unscoped",
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(project=None, engagement=None)

        def select_stage(self, stage_id):
            assert stage_id == "engagement_setup"
            return SimpleNamespace(engagement=engagement)

    calls = []

    def prepare(stage_id, **kwargs):
        calls.append((stage_id, kwargs))
        return SimpleNamespace(project=project, engagement=engagement)

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(
        standalone, "prepare_standalone_assessment_context", prepare
    )

    run(["stages", "open", "engagement_setup", "--json"])

    result = json.loads(capsys.readouterr().out)
    assert result["stage_id"] == "engagement_setup"
    assert result["project"] == project.name
    assert result["engagement"] == engagement.name
    assert result["engagement_id"] == engagement.engagement_id
    assert calls[0][0] == "engagement_setup"
    assert "Campaigns remain optional" in result["notice"]


def test_cli_operations_list_can_filter_by_any_stage():
    args = _build_parser().parse_args([
        "operations", "list", "--stage", "external_reconnaissance"
    ])
    assert args.command == "operations"
    assert args.operation_action == "list"
    assert args.stage == "external_reconnaissance"


def test_cli_operations_list_maps_lateral_movement_stage_to_core_phase(capsys):
    from vre.main import run

    run(["operations", "list", "--stage", "lateral_movement_pivot_research"])
    operations = json.loads(capsys.readouterr().out)
    assert any(item["operation_id"] == "lateral_movement.path_review" for item in operations)



def test_cli_exposes_campaign_stage_progress_commands() -> None:
    parser = _build_parser()
    progress = parser.parse_args(["stages", "progress", "--json"])
    history = parser.parse_args(["stages", "history", "reporting"])
    start = parser.parse_args(["stages", "start", "external_reconnaissance"])
    complete = parser.parse_args(["stages", "complete", "external_reconnaissance"])
    skip = parser.parse_args(["stages", "skip", "reporting"])

    assert progress.stage_action == "progress" and progress.json is True
    assert history.stage_action == "history" and history.stage_id == "reporting"
    assert start.stage_action == "start"
    assert complete.stage_action == "complete"
    assert skip.stage_action == "skip"


def test_cli_stage_progress_uses_active_engagement_and_returns_all_stages(
    monkeypatch, capsys
) -> None:
    from types import SimpleNamespace

    from vre import storage
    from vre.application import context
    from vre.main import run

    engagement = SimpleNamespace(
        engagement_id="engagement-00000000-0000-0000-000000000001",
        name="Campaign",
        active_stage_id="reporting",
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    records = [
        SimpleNamespace(
            stage_id="external_reconnaissance",
            status="in_progress",
            visit_count=1,
            model_dump=lambda mode="json": {
                "stage_id": "external_reconnaissance",
                "status": "in_progress",
                "visit_count": 1,
            },
        )
    ]
    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(storage, "list_engagement_stage_progress", lambda _id: records)

    run(["stages", "progress", "--json"])

    payload = json.loads(capsys.readouterr().out)
    assert payload["active_stage_id"] == "reporting"
    assert payload["stages"][0]["status"] == "in_progress"


def test_cli_stage_start_records_explicit_operator_transition(monkeypatch, capsys) -> None:
    from types import SimpleNamespace

    from vre import storage
    from vre.application import context
    from vre.main import run

    engagement = SimpleNamespace(
        engagement_id="engagement-00000000-0000-0000-000000000001",
        name="Campaign",
    )
    calls = []

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    def transition(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(model_dump=lambda mode="json": {
            "stage_id": args[1], "status": "in_progress", "visit_count": 1,
        })

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(storage, "transition_engagement_stage", transition)

    run([
        "stages", "start", "external_reconnaissance",
        "--actor", "analyst", "--reason", "Begin recon",
        "--json",
    ])

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "in_progress"
    assert calls[0][0] == (engagement.engagement_id, "external_reconnaissance", "start")
    assert calls[0][1]["actor"] == "analyst"



def test_cli_exposes_operator_acknowledged_poc_execution_lifecycle():
    parser = _build_parser()
    start = parser.parse_args([
        "poc", "start", "00000000-0000-0000-0000-000000000001",
        "--idempotency-key", "assessment-check-01",
        "--acknowledge-risk", "--reason", "Approved diagnostic check",
    ])
    result = parser.parse_args([
        "poc", "result", "00000000-0000-0000-0000-000000000002",
        "--outcome", "succeeded", "--summary", "Expected state observed",
        "--evidence-id", "evidence-000000000001",
    ])
    assert start.poc_action == "start"
    assert start.acknowledge_risk is True
    assert start.revision is None
    assert result.poc_action == "result"
    assert result.evidence_id == ["evidence-000000000001"]


def test_cli_poc_start_creates_attempt_without_executing_source(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.main import run

    calls = []
    attempt = SimpleNamespace(model_dump=lambda mode="json": {
        "attempt_id": "attempt-000000000001", "status": "running",
    })

    def start(*args, **kwargs):
        calls.append((args, kwargs))
        return attempt

    monkeypatch.setattr(poc_engine, "start_poc_execution_attempt", start)
    run([
        "poc", "start", "00000000-0000-0000-0000-000000000001",
        "--idempotency-key", "diagnostic-01", "--acknowledge-risk",
        "--reason", "Approved in-scope diagnostic", "--actor", "analyst",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert payload["source_execution_performed"] is False
    assert payload["operator_execution_required"] is True
    assert payload["attempt"]["status"] == "running"
    assert calls[0][1]["risk_acknowledged"] is True
    assert calls[0][1]["acknowledgement_reason"] == "Approved in-scope diagnostic"


def test_cli_poc_result_records_operator_reported_outcome(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.main import run

    calls = []
    attempt = SimpleNamespace(model_dump=lambda mode="json": {
        "attempt_id": "attempt-000000000001", "status": "succeeded",
    })
    monkeypatch.setattr(
        poc_engine, "record_poc_execution_result",
        lambda attempt_id, **kwargs: (calls.append((attempt_id, kwargs)) or attempt),
    )
    monkeypatch.setattr(poc_engine, "list_poc_execution_events", lambda _id: [])
    run([
        "poc", "result", "attempt-000000000001", "--outcome", "succeeded",
        "--summary", "Expected state observed", "--actor", "analyst",
        "--evidence-id", "evidence-000000000001",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert payload["attempt"]["status"] == "succeeded"
    assert calls[0][0] == "attempt-000000000001"
    assert calls[0][1]["evidence_record_ids"] == ["evidence-000000000001"]
