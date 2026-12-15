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


 
def test_cli_engagement_setup_stage_does_not_create_standalone_assessment(
    monkeypatch, capsys
):
    from vre.application import context, standalone
    from vre.main import run

    class ContextService:
        def restore(self):
            return SimpleNamespace(project=None, engagement=None)

    def unexpected_standalone_creation(*_args, **_kwargs):
        raise AssertionError("Engagement Setup must not create a standalone assessment")

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(
        standalone,
        "prepare_standalone_assessment_context",
        unexpected_standalone_creation,
    )

    run(["stages", "open", "engagement_setup", "--json"])

    result = json.loads(capsys.readouterr().out)
    assert result["stage_id"] == "engagement_setup"
    assert result["project"] is None
    assert result["engagement"] is None
    assert result["engagement_id"] is None
    assert "aptt campaign start" in result["notice"]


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
