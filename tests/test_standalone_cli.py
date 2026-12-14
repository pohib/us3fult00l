from __future__ import annotations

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
