"""Regression tests for stage-aware Task projections."""

from types import SimpleNamespace

from vre.application.stage_hub import task_matches_stage


def test_task_stage_attribution_takes_precedence_over_legacy_tool_mapping() -> None:
    task = SimpleNamespace(
        tool_id="nmap",
        input={"aptt_stage": {"stage_id": "vulnerability_research"}},
    )
    assert task_matches_stage(
        task, stage_id="vulnerability_research", operation_ids={"web.vulnerability_scan"}
    )
    assert not task_matches_stage(
        task, stage_id="external_reconnaissance", operation_ids={"network.service_inventory"}
    )


def test_legacy_core_operation_tasks_are_projected_by_operation_id() -> None:
    task = SimpleNamespace(
        tool_id="nmap",
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
    )
    assert task_matches_stage(
        task, stage_id="external_reconnaissance", operation_ids={"network.service_inventory"}
    )
    assert not task_matches_stage(
        task, stage_id="vulnerability_research", operation_ids={"web.vulnerability_scan"}
    )


def test_legacy_worker_tasks_are_projected_by_tool_stage_mapping() -> None:
    nmap = SimpleNamespace(tool_id="nmap", input={})
    nuclei = SimpleNamespace(tool_id="nuclei", input={})
    poc = SimpleNamespace(tool_id="poc_operator", input={})
    assert task_matches_stage(nmap, stage_id="external_reconnaissance")
    assert task_matches_stage(nuclei, stage_id="vulnerability_research")
    assert task_matches_stage(poc, stage_id="poc_engineering")
    assert not task_matches_stage(nmap, stage_id="vulnerability_research")


def test_engagement_setup_keeps_assessment_wide_task_projection() -> None:
    task = SimpleNamespace(tool_id="custom_tool", input={})
    assert task_matches_stage(task, stage_id="engagement_setup")
