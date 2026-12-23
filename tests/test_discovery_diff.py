from __future__ import annotations

import pytest

from vre.core.discovery_diff import build_campaign_discovery_diff


def _snapshot(
    *, assets=None, edges=None, stages=None, coverage=None, actions=None, operations=None
):
    return {
        "engagement_id": "engagement-00000000-0000-0000-0000-000000000001",
        "attack_surface": {"nodes": assets or [], "edges": edges or []},
        "stage_progress": stages or [],
        "coverage": coverage or [],
        "next_actions": actions or [],
        "worker_feedback_candidates": [],
        "campaign_operation_candidates": {"candidates": operations or []},
        "summary": {"asset_count": len(assets or [])},
    }


def test_discovery_diff_reports_asset_coverage_and_candidate_changes() -> None:
    before = _snapshot(
        assets=[{"asset_id": "asset-1", "domain": "network"}],
        coverage=[{"asset_id": "asset-1", "status": "partial"}],
        actions=[{"action_id": "action-1", "operation_id": "network.inventory"}],
        operations=[{
            "operation_id": "network.inventory",
            "entry_point": "ip",
            "context_key": "context-1",
            "status": "needs_prerequisites",
        }],
    )
    after = _snapshot(
        assets=[
            {"asset_id": "asset-1", "domain": "network"},
            {"asset_id": "asset-2", "domain": "web"},
        ],
        coverage=[{"asset_id": "asset-1", "status": "assessed"}],
        actions=[
            {"action_id": "action-1", "operation_id": "network.inventory"},
            {"action_id": "action-2", "operation_id": "web.application_review"},
        ],
        operations=[{
            "operation_id": "network.inventory",
            "entry_point": "ip",
            "context_key": "context-1",
            "status": "ready_for_analysis",
        }],
    )

    diff = build_campaign_discovery_diff(before, after)

    assert diff["has_changes"] is True
    assert diff["change_count"] == 5
    assert diff["sections"]["assets"]["added"][0]["asset_id"] == "asset-2"
    assert diff["sections"]["coverage"]["changed"][0]["after"]["status"] == "assessed"
    assert diff["sections"]["next_actions"]["added"][0]["action_id"] == "action-2"
    assert (
        diff["sections"]["campaign_operations"]["changed"][0]["after"]["status"]
        == "ready_for_analysis"
    )
    assert diff["automatic_task_creation"] is False
    assert diff["automatic_execution"] is False


def test_discovery_diff_is_empty_for_identical_snapshots() -> None:
    snapshot = _snapshot(assets=[{"asset_id": "asset-1"}])
    diff = build_campaign_discovery_diff(snapshot, snapshot)
    assert diff["has_changes"] is False
    assert diff["change_count"] == 0




def test_discovery_diff_includes_asset_relationships_and_stage_progress() -> None:
    before = _snapshot(
        assets=[{"asset_id": "asset-1", "domain": "network"}],
        edges=[{
            "relationship_id": "relationship-1",
            "source_asset_id": "asset-1",
            "target_asset_id": "asset-2",
            "status": "hypothesized",
        }],
        stages=[{"stage_id": "external_reconnaissance", "status": "in_progress"}],
    )
    after = _snapshot(
        assets=[{"asset_id": "asset-1", "domain": "network"}],
        edges=[{
            "relationship_id": "relationship-1",
            "source_asset_id": "asset-1",
            "target_asset_id": "asset-2",
            "status": "validated",
        }],
        stages=[{"stage_id": "external_reconnaissance", "status": "completed"}],
    )

    diff = build_campaign_discovery_diff(before, after)

    assert diff["change_count"] == 2
    relationship = diff["sections"]["relationships"]["changed"][0]
    assert relationship["after"]["status"] == "validated"
    stage = diff["sections"]["stage_progress"]["changed"][0]
    assert stage["after"]["status"] == "completed"
    assert diff["automatic_task_creation"] is False
    assert diff["automatic_execution"] is False


def test_discovery_diff_rejects_cross_engagement_snapshots() -> None:
    before = _snapshot()
    after = {**before, "engagement_id": "engagement-00000000-0000-0000-0000-000000000002"}
    with pytest.raises(ValueError, match="same Engagement"):
        build_campaign_discovery_diff(before, after)
