from __future__ import annotations

import pytest

from vre.core.discovery_service import refresh_campaign_discovery_snapshot
from vre.storage import (
    create_engagement,
    create_project,
    get_latest_campaign_discovery_snapshot,
    list_campaign_discovery_snapshots,
    set_engagement_status,
)


def test_discovery_refresh_persists_deduplicated_revisions() -> None:
    project = create_project("Discovery service persistence")
    engagement = create_engagement(project.project_id, "Discovery service")

    first = refresh_campaign_discovery_snapshot(
        engagement.engagement_id, actor="test-operator"
    )
    assert first["revision"] == 1
    assert first["duplicate"] is False
    assert first["snapshot"]["engagement_id"] == engagement.engagement_id
    assert first["summary"]["asset_count"] == 0
    assert first["automatic_task_creation"] is False
    assert first["automatic_execution"] is False

    repeated = refresh_campaign_discovery_snapshot(
        engagement.engagement_id, actor="test-operator"
    )
    assert repeated["snapshot_id"] == first["snapshot_id"]
    assert repeated["revision"] == 1
    assert repeated["duplicate"] is True

    history = list_campaign_discovery_snapshots(engagement.engagement_id)
    latest = get_latest_campaign_discovery_snapshot(engagement.engagement_id)
    assert len(history) == 1
    assert latest["snapshot_sha256"] == first["snapshot_sha256"]
    assert latest["snapshot"] == first["snapshot"]



def test_worker_discovery_projection_override_is_engagement_bound_and_persisted() -> None:
    project = create_project("Worker Discovery projection")
    engagement = create_engagement(project.project_id, "Worker Discovery projection")
    snapshot = {
        "engagement_id": engagement.engagement_id,
        "summary": {"asset_count": 1, "coverage_gap_count": 2},
        "coverage": [{"asset_id": "asset-1", "status": "partial"}],
        "next_actions": [],
        "worker_feedback_candidates": [],
        "campaign_operation_candidates": {"candidates": []},
        "automatic_task_creation": False,
        "automatic_execution": False,
    }

    persisted = refresh_campaign_discovery_snapshot(
        engagement.engagement_id,
        actor="worker",
        snapshot_override=snapshot,
    )
    assert persisted["revision"] == 1
    assert persisted["snapshot"] == snapshot
    assert persisted["summary"]["coverage_gap_count"] == 2

    with pytest.raises(ValueError, match="another Engagement"):
        refresh_campaign_discovery_snapshot(
            engagement.engagement_id,
            snapshot_override={
                **snapshot,
                "engagement_id": "engagement-00000000-0000-0000-0000-000000000099",
            },
        )

def test_discovery_refresh_rejects_closed_engagement() -> None:
    project = create_project("Closed Discovery service")
    engagement = create_engagement(project.project_id, "Closed Discovery service")
    set_engagement_status(engagement.engagement_id, "closed")

    with pytest.raises(ValueError, match="active Engagement"):
        refresh_campaign_discovery_snapshot(engagement.engagement_id)



def test_discovery_refresh_history_uses_complete_keyset_pagination(monkeypatch) -> None:
    from vre import storage

    all_events = [
        {"event_id": event_id, "task_id": f"task-{event_id}"}
        for event_id in range(475, 0, -1)
    ]
    requested_cursors = []

    def fake_page(_engagement_id, *, limit=200, before_event_id=None):
        requested_cursors.append(before_event_id)
        eligible = [
            event for event in all_events
            if before_event_id is None or event["event_id"] < before_event_id
        ]
        return eligible[:limit]

    monkeypatch.setattr(storage, "list_engagement_core_operation_refreshes", fake_page)
    events = storage.list_all_engagement_core_operation_refreshes("engagement-test")

    assert len(events) == 475
    assert [event["event_id"] for event in events] == list(range(475, 0, -1))
    assert requested_cursors == [None, 276, 76]


def test_discovery_refresh_history_fails_closed_at_safety_bound(monkeypatch) -> None:
    from vre import storage

    def fake_page(_engagement_id, *, limit=200, before_event_id=None):
        start = before_event_id - 1 if before_event_id is not None else 10_000
        return [
            {"event_id": start - index}
            for index in range(limit)
        ]

    monkeypatch.setattr(storage, "list_engagement_core_operation_refreshes", fake_page)
    with pytest.raises(ValueError, match="exceeds the 250-event safety bound"):
        storage.list_all_engagement_core_operation_refreshes(
            "engagement-test", max_events=250
        )
