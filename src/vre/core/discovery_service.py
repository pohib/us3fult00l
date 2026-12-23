"""Persistent, engagement-scoped campaign Discovery refresh service."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from vre.core.campaign_discovery import (
    build_campaign_discovery_snapshot,
    current_worker_feedback_events,
)
from vre.storage import (
    get_engagement,
    list_asset_relationships,
    list_assets,
    list_core_operation_handoffs,
    list_engagement_asset_observations,
    list_engagement_core_operation_refreshes,
    list_engagement_stage_progress,
    resolve_core_task_artifact_evidence,
    save_campaign_discovery_snapshot,
)


def refresh_campaign_discovery_snapshot(
    engagement_id: str,
    *,
    actor: str = "operator",
    inputs_by_operation: Mapping[
        str, Mapping[str, Any] | Sequence[Mapping[str, Any]]
    ] | None = None,
    verified_evidence: Mapping[str, Mapping[str, Any]] | None = None,
    additional_worker_feedback_event: Mapping[str, object] | None = None,
    snapshot_override: Mapping[str, Any] | None = None,
) -> dict[str, object]:
    """Build and persist the current deterministic Discovery projection.

    This service is advisory and read-only with respect to Tasks and tools. It
    loads only engagement-owned records and resolver-verified Evidence. Internal
    Worker callers may supply a projection built from the same trusted loaders
    used by their feedback pipeline; the Engagement ownership check still runs
    before the immutable snapshot is persisted.
    """
    if snapshot_override is not None:
        snapshot = dict(snapshot_override)
        if snapshot.get("engagement_id") != engagement_id:
            raise ValueError(
                "Discovery snapshot override belongs to another Engagement."
            )
    else:
        engagement = get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Discovery Engagement was not found.")
        if engagement.status != "active":
            raise ValueError("Discovery refresh requires an active Engagement.")

        events = list_engagement_core_operation_refreshes(
            engagement_id, limit=200
        )
        if additional_worker_feedback_event is not None:
            events.append(dict(additional_worker_feedback_event))
        trusted_evidence = resolve_core_task_artifact_evidence(engagement_id)
        for category, record in (verified_evidence or {}).items():
            if not isinstance(record, Mapping):
                continue
            current = trusted_evidence.setdefault(
                str(category), {"resolver": "combined_verified_sources", "sources": []}
            )
            sources = current.setdefault("sources", [])
            incoming = record.get("sources", [])
            if isinstance(sources, list) and isinstance(
                incoming, Sequence
            ) and not isinstance(incoming, (str, bytes, bytearray)):
                for source in incoming:
                    if source not in sources:
                        sources.append(source)

        snapshot = build_campaign_discovery_snapshot(
            engagement=engagement.model_dump(mode="json"),
            assets=list_assets(engagement_id),
            observations=list_engagement_asset_observations(engagement_id),
            relationships=list_asset_relationships(engagement_id),
            inputs_by_operation=inputs_by_operation,
            verified_evidence=trusted_evidence,
            worker_feedback_events=current_worker_feedback_events(
                engagement_id=engagement_id,
                events=events,
            ),
            core_operation_handoffs=list_core_operation_handoffs(
                engagement_id, limit=500
            ),
            stage_progress=list_engagement_stage_progress(engagement_id),
        )

    persisted = save_campaign_discovery_snapshot(
        engagement_id, snapshot, created_by=actor
    )
    return {
        **persisted,
        "summary": snapshot["summary"],
        "automatic_task_creation": False,
        "automatic_execution": False,
    }
