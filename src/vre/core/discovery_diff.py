"""Deterministic comparison of immutable campaign Discovery revisions."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def _records_by_key(
    records: object, key_name: str
) -> dict[str, dict[str, Any]]:
    if not isinstance(records, Sequence) or isinstance(records, (str, bytes, bytearray)):
        return {}
    indexed: dict[str, dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, Mapping):
            continue
        key = str(record.get(key_name) or "").strip()
        if key:
            indexed[key] = dict(record)
    return indexed


def _compare_records(
    before: object, after: object, *, key_name: str
) -> dict[str, object]:
    left = _records_by_key(before, key_name)
    right = _records_by_key(after, key_name)
    added_keys = sorted(set(right) - set(left))
    removed_keys = sorted(set(left) - set(right))
    shared_keys = sorted(set(left) & set(right))
    changed = [
        {"id": key, "before": left[key], "after": right[key]}
        for key in shared_keys if left[key] != right[key]
    ]
    return {
        "added": [right[key] for key in added_keys[:500]],
        "removed": [left[key] for key in removed_keys[:500]],
        "changed": changed[:500],
        "added_count": len(added_keys),
        "removed_count": len(removed_keys),
        "changed_count": len(changed),
        "truncated": (
            len(added_keys) > 500 or len(removed_keys) > 500 or len(changed) > 500
        ),
    }


def _planner_records(snapshot: Mapping[str, Any]) -> list[dict[str, Any]]:
    planner = snapshot.get("campaign_operation_candidates")
    candidates = planner.get("candidates") if isinstance(planner, Mapping) else []
    if not isinstance(candidates, Sequence) or isinstance(
        candidates, (str, bytes, bytearray)
    ):
        return []
    records: list[dict[str, Any]] = []
    for item in candidates:
        if not isinstance(item, Mapping):
            continue
        operation_id = str(item.get("operation_id") or "")
        entry_point = str(item.get("entry_point") or "")
        context_key = str(item.get("context_key") or "")
        if operation_id and entry_point and context_key:
            records.append({
                **dict(item),
                "diff_key": f"{operation_id}|{entry_point}|{context_key}",
            })
    return records


def build_campaign_discovery_diff(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> dict[str, object]:
    """Compare two snapshots without inferring vulnerability or execution changes."""
    before_engagement = str(before.get("engagement_id") or "")
    after_engagement = str(after.get("engagement_id") or "")
    if not before_engagement or before_engagement != after_engagement:
        raise ValueError("Discovery snapshots must belong to the same Engagement.")

    before_surface = before.get("attack_surface")
    after_surface = after.get("attack_surface")
    before_nodes = (
        before_surface.get("nodes", []) if isinstance(before_surface, Mapping) else []
    )
    after_nodes = (
        after_surface.get("nodes", []) if isinstance(after_surface, Mapping) else []
    )
    before_edges = (
        before_surface.get("edges", []) if isinstance(before_surface, Mapping) else []
    )
    after_edges = (
        after_surface.get("edges", []) if isinstance(after_surface, Mapping) else []
    )
    before_feedback = before.get("worker_feedback_candidates", [])
    after_feedback = after.get("worker_feedback_candidates", [])
    sections = {
        "assets": _compare_records(before_nodes, after_nodes, key_name="asset_id"),
        "relationships": _compare_records(
            before_edges, after_edges, key_name="relationship_id"
        ),
        "stage_progress": _compare_records(
            before.get("stage_progress", []),
            after.get("stage_progress", []),
            key_name="stage_id",
        ),
        "coverage": _compare_records(
            before.get("coverage", []), after.get("coverage", []), key_name="asset_id"
        ),
        "next_actions": _compare_records(
            before.get("next_actions", []), after.get("next_actions", []),
            key_name="action_id",
        ),
        "worker_feedback_candidates": _compare_records(
            before_feedback, after_feedback, key_name="action_id"
        ),
        "campaign_operations": _compare_records(
            _planner_records(before), _planner_records(after), key_name="diff_key"
        ),
    }
    before_summary = before.get("summary", {})
    after_summary = after.get("summary", {})
    left_summary = before_summary if isinstance(before_summary, Mapping) else {}
    right_summary = after_summary if isinstance(after_summary, Mapping) else {}
    summary_changes = {
        str(key): {"before": left_summary.get(key), "after": right_summary.get(key)}
        for key in sorted(set(left_summary) | set(right_summary))
        if left_summary.get(key) != right_summary.get(key)
    }
    change_count = sum(
        int(section["added_count"])
        + int(section["removed_count"])
        + int(section["changed_count"])
        for section in sections.values()
    ) + len(summary_changes)
    return {
        "engagement_id": before_engagement,
        "sections": sections,
        "summary_changes": summary_changes,
        "change_count": change_count,
        "has_changes": change_count > 0,
        "automatic_task_creation": False,
        "automatic_execution": False,
        "interpretation": (
            "This is a structural comparison of two immutable Discovery snapshots. "
            "Added or changed candidates are planning differences only; they do not "
            "confirm vulnerabilities, authorize actions, create Tasks, or execute tools."
        ),
    }
