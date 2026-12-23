"""Immutable Task attempt history projections over lifecycle events and artifacts."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def _value(record: Any, key: str, default: Any = None) -> Any:
    if isinstance(record, Mapping):
        return record.get(key, default)
    return getattr(record, key, default)


def _attempt_number(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


def build_task_attempt_history(
    *,
    task: Any,
    events: Sequence[Any],
    artifacts: Sequence[Mapping[str, Any]],
    max_events: int = 1000,
) -> dict[str, object]:
    """Project append-only lifecycle events into per-dispatch attempt records."""
    if not 1 <= max_events <= 1000:
        raise ValueError("Task attempt history event bound must be between 1 and 1000.")
    if len(events) > max_events:
        raise ValueError("Task attempt history exceeds the configured event bound.")

    attempts: dict[int, dict[str, Any]] = {}
    ordered_events = sorted(
        events,
        key=lambda item: (
            _value(item, "event_id", 0),
            str(_value(item, "created_at", "")),
        ),
    )
    for event in ordered_events:
        event_type = str(_value(event, "event_type", ""))
        payload = _value(event, "payload", {})
        if not isinstance(payload, Mapping):
            payload = {}
        number = _attempt_number(payload.get("attempt"))
        if number is None:
            continue
        attempt = attempts.setdefault(number, {
            "attempt": number, "status": "unknown", "started_at": None,
            "finished_at": None, "worker_id": None, "events": [],
            "artifacts": [], "error": None, "uncertain": False,
        })
        created_at = _value(event, "created_at")
        attempt["events"].append({
            "event_id": _value(event, "event_id"),
            "event_type": event_type,
            "from_status": _value(event, "from_status"),
            "to_status": _value(event, "to_status"),
            "actor": _value(event, "actor"),
            "created_at": created_at,
            "payload": dict(payload),
        })
        if event_type == "dispatch":
            attempt["status"] = "running"
            attempt["started_at"] = created_at
            attempt["worker_id"] = _value(event, "actor")
        elif event_type in {"complete", "fail", "block", "lease_expired", "confirm_cancel"}:
            attempt["status"] = {
                "complete": "succeeded", "fail": "failed", "block": "blocked",
                "lease_expired": "uncertain", "confirm_cancel": "cancelled",
            }[event_type]
            attempt["finished_at"] = created_at
            attempt["error"] = payload.get("error")
            attempt["uncertain"] = event_type == "lease_expired"
        elif event_type == "retry":
            attempt["retry_requested_at"] = created_at
            attempt["retry_actor"] = _value(event, "actor")

    for artifact in artifacts:
        number = _attempt_number(artifact.get("attempt"))
        if number is None:
            continue
        attempt = attempts.setdefault(number, {
            "attempt": number, "status": "unknown", "started_at": None,
            "finished_at": None, "worker_id": None, "events": [],
            "artifacts": [], "error": None, "uncertain": False,
        })
        attempt["artifacts"].append({
            key: artifact.get(key)
            for key in (
                "artifact_id", "name", "media_type", "sha256", "size_bytes",
                "created_at", "created_by",
            )
            if key in artifact
        })

    ordered_attempts = [attempts[key] for key in sorted(attempts)]
    counts = {
        status: sum(1 for item in ordered_attempts if item["status"] == status)
        for status in ("running", "succeeded", "failed", "blocked", "uncertain", "cancelled")
    }
    return {
        "task_id": _value(task, "task_id"),
        "current_attempt": _value(task, "attempt", 0),
        "attempt_count": len(ordered_attempts),
        "history_complete": len(events) < max_events,
        "event_count": len(events),
        "summary": counts,
        "attempts": ordered_attempts,
    }
