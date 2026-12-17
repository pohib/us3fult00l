"""Shared, deployment-aware Worker handoff instructions for CLI Shell and TUI."""

from __future__ import annotations

import os
from urllib.parse import urlparse
from uuid import UUID


def task_reference(task_id: str) -> str:
    """Use a short UUID prefix while preserving readable non-UUID test/import IDs."""
    try:
        return str(UUID(str(task_id)))[:8]
    except (ValueError, TypeError, AttributeError):
        return str(task_id)


def worker_handoff_guide_lines(
    stage_id: str,
    engagement_id: str,
    task_id: str,
    tool_id: str,
    status: str,
    *,
    database_url: str | None = None,
    include_tui: bool = False,
) -> list[str]:
    """Build the same actionable handoff guide for every operator interface."""
    task_ref = task_reference(task_id)
    task_status = str(getattr(status, "value", status))
    lines = [
        f"WORKER HANDOFF GUIDE // {stage_id}",
        f"Task: {task_ref} · Tool: {tool_id} · State: {task_status}",
    ]
    if task_status == "awaiting_operator":
        lines.append(f"Start the Task: task start {task_ref}")
    elif task_status == "awaiting_approval":
        lines.append(f"Approve the Task: task approve {task_ref}")
    elif task_status in {"queued", "running"}:
        lines.append("The Task is queued or already claimed; no additional start action is needed.")
    else:
        lines.append(f"Inspect the current Task state before proceeding: task open {task_ref}")

    configured_database_url = (
        os.environ.get("APTT_DATABASE_URL", "")
        if database_url is None else database_url
    )
    compose_deployment = urlparse(configured_database_url).hostname == "postgres"
    if compose_deployment:
        lines.extend([
            "Deployment: Docker Compose. The 'worker' service is the persistent queue consumer.",
            "Check Worker: docker compose ps worker",
            "Worker logs:  docker compose logs -f worker",
            "Start if stopped: docker compose up -d worker",
            "Run one Task:",
            (
                "  docker compose run --rm worker aptt worker --once "
                f"--engagement-id {engagement_id}"
            ),
        ])
    else:
        lines.extend([
            "Deployment: native/source. Start a persistent Worker in another terminal:",
            f"  aptt worker --engagement-id {engagement_id}",
            "Run at most one queued Task:",
            f"  aptt worker --once --engagement-id {engagement_id}",
        ])
    lines.extend([
        "Monitor progress:        task watch",
        f"Open details/history:     task open {task_ref}",
        f"Inspect lifecycle events: task events {task_ref}",
        f"Inspect normalized data:  task results {task_ref}",
        f"Inspect raw artifacts:    task artifacts {task_ref}",
        (
            f"Inspect errors:           task show {task_ref}; "
            f"check stderr/partial artifacts with 'task artifacts {task_ref}'"
        ),
        f"Cancel:                   task cancel {task_ref}",
        f"Retry after failure:      task retry {task_ref}",
        f"Stage activity:           stage {stage_id} activity",
    ])
    if include_tui:
        lines.extend([
            (
                "TUI Task Manager: Refresh queue, select the Task, and use "
                "Start manually/Approve/Cancel/Retry."
            ),
            "Run Worker once processes one queued Task from the current Engagement.",
            (
                "Task Manager panels show details, normalized results, lifecycle "
                "events, and artifacts."
            ),
        ])
    return lines
