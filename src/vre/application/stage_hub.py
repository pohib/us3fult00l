"""Shared stage-aware Task projection for CLI Shell and TUI Stage Hub."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_STAGE_TOOL_IDS = {
    "external_reconnaissance": frozenset({"nmap", "subfinder", "dnsx", "httpx"}),
    "vulnerability_research": frozenset({"nuclei"}),
    "poc_engineering": frozenset({"poc_operator"}),
}


def task_matches_stage(
    task: Any,
    *,
    stage_id: str,
    operation_ids: set[str] | frozenset[str] | None = None,
) -> bool:
    """Match Tasks to a Stage using persisted attribution or legacy operation/tool data.

    New Tasks carry server-derived aptt_stage metadata. Older Core handoffs
    are matched by their immutable operation ID; pre-Stage-Hub scanner Tasks use
    the known Worker tool-to-stage mapping.
    """
    task_input = getattr(task, "input", {})
    if not isinstance(task_input, Mapping):
        task_input = {}

    stage_metadata = task_input.get("aptt_stage")
    if isinstance(stage_metadata, Mapping):
        attributed_stage = stage_metadata.get("stage_id")
        if isinstance(attributed_stage, str):
            return attributed_stage == stage_id

    lineage = task_input.get("aptt_core_operation")
    if isinstance(lineage, Mapping):
        operation_id = lineage.get("operation_id")
        if isinstance(operation_id, str):
            return operation_id in (operation_ids or set())

    if stage_id == "engagement_setup":
        return True

    return str(getattr(task, "tool_id", "")) in _STAGE_TOOL_IDS.get(
        stage_id, frozenset()
    )
