"""Shared stage-aware Task projection for CLI Shell and TUI Stage Hub."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

_STAGE_TOOL_IDS = {
    "external_reconnaissance": frozenset({"nmap", "subfinder", "dnsx", "httpx"}),
    "vulnerability_research": frozenset({"nuclei"}),
    "poc_engineering": frozenset({"poc_operator"}),
}

_ASSESSMENT_WIDE_STAGES = frozenset({"engagement_setup", "reporting"})


@dataclass(frozen=True, slots=True)
class StageActivityProjection:
    """Stage-filtered plans, Tasks and Findings for both operator interfaces."""

    plans: tuple[Any, ...]
    tasks: tuple[Any, ...]
    findings: tuple[Any, ...]
    pocs: tuple[Any, ...]


def _task_finding_ids(task: Any) -> set[str]:
    """Return canonical Finding IDs explicitly bound to a Task."""
    task_input = getattr(task, "input", {})
    if not isinstance(task_input, Mapping):
        return set()
    values = task_input.get("finding_ids", ())
    if isinstance(values, str):
        values = (values,)
    elif not isinstance(values, Sequence):
        values = ()
    identifiers = {
        value.strip()
        for value in values
        if isinstance(value, str) and value.strip()
    }
    single = task_input.get("finding_id")
    if isinstance(single, str) and single.strip():
        identifiers.add(single.strip())
    return identifiers


def project_stage_activity(
    *,
    stage_id: str,
    operations: Sequence[Mapping[str, Any]],
    plans: Sequence[Any],
    tasks: Sequence[Any],
    findings: Sequence[Any],
    pocs: Sequence[Any] = (),
) -> StageActivityProjection:
    """Project shared Engagement records without leaking unrelated stage data."""
    operation_ids = {
        str(item.get("operation_id", ""))
        for item in operations
        if item.get("operation_id")
    }
    assessment_wide = stage_id in _ASSESSMENT_WIDE_STAGES
    stage_plans = (
        tuple(plans)
        if assessment_wide
        else tuple(
            item for item in plans
            if str(
                item.get("operation_id", "")
                if isinstance(item, Mapping)
                else getattr(item, "operation_id", "")
            ) in operation_ids
        )
    )
    stage_tasks = (
        tuple(tasks)
        if assessment_wide
        else tuple(
            item for item in tasks
            if task_matches_stage(
                item, stage_id=stage_id, operation_ids=operation_ids
            )
        )
    )
    if assessment_wide:
        stage_findings = tuple(findings)
    else:
        report_ids = {
            report_id
            for task in stage_tasks
            if isinstance(getattr(task, "result", None), Mapping)
            for report_id in [task.result.get("report_id")]
            if isinstance(report_id, int) and not isinstance(report_id, bool)
        }
        finding_ids = set().union(
            *(_task_finding_ids(task) for task in stage_tasks)
        ) if stage_tasks else set()
        stage_findings = tuple(
            item for item in findings
            if (
                str(getattr(item, "finding_id", "")) in finding_ids
                or getattr(item, "last_report_id", None) in report_ids
            )
        )
    stage_finding_ids = {
        str(getattr(item, "finding_id", ""))
        for item in stage_findings
        if getattr(item, "finding_id", None)
    }
    if stage_finding_ids and not assessment_wide:
        linked_poc_tasks = tuple(
            item for item in tasks
            if (
                str(getattr(item, "tool_id", "")) == "poc_operator"
                and _task_finding_ids(item) & stage_finding_ids
            )
        )
        known_task_ids = {
            str(getattr(item, "task_id", "")) for item in stage_tasks
        }
        stage_tasks = (
            *stage_tasks,
            *(
                item for item in linked_poc_tasks
                if str(getattr(item, "task_id", "")) not in known_task_ids
            ),
        )
    task_poc_ids = {
        str(task.input.get("poc_id"))
        for task in stage_tasks
        if isinstance(getattr(task, "input", None), Mapping)
        and task.input.get("poc_id")
    }
    stage_pocs = (
        tuple(pocs)
        if assessment_wide or stage_id == "poc_engineering"
        else tuple(
            item for item in pocs
            if (
                str(getattr(item, "finding_id", "")) in stage_finding_ids
                or str(getattr(item, "poc_id", "")) in task_poc_ids
            )
        )
    )
    return StageActivityProjection(
        plans=stage_plans,
        tasks=stage_tasks,
        findings=stage_findings,
        pocs=stage_pocs,
    )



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
    if stage_id in _ASSESSMENT_WIDE_STAGES:
        return True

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

    return str(getattr(task, "tool_id", "")) in _STAGE_TOOL_IDS.get(
        stage_id, frozenset()
    )
