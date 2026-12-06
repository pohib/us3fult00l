"""Engagement-wide deterministic follow-up planning over canonical evidence gaps."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any


_PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_engagement_follow_up_plan(
    *,
    engagement: Mapping[str, Any],
    gaps: Sequence[Mapping[str, Any]],
    recommendations: Sequence[Mapping[str, Any]],
) -> dict[str, object]:
    """Correlate source-specific recommendations with canonical engagement gaps.

    This projection is read-only. It does not create tasks, authorize targets,
    dispatch tools, resolve gaps, confirm findings, or create graph edges.
    """
    recommendation_index: dict[str, list[dict[str, Any]]] = {}
    for raw in recommendations:
        gap_id = raw.get("evidence_gap_id")
        if not isinstance(gap_id, str) or not gap_id:
            continue
        recommendation_index.setdefault(gap_id, []).append(dict(raw))

    actions: list[dict[str, object]] = []
    status_counts: Counter[str] = Counter()
    for gap in gaps:
        gap_id = str(gap.get("gap_id") or "")
        if not gap_id:
            continue
        status = str(gap.get("status") or "unresolved")
        status_counts[status] += 1
        candidates = recommendation_index.get(gap_id, [])
        candidates.sort(key=lambda item: (
            _PRIORITY_ORDER.get(str(item.get("priority") or "medium"), 2),
            str(item.get("recommendation_id") or ""),
        ))
        recommendation = candidates[0] if candidates else None
        required = gap.get("required_evidence", [])
        if not isinstance(required, list):
            required = []
        subject_refs = gap.get("subject_refs", [])
        if not isinstance(subject_refs, list):
            subject_refs = []
        open_for_collection = status in {"unresolved", "in_progress"}
        if recommendation is not None:
            next_action = str(
                recommendation.get("next_action")
                or recommendation.get("objective")
                or "Collect the remaining required evidence."
            )
            target = recommendation.get("target")
            tool = recommendation.get("tool")
            priority = recommendation.get("priority", "medium")
        else:
            next_action = (
                "Collect and independently record each required evidence item."
                if open_for_collection
                else "Review the existing evidence-gap lifecycle and source history."
            )
            target = None
            tool = None
            priority = "medium"
        actions.append({
            "gap_id": gap_id,
            "domain": str(gap.get("domain") or "unknown"),
            "gap_type": str(gap.get("gap_type") or "unspecified"),
            "status": status,
            "priority": priority,
            "source": {
                "source_type": gap.get("latest_source_record_type"),
                "source_record_id": gap.get("latest_source_record_id"),
                "source_record_sha256": gap.get("latest_source_record_sha256"),
                "source_ref": gap.get("source_ref"),
            },
            "target": target,
            "subject_refs": subject_refs,
            "required_evidence": required,
            "recommendation": recommendation,
            "next_action": next_action,
            "task_handoff": {
                "available": open_for_collection,
                "requires_operator_selection": [
                    "concrete target",
                    "action category",
                    "tool ID",
                    "actor",
                    "idempotency key",
                ],
                "automatic_task_creation": False,
                "automatic_execution": False,
                "scope_rechecked_by_normal_task_lifecycle": True,
            },
            "confirmation_status": "not_confirmed",
        })
    actions.sort(key=lambda item: (
        _PRIORITY_ORDER.get(str(item["priority"]), 2),
        str(item["domain"]),
        str(item["gap_id"]),
    ))
    return {
        "engagement_id": engagement.get("engagement_id"),
        "entry_point": "evidence_gaps",
        "engagement_context": {
            "assessment_profile": engagement.get("assessment_profile"),
            "operating_mode": engagement.get("operating_mode"),
            "execution_impact_profile": engagement.get("execution_impact_profile"),
            "scope_mode": engagement.get("scope_mode"),
        },
        "summary": {
            "gap_count": len(actions),
            "actionable_gap_count": sum(
                1 for item in actions if item["task_handoff"]["available"]
            ),
            "status_counts": dict(sorted(status_counts.items())),
        },
        "actions": actions,
        "interpretation": (
            "This is a deterministic, read-only engagement plan over currently "
            "persisted evidence gaps. Source recommendations are correlated by "
            "stable gap ID; gaps without a source recommendation remain explicit "
            "manual evidence requests. The plan does not authorize or execute work. "
            "Every task must be selected by an operator and pass the normal Scope, "
            "impact, operating-mode, approval, and audit lifecycle. Evidence gaps "
            "remain unconfirmed and do not create findings or Attack Graph edges."
        ),
    }
