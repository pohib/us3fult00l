"""Engagement-wide deterministic follow-up planning over canonical evidence gaps."""

from __future__ import annotations

import hashlib

from vre.core.operations import build_cwe_follow_up_operation_candidates

_PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_engagement_follow_up_plan(
    *,
    engagement: dict[str, object],
    gaps: list[dict[str, object]],
    recommendations: list[dict[str, object]],
    cwe_correlations: list[dict[str, object]] | None = None,
    cwe_hypotheses: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Correlate source-specific recommendations with canonical engagement gaps.

    This projection is read-only. It does not create tasks, authorize targets,
    dispatch tools, resolve gaps, confirm findings, or create graph edges.
    """
    recommendation_index: dict[str, list[dict[str, object]]] = {}
    for raw in recommendations:
        gap_id = raw.get("evidence_gap_id")
        if not isinstance(gap_id, str) or not gap_id:
            continue
        recommendation_index.setdefault(gap_id, []).append(dict(raw))

    actions: list[dict[str, object]] = []
    status_counts: dict[str, int] = {}
    for gap in gaps:
        gap_id = str(gap.get("gap_id") or "")
        if not gap_id:
            continue
        status = str(gap.get("status") or "unresolved")
        status_counts[status] = status_counts.get(status, 0) + 1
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
            priority = recommendation.get("priority", "medium")
        else:
            next_action = (
                "Collect and independently record each required evidence item."
                if open_for_collection
                else "Review the existing evidence-gap lifecycle and source history."
            )
            target = None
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
    hypotheses_by_key: dict[tuple[str, str], list[dict[str, object]]] = {}
    for hypothesis in cwe_hypotheses or []:
        key = (str(hypothesis.get("cwe_id") or ""), str(hypothesis.get("finding_id") or ""))
        if all(key):
            hypotheses_by_key.setdefault(key, []).append(hypothesis)
    cwe_actions: list[dict[str, object]] = []
    for correlation in cwe_correlations or []:
        cwe_id = str(correlation.get("cwe_id") or "")
        asset_key = str(correlation.get("asset_key") or "")
        finding_ids = sorted({str(v) for v in correlation.get("finding_ids", []) if v})
        sources = sorted({str(v) for v in correlation.get("sources", []) if v})
        if not cwe_id or not asset_key or not finding_ids:
            continue
        related = [
            hypothesis
            for finding_id in finding_ids
            for hypothesis in hypotheses_by_key.get((cwe_id, finding_id), [])
            if hypothesis.get("status") not in {"rejected", "superseded"}
        ]
        domains = sorted({
            str(hypothesis.get("domain"))
            for hypothesis in related
            if hypothesis.get("domain")
        }) or ["general"]
        contradictions = sorted({
            str(ref)
            for hypothesis in related
            for ref in hypothesis.get("contradictory_evidence_refs", [])
            if ref
        })
        missing = [str(v) for h in related for v in h.get("missing_evidence", []) if v]
        independent_count = int(correlation.get("independent_source_count") or len(sources))
        if contradictions:
            state, priority = "contradictory_evidence_review", "high"
            next_action = (
                "Review and disposition contradictory evidence first; compare its target, "
                "preconditions, identity and provenance with supporting observations. "
                "Source corroboration is not validation."
            )
            missing.insert(0, "analyst disposition of contradictory evidence")
        elif independent_count >= 2:
            state, priority = "independent_sources_correlated", "high"
            next_action = (
                "Reproduce the reported weakness non-destructively on the exact affected "
                "asset and endpoint; preserve request/response or equivalent execution "
                "evidence and verify root cause and preconditions."
            )
            missing.extend(["reproducible root-cause evidence on the exact affected asset",
                            "verified preconditions and security impact"])
        else:
            state, priority = "single_source_follow_up", "medium"
            next_action = (
                "Inspect the original scanner record, then obtain an independent source "
                "family or perform focused manual reproduction against the exact asset. "
                "Repeated output from one scanner family is not independent corroboration."
            )
            missing.extend(["independent evidence from a different source family",
                            "reproducible root-cause evidence on the exact affected asset"])
        material = f"{cwe_id}|{asset_key}|{'|'.join(finding_ids)}"
        cwe_actions.append({
            "action_id": hashlib.sha256(material.encode("utf-8")).hexdigest()[:20],
            "cwe_id": cwe_id, "asset_key": asset_key, "finding_ids": finding_ids,
            "source_families": sources, "independent_source_count": independent_count,
            "corroboration_state": state,
            "domains": domains,
            "related_hypotheses": [
                {
                    "hypothesis_id": hypothesis.get("hypothesis_id"),
                    "domain": hypothesis.get("domain"),
                    "status": hypothesis.get("status"),
                    "confidence": hypothesis.get("confidence"),
                }
                for hypothesis in related
            ],
            "operation_candidates": build_cwe_follow_up_operation_candidates(
                engagement=engagement,
                cwe_action={"domains": domains},
            ),
            "contradictory_evidence_refs": contradictions,
            "missing_evidence": list(dict.fromkeys(missing)), "priority": priority,
            "next_action": next_action, "confirmation_status": "not_confirmed",
            "automatic_validation": False, "automatic_task_creation": False,
        })
    cwe_actions.sort(key=lambda item: (_PRIORITY_ORDER.get(str(item["priority"]), 2),
                                       str(item["cwe_id"]), str(item["asset_key"])))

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
            "cwe_correlation_count": len(cwe_actions),
        },
        "actions": actions,
        "cwe_follow_up_actions": cwe_actions,
        "interpretation": (
            "This is a deterministic, read-only engagement plan over currently "
            "persisted evidence gaps. Source recommendations are correlated by "
            "stable gap ID; gaps without a source recommendation remain explicit "
            "manual evidence requests. The plan does not authorize or execute work. "
            "Every task must be selected by an operator and pass the normal Scope, "
            "impact, operating-mode, approval, and audit lifecycle. CWE correlation "
            "actions request evidence only: independent source families do not confirm "
            "a weakness, contradictory evidence must be reviewed, and no CWE or Finding "
            "lifecycle state is changed. Evidence gaps remain unconfirmed and do not "
            "create findings or Attack Graph edges."
        ),
    }
