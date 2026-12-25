"""Engagement-wide deterministic follow-up planning over canonical evidence gaps."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from urllib.parse import urlsplit

from vre.core.operations import (
    build_cwe_follow_up_operation_candidates,
    build_operation_plan,
    list_core_operations,
)

_PRIORITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_post_access_operation_candidates(
    *,
    engagement: dict[str, object],
    hypotheses: list[dict[str, str]],
    access_contexts: list[object] | None = None,
    evidence_records: list[object] | None = None,
) -> list[dict[str, object]]:
    """Project post-access hypotheses into prerequisite-gated Core operations."""
    operation_by_analysis = {
        "privilege_boundary_review": "privilege_escalation.path_review",
        "privilege_context_review": "internal.environment_review",
        "service_inventory_review": "internal.environment_review",
        "application_surface_review": "internal.environment_review",
        "name_resolution_review": "internal.environment_review",
        "infrastructure_boundary_review": "internal.environment_review",
        "workload_identity_review": "internal.environment_review",
        "service_identity_review": "internal.environment_review",
        "authorization_boundary_review": "internal.environment_review",
        "workload_network_review": "internal.environment_review",
    }
    operation_titles = {
        str(item["operation_id"]): str(item["title"])
        for item in list_core_operations()
    }
    engagement_id = str(engagement.get("engagement_id") or "")
    contexts_by_id = {
        str(item.session_id): item
        for item in (access_contexts or [])
        if str(getattr(item, "engagement_id", "")) == engagement_id
    }
    superseded_ids = {
        str(item.supersedes_id)
        for item in (evidence_records or [])
        if (
            getattr(item, "supersedes_id", None)
            and str(getattr(item, "engagement_id", "")) == engagement_id
        )
    }
    records_by_session: dict[str, list[dict[str, object]]] = {}
    for record in evidence_records or []:
        if (
            getattr(record, "outcome", None) != "validated"
            or getattr(record, "evidence_kind", None) != "validation"
            or getattr(record, "subject_kind", None) != "asset"
            or str(getattr(record, "engagement_id", "")) != engagement_id
            or not getattr(record, "task_id", None)
            or not getattr(record, "artifact_id", None)
            or not isinstance(getattr(record, "artifact_sha256", None), str)
            or len(str(record.artifact_sha256)) != 64
            or any(
                character not in "0123456789abcdef"
                for character in str(record.artifact_sha256)
            )
            or str(record.record_id) in superseded_ids
        ):
            continue
        for context in contexts_by_id.values():
            if (
                str(record.record_id) in set(context.evidence_record_ids)
                and context.asset_id is not None
                and str(record.subject_id) == str(context.asset_id)
                and context.state in {"observed", "validated"}
            ):
                records_by_session.setdefault(str(context.session_id), []).append({
                    "record_id": str(record.record_id),
                    "session_ref": str(context.session_id),
                    "subject_id": str(record.subject_id),
                    "task_id": str(record.task_id),
                    "artifact_id": str(record.artifact_id),
                    "artifact_sha256": str(record.artifact_sha256),
                    "outcome": "validated",
                    "integrity_verified": True,
                    "engagement_id": str(record.engagement_id),
                })
    candidate_index: dict[tuple[str, str], dict[str, object]] = {}
    for hypothesis in hypotheses:
        operation_id = operation_by_analysis.get(hypothesis["analysis"])
        session_id = hypothesis["session_id"]
        if operation_id is None:
            continue
        key = (session_id, operation_id)
        candidate = candidate_index.get(key)
        if candidate is None:
            operation_plan = build_operation_plan(
                engagement=engagement,
                operation_id=operation_id,
                entry_point="post_access_context",
                inputs={"session_ref": session_id},
                verified_evidence=(
                    {
                        "access.session_observations": {
                            "resolver": "linked_access_context_evidence",
                            "sources": records_by_session.get(session_id, []),
                        }
                    }
                    if records_by_session.get(session_id)
                    else {}
                ),
            )
            candidate = {
                "session_id": session_id,
                "operation_id": operation_id,
                "title": operation_titles.get(operation_id, operation_id),
                "phase": operation_plan["selected_phase"],
                "status": operation_plan["status"],
                "missing_prerequisites": operation_plan["missing_prerequisites"],
                "verified_evidence": operation_plan["verified_evidence"],
                "operator_input_requests": operation_plan["operator_input_requests"],
                "triggered_by": [],
                "automatic_task_creation": False,
                "automatic_execution": False,
                "confirmation_status": "not_confirmed",
            }
            candidate_index[key] = candidate
        triggered_by = candidate["triggered_by"]
        if hypothesis["analysis"] not in triggered_by:
            triggered_by.append(hypothesis["analysis"])
    candidates = sorted(
        candidate_index.values(),
        key=lambda item: (
            str(item["phase"]), str(item["operation_id"]), str(item["session_id"])
        ),
    )
    for candidate in candidates:
        candidate["triggered_by"].sort()
    return candidates


def _resolve_cwe_asset_context(
    asset_key: str,
    assets: list[dict[str, object]] | None,
    relationships: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Resolve a finding host/path only to one exact engagement asset identity."""
    try:
        parsed = urlsplit(f"//{asset_key}")
        host = parsed.hostname
        port = parsed.port or 0
    except ValueError:
        host, port, parsed = None, 0, None
    if not host or parsed is None:
        return {"status": "unmatched", "reason": "Invalid correlated asset key.", "candidates": []}
    try:
        normalized_host = ipaddress.ip_address(host).compressed
    except ValueError:
        try:
            normalized_host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            return {"status": "unmatched", "reason": "Invalid correlated host.", "candidates": []}
    path = parsed.path.rstrip("/") or "/"

    def candidate_record(item: dict[str, object]) -> dict[str, object] | None:
        asset = item.get("asset")
        if hasattr(asset, "model_dump"):
            asset = asset.model_dump(mode="json")
        if not isinstance(asset, dict):
            return None
        asset_type = str(asset.get("asset_type") or "")
        value = str(asset.get("canonical_value") or "")
        match_kind = "host_identity"
        if asset_type == "url":
            try:
                url = urlsplit(value)
                asset_host = url.hostname
                if asset_host:
                    try:
                        asset_host = ipaddress.ip_address(asset_host).compressed
                    except ValueError:
                        asset_host = asset_host.rstrip(".").encode("idna").decode("ascii").lower()
                asset_port = url.port or (443 if url.scheme.lower() == "https" else 80)
                matched = bool(
                    port and asset_host == normalized_host and asset_port == port
                    and (url.path.rstrip("/") or "/") == path
                )
            except (ValueError, UnicodeError):
                matched = False
            match_kind = "exact_url"
        elif asset_type in {"ip_address", "hostname", "domain", "host"}:
            try:
                asset_host = ipaddress.ip_address(value).compressed
            except ValueError:
                try:
                    asset_host = value.rstrip(".").encode("idna").decode("ascii").lower()
                except UnicodeError:
                    asset_host = ""
            matched = asset_host == normalized_host
        else:
            matched = False
        if not matched:
            return None
        return {
            "asset_id": str(asset.get("asset_id") or ""),
            "asset_type": asset_type,
            "canonical_value": value,
            "display_name": asset.get("display_name"),
            "observation_count": int(item.get("observation_count") or 0),
            "match_kind": match_kind,
        }

    records = [
        record for item in (assets or [])
        if isinstance(item, dict)
        for record in [candidate_record(item)]
        if record is not None and record["asset_id"]
    ]
    exact_urls = [item for item in records if item["match_kind"] == "exact_url"]
    matches = exact_urls or records
    matches.sort(key=lambda item: (
        str(item["asset_type"]), str(item["canonical_value"]), str(item["asset_id"])
    ))
    if len(matches) == 1:
        selected = matches[0]
        asset_id = str(selected["asset_id"])
        asset_by_id = {
            str(item.get("asset", {}).get("asset_id")): item.get("asset", {})
            for item in (assets or [])
            if isinstance(item, dict) and isinstance(item.get("asset"), dict)
        }
        related: list[dict[str, object]] = []
        for relationship in relationships or []:
            if not isinstance(relationship, dict):
                continue
            relationship_type = relationship.get("relationship_type")
            source_id = str(relationship.get("source_asset_id") or "")
            target_id = str(relationship.get("target_asset_id") or "")
            if relationship_type == "serves_application":
                if selected["asset_type"] == "url" and target_id == asset_id:
                    related_id, relation_role = source_id, "serving_endpoint"
                elif selected["asset_type"] == "ip_address" and source_id == asset_id:
                    related_id, relation_role = target_id, "served_application"
                else:
                    continue
            elif relationship_type == "resolves_to":
                if selected["asset_type"] == "domain" and source_id == asset_id:
                    related_id, relation_role = target_id, "resolved_address"
                elif selected["asset_type"] == "ip_address" and target_id == asset_id:
                    related_id, relation_role = source_id, "resolved_domain"
                else:
                    continue
            else:
                continue
            related_asset = asset_by_id.get(related_id)
            if not isinstance(related_asset, dict):
                continue
            related.append({
                "asset_id": related_id,
                "asset_type": related_asset.get("asset_type"),
                "canonical_value": related_asset.get("canonical_value"),
                "role": relation_role,
                "relationship_type": relationship_type,
                "confidence": relationship.get("confidence"),
                "source": relationship.get("source"),
                "source_ref": relationship.get("source_ref"),
                "evidence": relationship.get("evidence", {}),
            })
        related.sort(key=lambda item: (
            str(item["role"]), str(item["canonical_value"]), str(item["asset_id"])
        ))
        return {
            "status": "resolved", "match_kind": selected["match_kind"],
            "asset": selected, "candidates": matches, "target_binding": False,
            "related_assets": related,
        }
    if matches:
        return {
            "status": "ambiguous",
            "reason": "Multiple engagement assets match; operator selection is required.",
            "candidates": matches, "target_binding": False,
        }
    return {
        "status": "not_in_inventory",
        "reason": "No engagement asset has an exact matching host identity.",
        "candidates": [], "target_binding": False,
    }


def build_engagement_follow_up_plan(
    *,
    engagement: dict[str, object],
    gaps: list[dict[str, object]],
    recommendations: list[dict[str, object]],
    cwe_correlations: list[dict[str, object]] | None = None,
    cwe_hypotheses: list[dict[str, object]] | None = None,
    assets: list[dict[str, object]] | None = None,
    asset_relationships: list[dict[str, object]] | None = None,
    attack_graph: dict[str, object] | None = None,
    post_access_contexts: list[object] | None = None,
    post_access_assets: list[dict] | None = None,
    post_access_relationships: list[object] | None = None,
    post_access_evidence_records: list[object] | None = None,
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
        action_id = hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]
        asset_resolution = _resolve_cwe_asset_context(
            asset_key, assets, asset_relationships
        )
        related_context = [
            {
                "hypothesis_id": hypothesis.get("hypothesis_id"),
                "domain": hypothesis.get("domain"),
                "status": hypothesis.get("status"),
                "confidence": hypothesis.get("confidence"),
                "evidence_refs": list(hypothesis.get("evidence_refs", []))[:100],
                "missing_evidence": list(hypothesis.get("missing_evidence", []))[:100],
                "validation_guidance": list(
                    hypothesis.get("validation_guidance", [])
                )[:100],
                "preconditions": list(hypothesis.get("preconditions", []))[:100],
                "alternative_explanations": list(
                    hypothesis.get("alternative_explanations", [])
                )[:100],
            }
            for hypothesis in related
        ]
        unique_missing = list(dict.fromkeys(missing))
        cwe_action_context = {
            "action_id": action_id,
            "cwe_id": cwe_id,
            "asset_key": asset_key,
            "finding_ids": finding_ids,
            "source_families": sources,
            "independent_source_count": independent_count,
            "corroboration_state": state,
            "domains": domains,
            "related_hypotheses": related_context,
            "asset_resolution": asset_resolution,
            "missing_evidence": unique_missing,
            "contradictory_evidence_refs": contradictions,
        }
        cwe_actions.append({
            "action_id": action_id,
            "cwe_id": cwe_id, "asset_key": asset_key, "finding_ids": finding_ids,
            "source_families": sources, "independent_source_count": independent_count,
            "corroboration_state": state,
            "domains": domains,
            "related_hypotheses": related_context,
            "operation_candidates": build_cwe_follow_up_operation_candidates(
                engagement=engagement,
                cwe_action=cwe_action_context,
            ),
            "asset_resolution": asset_resolution,
            "scope_context": {
                "mode": engagement.get("scope_mode"),
                "checked_during_read_only_planning": False,
                "rechecked_by_normal_task_lifecycle": True,
            },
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

    graph = attack_graph or {}
    graph_nodes = {
        str(item.get("asset_id")): item
        for item in graph.get("nodes", [])
        if isinstance(item, dict) and item.get("asset_id")
    }
    finding_service_context: list[dict[str, object]] = []
    for link in graph.get("finding_links", []):
        if not isinstance(link, dict):
            continue
        asset_id = str(link.get("asset_id") or "")
        asset = graph_nodes.get(asset_id, {})
        finding_service_context.append({
            "finding_id": link.get("finding_id"),
            "finding_title": link.get("finding_title"),
            "finding_severity": link.get("finding_severity"),
            "asset_id": asset_id,
            "asset_type": asset.get("asset_type"),
            "service": asset.get("canonical_value"),
            "confidence": link.get("confidence", "unverified"),
            "source": link.get("source"),
            "source_ref": link.get("source_ref"),
            "evidence": link.get("evidence", {}),
            "is_attack_path_edge": False,
            "confirmation_status": "not_confirmed",
        })
    finding_service_context.sort(key=lambda item: (
        str(item.get("finding_id") or ""),
        str(item.get("service") or ""),
    ))
    edge_states: dict[str, int] = {}
    for edge in graph.get("edges", []):
        if isinstance(edge, dict):
            state = str(edge.get("state") or "unknown")
            edge_states[state] = edge_states.get(state, 0) + 1
    path_states: dict[str, int] = {}
    for path in graph.get("paths", []):
        if isinstance(path, dict):
            evaluation = path.get("evaluation", {})
            state = str(evaluation.get("state") or "unknown") if isinstance(
                evaluation, dict
            ) else "unknown"
            path_states[state] = path_states.get(state, 0) + 1
    for action in actions:
        subject_refs = {str(value) for value in action.get("subject_refs", [])}
        action["finding_service_context"] = [
            item for item in finding_service_context
            if str(item.get("finding_id") or "") in subject_refs
            or f"finding:{item.get('finding_id')}" in subject_refs
        ]
    for action in cwe_actions:
        finding_ids = {str(value) for value in action.get("finding_ids", [])}
        action["finding_service_context"] = [
            item for item in finding_service_context
            if str(item.get("finding_id") or "") in finding_ids
        ]
    post_access_hypotheses: list[dict[str, str]] = []
    if post_access_contexts:
        from vre.core.post_access import build_post_access_hypotheses

        post_access_hypotheses = build_post_access_hypotheses(
            post_access_contexts,
            post_access_assets or [],
            post_access_relationships or [],
        )
    post_access_operation_candidates = build_post_access_operation_candidates(
        engagement=engagement,
        hypotheses=post_access_hypotheses,
        access_contexts=post_access_contexts,
        evidence_records=post_access_evidence_records,
    )

    graph_context = {
        "node_count": len(graph_nodes),
        "edge_count": len(graph.get("edges", [])),
        "edge_state_counts": dict(sorted(edge_states.items())),
        "path_state_counts": dict(sorted(path_states.items())),
        "finding_service_link_count": len(finding_service_context),
        "finding_service_context": finding_service_context,
        "interpretation": (
            "Finding-to-service associations are contextual evidence, not graph edges. "
            "Observed relationships do not establish reachability; path claims remain "
            "at their evaluated evidence state."
        ),
    }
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
            "post_access_hypothesis_count": len(post_access_hypotheses),
            "post_access_operation_candidate_count": len(
                post_access_operation_candidates
            ),
        },
        "actions": actions,
        "cwe_follow_up_actions": cwe_actions,
        "post_access_hypotheses": post_access_hypotheses,
        "post_access_operation_candidates": post_access_operation_candidates,
        "attack_graph_context": graph_context,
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



def build_core_operation_plan_dag(
    *,
    engagement_id: str,
    stored_plans: list[dict[str, object]],
    provider_choices: dict[str, str] | None = None,
) -> dict[str, object]:
    """Build a verified, deterministic dependency DAG from immutable Core plans.

    A provider choice is keyed as <consumer_operation_id>:<evidence_key>.
    This is required when multiple selected plans can produce the same evidence;
    the planner never silently turns alternative providers into AND-dependencies.
    The result is a planning artifact only and does not create or dispatch Tasks.
    """
    from vre.core.operations import list_core_operations

    if not isinstance(engagement_id, str) or not engagement_id.strip():
        raise ValueError("Operation DAG requires an engagement ID.")
    if not isinstance(stored_plans, list) or not 1 <= len(stored_plans) <= 100:
        raise ValueError("Operation DAG requires between 1 and 100 stored plans.")
    choices = {} if provider_choices is None else provider_choices
    if not isinstance(choices, dict):
        raise ValueError("Operation DAG provider choices must be an object.")
    if any(
        not isinstance(key, str) or not key.strip()
        or not isinstance(value, str) or not value.strip()
        for key, value in choices.items()
    ):
        raise ValueError(
            "Operation DAG provider choices require non-empty string keys and values."
        )

    operation_index = {
        str(item["operation_id"]): item for item in list_core_operations()
    }
    valid_choice_keys = {
        f"{operation_id}:{requirement['key']}"
        for operation_id, operation in operation_index.items()
        for requirement in operation.get("prerequisites", [])
        if requirement.get("kind") == "evidence"
    }
    unknown_choice_keys = sorted(set(choices) - valid_choice_keys)
    if unknown_choice_keys:
        raise ValueError(
            "Unknown operation DAG provider choice key(s): "
            + ", ".join(unknown_choice_keys)
        )
    nodes: dict[str, dict[str, object]] = {}
    operation_to_plan: dict[str, str] = {}
    for stored in stored_plans:
        if not isinstance(stored, dict):
            raise ValueError("Every stored operation plan must be an object.")
        if str(stored.get("engagement_id") or "") != engagement_id:
            raise ValueError("All operation plans must belong to the same engagement.")
        plan_id = stored.get("plan_id")
        operation_id = stored.get("operation_id")
        plan = stored.get("plan")
        digest = stored.get("plan_sha256")
        if not isinstance(plan_id, str) or not plan_id.strip():
            raise ValueError("Every stored operation plan requires an immutable plan ID.")
        if not isinstance(operation_id, str) or operation_id not in operation_index:
            raise ValueError(f"Unknown Core operation in DAG: {operation_id!r}.")
        if operation_id in operation_to_plan:
            raise ValueError(f"Only one plan per operation is allowed: {operation_id}.")
        if not isinstance(plan, dict):
            raise ValueError(f"Stored plan {plan_id} has no plan payload.")
        payload = json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        actual_digest = hashlib.sha256(payload).hexdigest()
        if not isinstance(digest, str) or digest != actual_digest:
            raise ValueError(f"Stored operation plan failed SHA-256 integrity: {plan_id}.")
        entry_point = plan.get("entry_point")
        operation = operation_index[operation_id]
        if (
            plan.get("engagement_id") != engagement_id
            or plan.get("selected_operation") != operation_id
            or not isinstance(entry_point, str)
            or (
                "*" not in operation.get("entry_points", [])
                and entry_point not in operation.get("entry_points", [])
            )
            or not isinstance(plan.get("missing_prerequisites", []), list)
            or not isinstance(plan.get("verified_evidence", []), list)
        ):
            raise ValueError(f"Stored operation plan metadata is inconsistent: {plan_id}.")
        verified_keys = {
            item.get("key")
            for item in plan.get("verified_evidence", [])
            if isinstance(item, dict) and isinstance(item.get("key"), str)
        }
        operation_to_plan[operation_id] = plan_id
        nodes[operation_id] = {
            "plan_id": plan_id,
            "operation_id": operation_id,
            "plan_sha256": actual_digest,
            "status": str(plan.get("status") or "unknown"),
            "verified_evidence": sorted(verified_keys),
            "dependencies": [],
            "unresolved_provider_choices": [],
            "external_prerequisites": [],
        }

    edges: list[dict[str, str]] = []
    for operation_id, node in nodes.items():
        operation = operation_index[operation_id]
        for requirement in operation.get("prerequisites", []):
            if requirement.get("kind") != "evidence":
                continue
            if requirement["key"] in node["verified_evidence"]:
                continue
            provider_ids = [
                str(value) for value in requirement.get("providers", [])
                if str(value) in nodes
            ]
            if not provider_ids:
                node["external_prerequisites"].append(str(requirement["key"]))
                continue
            choice_key = f"{operation_id}:{requirement['key']}"
            selected = choices.get(choice_key)
            if selected is not None and selected not in provider_ids:
                raise ValueError(
                    f"Invalid provider choice for {choice_key}: {selected!r}."
                )
            if selected is None and len(provider_ids) == 1:
                selected = provider_ids[0]
            if selected is None:
                node["unresolved_provider_choices"].append({
                    "evidence_key": str(requirement["key"]),
                    "provider_options": sorted(provider_ids),
                    "choice_key": choice_key,
                })
                continue
            if selected not in provider_ids:
                raise ValueError(
                    f"Invalid provider choice for {choice_key}: {selected!r}."
                )
            provider = operation_index[selected]
            if requirement["key"] not in provider.get("expected_evidence", []):
                raise ValueError(
                    f"Selected provider {selected} does not produce {requirement['key']}."
                )
            edges.append({
                "depends_on_operation_id": selected,
                "operation_id": operation_id,
                "evidence_key": str(requirement["key"]),
            })
            node["dependencies"].append(selected)

    indegree = {operation_id: 0 for operation_id in nodes}
    outgoing: dict[str, list[str]] = {operation_id: [] for operation_id in nodes}
    for edge in edges:
        provider = edge["depends_on_operation_id"]
        consumer = edge["operation_id"]
        if provider == consumer:
            raise ValueError("Operation plan DAG cannot contain self-dependencies.")
        indegree[consumer] += 1
        outgoing[provider].append(consumer)
    ready = sorted(key for key, value in indegree.items() if value == 0)
    ordered: list[str] = []
    while ready:
        current = ready.pop(0)
        ordered.append(current)
        for consumer in sorted(outgoing[current]):
            indegree[consumer] -= 1
            if indegree[consumer] == 0:
                ready.append(consumer)
                ready.sort()
    if len(ordered) != len(nodes):
        raise ValueError("Selected Core operation plans contain a dependency cycle.")

    for node in nodes.values():
        node["dependencies"] = sorted(set(node["dependencies"]))
        node["external_prerequisites"] = sorted(set(node["external_prerequisites"]))
        node["unresolved_provider_choices"] = sorted(
            node["unresolved_provider_choices"], key=lambda item: item["evidence_key"]
        )
    return {
        "engagement_id": engagement_id,
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": sorted(
            edges,
            key=lambda item: (
                item["operation_id"], item["evidence_key"],
                item["depends_on_operation_id"],
            ),
        ),
        "topological_order": ordered,
        "summary": {
            "plan_count": len(nodes),
            "dependency_count": len(edges),
            "external_prerequisite_count": sum(
                len(node["external_prerequisites"]) for node in nodes.values()
            ),
            "unresolved_provider_choice_count": sum(
                len(node["unresolved_provider_choices"]) for node in nodes.values()
            ),
            "cycle_free": True,
            "task_creation_performed": False,
            "execution_performed": False,
        },
    }
