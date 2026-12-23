"""Read-only campaign discovery orchestration over existing Core services.

This module composes the canonical asset classifier, attack-surface projection,
domain workflow registry, and campaign operation planner. It deliberately owns
no persistence, task creation, authorization decision, or tool execution.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from vre.core.attack_surface import build_attack_surface_map
from vre.core.discovery import (
    describe_operation_prerequisites,
    preferred_entry_point_for_asset,
)
from vre.core.operations import (
    build_campaign_operation_candidates,
    build_operation_plan,
    list_core_operations,
)
from vre.core.stage_progress import ASSESSMENT_STAGE_IDS
from vre.core.surface_workflows import build_surface_workflow_registry


def _stable_id(*parts: str) -> str:
    material = "|".join(parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _worker_feedback_branch_key(
    parent_candidate_key: str, branch_type: str, operation_id: str, entry_point: str
) -> str:
    """Give a derived branch its own durable identity without reusing its parent key."""
    return "branch:" + _stable_id(
        parent_candidate_key, branch_type, operation_id, entry_point
    )


def _context_key(context: Mapping[str, Any]) -> str:
    serialized = json.dumps(
        dict(context),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def current_worker_feedback_events(
    *,
    engagement_id: str,
    events: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    """Keep only refresh events tied to the current successful Core Task attempt."""
    current_by_task_attempt: dict[tuple[str, int], dict[str, object]] = {}
    ordered_events = list(events)
    if all(
        isinstance(event.get("event_id"), int)
        and not isinstance(event.get("event_id"), bool)
        for event in ordered_events
    ):
        ordered_events.sort(key=lambda event: int(event["event_id"]))
    for event in ordered_events:
        payload = event.get("payload")
        task_id = str(event.get("task_id") or "")
        task_attempt = event.get("task_attempt")
        if (
            event.get("event_type") != "core_operation_candidates_refreshed"
            or event.get("task_type") != "core_operation"
            or event.get("task_status") != "succeeded"
            or not task_id
            or isinstance(task_attempt, bool)
            or not isinstance(task_attempt, int)
            or task_attempt < 1
            or not isinstance(payload, Mapping)
            or payload.get("source_attempt") != task_attempt
            or payload.get("source_task_id") != task_id
            or payload.get("engagement_id") != engagement_id
        ):
            continue
        current_by_task_attempt[(task_id, task_attempt)] = {
            "task_id": task_id,
            "event_type": str(event["event_type"]),
            "payload": dict(payload),
        }
    return list(current_by_task_attempt.values())


def resolve_worker_feedback_candidate(
    *,
    engagement_id: str,
    source_task_id: str,
    source_attempt: int,
    candidate_key: str,
    operation_id: str,
    entry_point: str,
    events: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    """Resolve a current Worker candidate or one of its explicitly suggested branches."""
    if (
        not engagement_id
        or not source_task_id
        or isinstance(source_attempt, bool)
        or not isinstance(source_attempt, int)
        or source_attempt < 1
        or not candidate_key
        or len(candidate_key) > 128
        or not operation_id
        or not entry_point
    ):
        raise ValueError("Worker feedback source reference is incomplete.")

    current_events = current_worker_feedback_events(
        engagement_id=engagement_id,
        events=events,
    )
    source_event = next(
        (
            event for event in current_events
            if event["task_id"] == source_task_id
            and event["payload"].get("source_attempt") == source_attempt
        ),
        None,
    )
    if source_event is None:
        raise ValueError(
            "Worker feedback source is not the latest successful Task attempt."
        )

    payload = source_event["payload"]
    candidates = payload.get("candidates")
    if not isinstance(candidates, list):
        raise ValueError("Worker feedback candidate snapshot is invalid.")

    parent_candidate: Mapping[str, object] | None = None
    branch_type: str | None = None
    exact_candidate = next(
        (
            candidate for candidate in candidates
            if isinstance(candidate, Mapping)
            and candidate.get("candidate_key") == candidate_key
            and candidate.get("operation_id") == operation_id
            and candidate.get("entry_point") == entry_point
        ),
        None,
    )
    if exact_candidate is None and candidate_key.startswith("branch:"):
        operations = {
            str(item.get("operation_id")): item for item in list_core_operations()
            if item.get("operation_id")
        }
        for candidate in candidates:
            if not isinstance(candidate, Mapping):
                continue
            parent_key = str(candidate.get("candidate_key") or "")
            if not parent_key:
                continue
            branches: list[tuple[str, Mapping[str, object]]] = []
            for branch in candidate.get("suggested_branches", []):
                if not isinstance(branch, Mapping):
                    continue
                operation_data = branch.get("operation")
                if isinstance(operation_data, Mapping):
                    branches.append((
                        str(branch.get("branch_type") or "backward"), operation_data
                    ))
            for branch in candidate.get("forward_candidates", []):
                if isinstance(branch, Mapping):
                    branches.append(("forward", branch))
            for candidate_branch_type, branch_data in branches:
                branch_operation_id = str(branch_data.get("operation_id") or "")
                branch_operation = operations.get(branch_operation_id)
                if branch_operation_id != operation_id or branch_operation is None:
                    continue
                declared = tuple(
                    str(value) for value in branch_operation.get("entry_points", ())
                )
                parent_entry = str(candidate.get("entry_point") or "")
                resolved_entry = (
                    parent_entry if parent_entry in declared
                    else next((value for value in declared if value != "*"), "campaign_context")
                )
                expected_key = _worker_feedback_branch_key(
                    parent_key, candidate_branch_type, operation_id, resolved_entry
                )
                if expected_key == candidate_key and resolved_entry == entry_point:
                    parent_candidate = candidate
                    branch_type = candidate_branch_type
                    break
            if parent_candidate is not None:
                break
        if parent_candidate is None:
            raise ValueError(
                "Worker feedback branch is no longer present in the latest snapshot."
            )
    elif exact_candidate is None:
        raise ValueError(
            "Worker feedback candidate is no longer present in the latest snapshot."
        )

    source_plan_id = payload.get("source_plan_id")
    source_plan_sha256 = payload.get("source_plan_sha256")
    if (
        not isinstance(source_plan_id, str)
        or not source_plan_id
        or not isinstance(source_plan_sha256, str)
        or len(source_plan_sha256) != 64
        or any(character not in "0123456789abcdef" for character in source_plan_sha256)
    ):
        raise ValueError("Worker feedback source Core plan reference is invalid.")

    result: dict[str, object] = {
        "source_task_id": source_task_id,
        "source_attempt": source_attempt,
        "source_plan_id": source_plan_id,
        "source_plan_sha256": source_plan_sha256,
        "candidate_key": candidate_key,
    }
    if parent_candidate is not None:
        result.update({
            "parent_candidate_key": str(parent_candidate.get("candidate_key") or ""),
            "branch_type": branch_type,
            "branch_operation_id": operation_id,
            "branch_entry_point": entry_point,
        })
    return result


def _asset_evidence_refs(node: Any) -> list[str]:
    refs: set[str] = set()
    for claim in node.classification_claims:
        if claim.get("claim_id"):
            refs.add(f"classification:{claim['claim_id']}")
        if claim.get("source_ref"):
            refs.add(str(claim["source_ref"]))
        if claim.get("observation_id"):
            refs.add(f"observation:{claim['observation_id']}")
    for item in node.provenance:
        if item.get("source_ref"):
            refs.add(str(item["source_ref"]))
        if item.get("observation_id"):
            refs.add(f"observation:{item['observation_id']}")
    return sorted(refs)



def build_worker_feedback_candidates(
    *,
    engagement_id: str,
    events: Sequence[Mapping[str, object]],
    registry: Sequence[Mapping[str, object]] | None = None,
    current_attempts: Mapping[str, int] | None = None,
    engagement: Mapping[str, Any] | None = None,
    verified_evidence: Mapping[str, Mapping[str, Any]] | None = None,
    handoffs: Sequence[Mapping[str, object]] = (),
) -> list[dict[str, object]]:
    """Project immutable refresh events into reviewable actions.

    If authoritative Task records are available, current_attempts rejects events
    from superseded attempts. Rows returned by
    list_engagement_core_operation_refreshes include the current Task attempt;
    use that joined value automatically when an explicit snapshot is omitted.
    """
    if current_attempts is None:
        observed_attempts: dict[str, int] = {}
        for event in events:
            task_id = str(event.get("task_id") or "")
            task_attempt = event.get("task_attempt")
            if (
                task_id
                and isinstance(task_attempt, int)
                and not isinstance(task_attempt, bool)
                and task_attempt > 0
            ):
                observed_attempts[task_id] = max(
                    observed_attempts.get(task_id, 0), task_attempt
                )
        current_attempts = observed_attempts or None

    operations = {
        str(item.get("operation_id")): item
        for item in (registry if registry is not None else list_core_operations())
        if item.get("operation_id")
    }
    handoffs_by_candidate: dict[tuple[str, int, str, str, str], Mapping[str, object]] = {}
    for handoff in handoffs:
        source_task_id = str(handoff.get("source_task_id") or "")
        source_attempt = handoff.get("source_attempt")
        candidate_key = str(handoff.get("source_candidate_key") or "")
        operation_id = str(handoff.get("operation_id") or "")
        entry_point = str(handoff.get("entry_point") or "")
        if (
            source_task_id
            and isinstance(source_attempt, int)
            and not isinstance(source_attempt, bool)
            and source_attempt > 0
            and candidate_key
            and operation_id
            and entry_point
        ):
            handoffs_by_candidate.setdefault(
                (source_task_id, source_attempt, candidate_key, operation_id, entry_point),
                handoff,
            )
    projected: dict[str, dict[str, object]] = {}
    for event in events:
        payload = event.get("payload")
        if (
            event.get("event_type") != "core_operation_candidates_refreshed"
            or not isinstance(payload, Mapping)
            or payload.get("status") != "completed"
            or payload.get("engagement_id") != engagement_id
        ):
            continue
        source_task_id = str(payload.get("source_task_id") or event.get("task_id") or "")
        source_attempt = payload.get("source_attempt")
        source_plan_id = str(payload.get("source_plan_id") or "")
        source_plan_sha256 = str(payload.get("source_plan_sha256") or "")
        if (
            not source_task_id
            or isinstance(source_attempt, bool)
            or not isinstance(source_attempt, int)
            or source_attempt < 1
            or not source_plan_id
            or len(source_plan_sha256) != 64
        ):
            continue
        if event.get("task_id") and str(event["task_id"]) != source_task_id:
            continue
        if current_attempts is not None:
            current_attempt = current_attempts.get(source_task_id)
            if (
                isinstance(current_attempt, bool)
                or not isinstance(current_attempt, int)
                or source_attempt != current_attempt
            ):
                continue
        raw_candidates = payload.get("candidates")
        if not isinstance(raw_candidates, Sequence) or isinstance(
            raw_candidates, (str, bytes, bytearray)
        ):
            continue
        for candidate in raw_candidates:
            if not isinstance(candidate, Mapping):
                continue
            operation_id = str(candidate.get("operation_id") or "")
            operation = operations.get(operation_id)
            entry_point = str(candidate.get("entry_point") or "")
            status = str(candidate.get("status") or "")
            if (
                operation is None
                or not entry_point
                or entry_point not in operation.get("entry_points", ())
                and "*" not in operation.get("entry_points", ())
                or str(candidate.get("phase") or "") != str(operation.get("phase") or "")
                or status not in {"ready_for_analysis", "needs_prerequisites"}
            ):
                continue
            candidate_key = str(candidate.get("candidate_key") or "")
            if not candidate_key:
                candidate_key = _stable_id(
                    operation_id, entry_point, str(candidate.get("context_key") or "")
                )
            action_id = _stable_id(
                engagement_id, source_task_id, str(source_attempt), candidate_key
            )
            handoff = handoffs_by_candidate.get(
                (source_task_id, source_attempt, candidate_key, operation_id, entry_point)
            )
            handoff_projection = (
                {
                    "handoff_id": handoff.get("handoff_id"),
                    "plan_id": handoff.get("plan_id"),
                    "task_id": handoff.get("task_id"),
                    "task_status": handoff.get("task_status"),
                    "task_attempt": handoff.get("task_attempt"),
                    "tool_id": handoff.get("tool_id"),
                    "target": handoff.get("target"),
                    "artifact_count": handoff.get("artifact_count"),
                    "resume_supported": handoff.get("resume_supported") is True,
                    "created_at": handoff.get("created_at"),
                    "updated_at": handoff.get("updated_at"),
                }
                if handoff is not None else None
            )
            prerequisites = describe_operation_prerequisites(operation)
            branches = candidate.get("suggested_branches", [])
            branch_by_operation = {
                str(branch.get("operation", {}).get("operation_id")): branch.get("operation", {})
                for branch in branches
                if isinstance(branch, Mapping)
                and isinstance(branch.get("operation"), Mapping)
            } if isinstance(branches, Sequence) else {}
            evidence_requests = []
            for requirement in prerequisites["required_evidence"]:
                providers = []
                for provider_id in requirement.get("providers", []):
                    provider = branch_by_operation.get(str(provider_id))
                    if provider is None:
                        continue
                    providers.append({
                        "operation_id": str(provider_id),
                        "title": provider.get("title"),
                        "phase": provider.get("phase"),
                        "missing_inputs": list(provider.get("provider_missing_inputs", [])),
                        "missing_evidence": list(provider.get("provider_missing_evidence", [])),
                    })
                evidence_requests.append({
                    **requirement,
                    "status": "provider_available" if providers else "operator_evidence_required",
                    "provider_candidates": providers,
                })
            feedback_inputs = {"entry_point": entry_point}
            source_bindings = payload.get("source_input_bindings", {})
            if isinstance(source_bindings, Mapping):
                for requirement in operation.get("prerequisites", ()):
                    if not isinstance(requirement, Mapping) or requirement.get("kind") != "input":
                        continue
                    key = str(requirement.get("key") or "")
                    binding = source_bindings.get(key)
                    accepted_types = set(requirement.get("asset_types") or ())
                    source_types = (
                        set(binding.get("asset_types") or ())
                        if isinstance(binding, Mapping) else set()
                    )
                    value = binding.get("value") if isinstance(binding, Mapping) else None
                    if (
                        key and isinstance(value, str) and value.strip()
                        and accepted_types and source_types
                        and source_types.issubset(accepted_types)
                    ):
                        feedback_inputs[key] = value
            feedback_plan_candidate: Mapping[str, Any] | None = None
            if engagement is not None:
                try:
                    current_plan = build_operation_plan(
                        engagement=engagement,
                        operation_id=operation_id,
                        entry_point=entry_point,
                        inputs=feedback_inputs,
                        verified_evidence=verified_evidence,
                    )
                except ValueError:
                    current_plan = None
                if current_plan is not None:
                    feedback_plan_candidate = {
                        "status": current_plan.get("status", "not_evaluated"),
                        "missing_prerequisites": current_plan.get(
                            "missing_prerequisites", []
                        ),
                        "operator_input_requests": current_plan.get(
                            "operator_input_requests", []
                        ),
                        "plan": current_plan,
                    }
            feedback_plan = (
                feedback_plan_candidate.get("plan", {})
                if isinstance(feedback_plan_candidate, Mapping)
                and isinstance(feedback_plan_candidate.get("plan"), Mapping)
                else {}
            )
            forward_candidates = list(candidate.get("forward_candidates", []))
            if isinstance(feedback_plan_candidate, Mapping):
                refreshed_missing = list(
                    feedback_plan_candidate.get("missing_prerequisites", [])
                )
                refreshed_verified = {
                    str(item.get("key"))
                    for item in feedback_plan.get("verified_evidence", [])
                    if isinstance(item, Mapping) and item.get("key")
                }
                current_suggested = feedback_plan.get("suggested_branches", branches)
                if (
                    isinstance(current_suggested, Sequence)
                    and not isinstance(current_suggested, (str, bytes, bytearray))
                    and current_suggested
                ):
                    branches = list(current_suggested)
                current_forward = feedback_plan.get(
                    "forward_candidates", forward_candidates
                )
                if (
                    isinstance(current_forward, Sequence)
                    and not isinstance(current_forward, (str, bytes, bytearray))
                    and current_forward
                ):
                    forward_candidates = list(current_forward)
                current_providers = {
                    str(branch.get("operation", {}).get("operation_id")):
                    branch.get("operation", {})
                    for branch in current_suggested
                    if isinstance(branch, Mapping)
                    and isinstance(branch.get("operation"), Mapping)
                } if isinstance(current_suggested, Sequence) else {}
                evidence_requests = [
                    {
                        **requirement,
                        "status": (
                            "verified" if requirement.get("key") in refreshed_verified
                            else "provider_available"
                            if any(
                                str(provider_id) in current_providers
                                for provider_id in requirement.get("providers", [])
                            )
                            else "operator_evidence_required"
                        ),
                        "provider_candidates": [
                            {
                                "operation_id": str(provider_id),
                                "title": current_providers[str(provider_id)].get("title"),
                                "phase": current_providers[str(provider_id)].get("phase"),
                                "missing_inputs": list(
                                    current_providers[str(provider_id)].get(
                                        "provider_missing_inputs", []
                                    )
                                ),
                                "missing_evidence": list(
                                    current_providers[str(provider_id)].get(
                                        "provider_missing_evidence", []
                                    )
                                ),
                            }
                            for provider_id in requirement.get("providers", [])
                            if str(provider_id) in current_providers
                        ],
                    }
                    for requirement in prerequisites["required_evidence"]
                ]
            projected[action_id] = {
                "action_id": action_id,
                "kind": "worker_feedback_candidate",
                "asset_id": source_task_id,
                "asset_type": "worker_result",
                "asset_value": f"Task {source_task_id[:8]} · attempt {source_attempt}",
                "domain": candidate.get("domain", operation.get("domain")),
                "phase": operation.get("phase"),
                "operation_id": operation_id,
                "title": f"Follow-up: {candidate.get('title') or operation.get('title')}",
                "reason": (
                    "Suggested by the immutable refresh event for a successful Worker Task. "
                    "Recheck inputs and verified Evidence before planning."
                ),
                "matched_entry_points": [entry_point],
                "inputs": feedback_inputs,
                "required_inputs": prerequisites["required_inputs"],
                "required_evidence": prerequisites["required_evidence"],
                "evidence_requests": evidence_requests,
                "expected_evidence": list(candidate.get("expected_evidence", [])),
                "planner_status": (
                    feedback_plan_candidate.get("status", status)
                    if isinstance(feedback_plan_candidate, Mapping) else status
                ),
                "missing_prerequisites": (
                    refreshed_missing if isinstance(feedback_plan_candidate, Mapping)
                    else list(candidate.get("missing_prerequisites", []))
                ),
                "operator_input_requests": (
                    list(feedback_plan_candidate.get("operator_input_requests", []))
                    if isinstance(feedback_plan_candidate, Mapping)
                    else list(candidate.get("operator_input_requests", []))
                ),
                "suggested_branches": list(branches) if isinstance(branches, Sequence) else [],
                "forward_candidates": forward_candidates,
                "verified_evidence": list(feedback_plan.get("verified_evidence", []))
                if isinstance(feedback_plan, Mapping) else [],
                "evidence_refs": [],
                "worker_feedback": {
                    "candidate_key": candidate_key,
                    "source_task_id": source_task_id,
                    "source_attempt": source_attempt,
                    "source_plan_id": source_plan_id,
                    "source_plan_sha256": source_plan_sha256,
                    "source_input_bindings": (
                        dict(payload.get("source_input_bindings", {}))
                        if isinstance(payload.get("source_input_bindings"), Mapping)
                        else {}
                    ),
                },
                "handoff": handoff_projection,
                "lifecycle_status": (
                    str(handoff.get("task_status"))
                    if handoff is not None else "not_handed_off"
                ),
                "requires_operator_selection": True,
                "planner_review_required": True,
                "automatic_task_creation": False,
                "automatic_execution": False,
            }
    # Expose every planner branch as its own selectable action. The parent
    # recommendation remains available; branch actions are independently
    # re-planned when opened and never inherit unverified Evidence.
    branch_actions: dict[str, dict[str, object]] = {}
    for parent in tuple(projected.values()):
        parent_operation_id = str(parent.get("operation_id") or "")
        feedback = parent.get("worker_feedback", {})
        if not isinstance(feedback, Mapping):
            continue
        branches: list[tuple[str, Mapping[str, object]]] = []
        for branch in parent.get("suggested_branches", []):
            if not isinstance(branch, Mapping):
                continue
            operation_data = branch.get("operation")
            if isinstance(operation_data, Mapping):
                branches.append((str(branch.get("branch_type") or "backward"), operation_data))
        for branch in parent.get("forward_candidates", []):
            if isinstance(branch, Mapping):
                branches.append(("forward", branch))

        seen_operations: set[str] = set()
        for branch_type, branch_data in branches:
            branch_operation_id = str(branch_data.get("operation_id") or "")
            branch_operation = operations.get(branch_operation_id)
            if (
                not branch_operation_id
                or branch_operation is None
                or branch_operation_id == parent_operation_id
                or branch_operation_id in seen_operations
            ):
                continue
            seen_operations.add(branch_operation_id)
            declared_entry_points = tuple(
                str(value) for value in branch_operation.get("entry_points", ())
            )
            parent_entry_point = str(
                (parent.get("inputs") or {}).get("entry_point") or ""
            )
            if parent_entry_point in declared_entry_points:
                branch_entry_point = parent_entry_point
            else:
                branch_entry_point = next(
                    (value for value in declared_entry_points if value != "*"),
                    "campaign_context",
                )
            prerequisites = describe_operation_prerequisites(branch_operation)
            missing_inputs = list(branch_data.get("provider_missing_inputs", []))
            missing_evidence = list(branch_data.get("provider_missing_evidence", []))
            if not missing_inputs and not missing_evidence:
                missing_prerequisites = list(branch_data.get("missing_prerequisites", []))
            else:
                missing_prerequisites = [
                    *({"kind": "input", "key": str(key)} for key in missing_inputs),
                    *({"kind": "evidence", "key": str(key)} for key in missing_evidence),
                ]
            branch_inputs = {"entry_point": branch_entry_point}
            source_bindings = feedback.get("source_input_bindings", {})
            if isinstance(source_bindings, Mapping):
                for requirement in branch_operation.get("prerequisites", ()):
                    if not isinstance(requirement, Mapping) or requirement.get("kind") != "input":
                        continue
                    key = str(requirement.get("key") or "")
                    binding = source_bindings.get(key)
                    accepted_types = set(requirement.get("asset_types") or ())
                    source_types = (
                        set(binding.get("asset_types") or ())
                        if isinstance(binding, Mapping) else set()
                    )
                    value = binding.get("value") if isinstance(binding, Mapping) else None
                    if (
                        key and isinstance(value, str) and value.strip()
                        and accepted_types and source_types
                        and source_types.issubset(accepted_types)
                    ):
                        branch_inputs[key] = value
            branch_plan_candidate: Mapping[str, Any] | None = None
            if engagement is not None:
                try:
                    current_plan = build_operation_plan(
                        engagement=engagement,
                        operation_id=branch_operation_id,
                        entry_point=branch_entry_point,
                        inputs=branch_inputs,
                        verified_evidence=verified_evidence,
                    )
                except ValueError:
                    current_plan = None
                if current_plan is not None:
                    branch_plan_candidate = {
                        "status": current_plan.get("status", "not_evaluated"),
                        "missing_prerequisites": current_plan.get(
                            "missing_prerequisites", []
                        ),
                        "operator_input_requests": current_plan.get(
                            "operator_input_requests", []
                        ),
                        "plan": current_plan,
                    }
            refreshed_plan = (
                branch_plan_candidate.get("plan", {})
                if isinstance(branch_plan_candidate, Mapping)
                and isinstance(branch_plan_candidate.get("plan"), Mapping)
                else {}
            )
            refreshed_missing = (
                list(branch_plan_candidate.get("missing_prerequisites", []))
                if isinstance(branch_plan_candidate, Mapping)
                else missing_prerequisites
            )
            refreshed_verified = {
                str(item.get("key"))
                for item in refreshed_plan.get("verified_evidence", [])
                if isinstance(item, Mapping) and item.get("key")
            } if isinstance(refreshed_plan, Mapping) else set()
            refreshed_suggested = (
                refreshed_plan.get("suggested_branches", [])
                if isinstance(refreshed_plan, Mapping) else []
            )
            refreshed_providers = {
                str(branch.get("operation", {}).get("operation_id")):
                branch.get("operation", {})
                for branch in refreshed_suggested
                if isinstance(branch, Mapping)
                and isinstance(branch.get("operation"), Mapping)
            } if isinstance(refreshed_suggested, Sequence) else {}
            refreshed_evidence_requests = [
                {
                    **requirement,
                    "status": (
                        "verified" if requirement.get("key") in refreshed_verified
                        else "provider_available"
                        if any(
                            str(provider_id) in refreshed_providers
                            for provider_id in requirement.get("providers", [])
                        )
                        else "operator_evidence_required"
                    ),
                    "provider_candidates": [
                        {
                            "operation_id": str(provider_id),
                            "title": refreshed_providers[str(provider_id)].get("title"),
                            "phase": refreshed_providers[str(provider_id)].get("phase"),
                            "missing_inputs": list(
                                refreshed_providers[str(provider_id)].get(
                                    "provider_missing_inputs", []
                                )
                            ),
                            "missing_evidence": list(
                                refreshed_providers[str(provider_id)].get(
                                    "provider_missing_evidence", []
                                )
                            ),
                        }
                        for provider_id in requirement.get("providers", [])
                        if str(provider_id) in refreshed_providers
                    ],
                }
                for requirement in prerequisites["required_evidence"]
            ]
            branch_action_id = _stable_id(
                str(parent.get("action_id") or ""),
                branch_type,
                branch_operation_id,
            )
            parent_candidate_key = str(feedback.get("candidate_key") or "")
            branch_candidate_key = _worker_feedback_branch_key(
                parent_candidate_key, branch_type, branch_operation_id, branch_entry_point
            )
            branch_feedback = {
                **feedback,
                "candidate_key": branch_candidate_key,
                "parent_candidate_key": parent_candidate_key,
                "branch_type": branch_type,
                "branch_operation_id": branch_operation_id,
                "branch_entry_point": branch_entry_point,
            }
            branch_handoff = handoffs_by_candidate.get(
                (
                    str(feedback.get("source_task_id") or ""),
                    feedback.get("source_attempt"),
                    branch_candidate_key,
                    branch_operation_id,
                    branch_entry_point,
                )
            )
            branch_handoff_projection = (
                {
                    "handoff_id": branch_handoff.get("handoff_id"),
                    "plan_id": branch_handoff.get("plan_id"),
                    "task_id": branch_handoff.get("task_id"),
                    "task_status": branch_handoff.get("task_status"),
                    "task_attempt": branch_handoff.get("task_attempt"),
                    "error_text": (
                        str(branch_handoff.get("error_text") or "")[:1000] or None
                    ),
                    "tool_id": branch_handoff.get("tool_id"),
                    "target": branch_handoff.get("target"),
                    "artifact_count": branch_handoff.get("artifact_count"),
                    "resume_supported": branch_handoff.get("resume_supported") is True,
                    "created_at": branch_handoff.get("created_at"),
                    "updated_at": branch_handoff.get("updated_at"),
                }
                if branch_handoff is not None else None
            )
            # Branch actions use a deterministic identity derived from their parent
            # candidate and exact branch operation/entry point.
            branch_actions[branch_action_id] = {
                **parent,
                "action_id": branch_action_id,
                "kind": "worker_feedback_branch",
                "parent_operation_id": parent_operation_id,
                "branch_type": branch_type,
                "operation_id": branch_operation_id,
                "worker_feedback": branch_feedback,
                "handoff": branch_handoff_projection,
                "lifecycle_status": (
                    str(branch_handoff.get("task_status"))
                    if branch_handoff is not None else "not_handed_off"
                ),
                "title": f"{branch_type.title()} branch: "
                         f"{branch_operation.get('title') or branch_operation_id}",
                "domain": branch_operation.get("domain"),
                "phase": branch_operation.get("phase"),
                "reason": (
                    f"Suggested {branch_type} dependency of {parent_operation_id}. "
                    "Select it to re-evaluate its own prerequisites and Evidence."
                ),
                "matched_entry_points": [branch_entry_point],
                "inputs": branch_inputs,
                "required_inputs": prerequisites["required_inputs"],
                "required_evidence": prerequisites["required_evidence"],
                "evidence_requests": refreshed_evidence_requests,
                "expected_evidence": list(branch_operation.get("expected_evidence", [])),
                "planner_status": (
                    branch_plan_candidate.get("status", "not_evaluated")
                    if isinstance(branch_plan_candidate, Mapping)
                    else "not_evaluated"
                ),
                "missing_prerequisites": refreshed_missing,
                "operator_input_requests": (
                    list(branch_plan_candidate.get("operator_input_requests", []))
                    if isinstance(branch_plan_candidate, Mapping)
                    else prerequisites["required_inputs"]
                ),
                "verified_evidence": list(refreshed_plan.get("verified_evidence", []))
                if isinstance(refreshed_plan, Mapping) else [],
                "suggested_branches": list(refreshed_suggested)
                if isinstance(refreshed_suggested, Sequence) else [],
                "forward_candidates": list(refreshed_plan.get("forward_candidates", []))
                if isinstance(refreshed_plan, Mapping) else [],
                "requires_operator_selection": True,
                "planner_review_required": True,
                "automatic_task_creation": False,
                "automatic_execution": False,
            }
    projected.update(branch_actions)
    return sorted(
        projected.values(),
        key=lambda item: (
            str(item.get("phase") or ""),
            str(item.get("operation_id") or ""),
            str(item.get("worker_feedback", {}).get("source_task_id") or ""),
            str(item.get("action_id") or ""),
        ),
    )

def build_campaign_discovery_snapshot(
    *,
    engagement: Mapping[str, Any],
    assets: Sequence[Mapping[str, object] | object],
    observations: Sequence[Mapping[str, object] | object],
    relationships: Sequence[Mapping[str, object] | object],
    inputs_by_operation: Mapping[
        str, Mapping[str, Any] | Sequence[Mapping[str, Any]]
    ] | None = None,
    evidence: Sequence[str] = (),
    verified_evidence: Mapping[str, Mapping[str, Any]] | None = None,
    registry: Sequence[Mapping[str, object]] | None = None,
    worker_feedback_events: Sequence[Mapping[str, object]] = (),
    core_operation_handoffs: Sequence[Mapping[str, object]] = (),
    stage_progress: Sequence[Mapping[str, Any] | object] = (),
) -> dict[str, object]:
    """Build one campaign discovery snapshot from the current engagement state.

    Discovery and classification remain read-only projections over records that
    the caller has already loaded for this engagement. The snapshot keeps asset
    entry-point candidates separate from global operation-plan candidates, and
    preserves the source references that explain each candidate or coverage gap.
    """
    engagement_id = str(engagement.get("engagement_id") or "").strip()
    if not engagement_id:
        raise ValueError("Campaign discovery requires an Engagement identifier.")
    profile = str(engagement.get("assessment_profile") or "black_box").strip().lower()
    progress_by_stage: dict[str, dict[str, Any]] = {}
    for record in stage_progress:
        if isinstance(record, Mapping):
            record_data = dict(record)
        elif hasattr(record, "model_dump"):
            record_data = record.model_dump(mode="json")
        else:
            record_data = {
                "stage_id": getattr(record, "stage_id", None),
                "status": getattr(record, "status", None),
                "visit_count": getattr(record, "visit_count", 0),
                "started_at": getattr(record, "started_at", None),
                "completed_at": getattr(record, "completed_at", None),
                "skipped_at": getattr(record, "skipped_at", None),
            }
        stage_id = str(record_data.get("stage_id") or "")
        if stage_id not in ASSESSMENT_STAGE_IDS:
            continue
        status = str(record_data.get("status") or "not_started")
        if status not in {"not_started", "in_progress", "completed", "skipped"}:
            status = "not_started"
        progress_by_stage[stage_id] = {
            "stage_id": stage_id,
            "status": status,
            "visit_count": max(0, int(record_data.get("visit_count") or 0)),
            "started_at": record_data.get("started_at"),
            "completed_at": record_data.get("completed_at"),
            "skipped_at": record_data.get("skipped_at"),
        }
    stage_progress_projection = [
        progress_by_stage.get(stage_id, {
            "stage_id": stage_id, "status": "not_started", "visit_count": 0,
            "started_at": None, "completed_at": None, "skipped_at": None,
        })
        for stage_id in ASSESSMENT_STAGE_IDS
    ]
    if not profile:
        raise ValueError("Campaign discovery requires an assessment profile.")

    operation_records = (
        tuple(registry) if registry is not None else tuple(list_core_operations())
    )
    surface = build_attack_surface_map(
        engagement_id=engagement_id,
        assets=assets,
        observations=observations,
        relationships=relationships,
    )
    workflows = build_surface_workflow_registry(
        surface=surface,
        assessment_profile=profile,
        registry=operation_records,
    )

    candidates_by_asset: dict[str, list[dict[str, object]]] = {}
    for group in workflows.groups:
        for candidate in group.candidates:
            candidates_by_asset.setdefault(candidate.asset_id, []).append(
                candidate.model_dump(mode="json")
            )

    operation_by_id = {
        str(item.get("operation_id")): item for item in operation_records
        if item.get("operation_id")
    }
    combined_inputs: dict[str, list[Mapping[str, Any]]] = {}
    for operation_id, supplied in (inputs_by_operation or {}).items():
        if isinstance(supplied, Mapping):
            contexts = [dict(supplied)]
        elif isinstance(supplied, Sequence) and not isinstance(
            supplied, (str, bytes, bytearray)
        ):
            contexts = [dict(item) for item in supplied if isinstance(item, Mapping)]
        else:
            contexts = []
        if contexts:
            combined_inputs[str(operation_id)] = contexts

    nodes_by_id = {node.asset_id: node for node in surface.nodes}
    inputs_by_asset_operation: dict[tuple[str, str], dict[str, Any]] = {}
    for group in workflows.groups:
        for candidate in group.candidates:
            if candidate.status != "candidate":
                continue
            node = nodes_by_id.get(candidate.asset_id)
            operation = operation_by_id.get(candidate.operation_id)
            if node is None or operation is None:
                continue
            matched = sorted(candidate.matched_entry_points)
            declared_entry_points = tuple(
                str(value) for value in operation.get("entry_points", [])
            )
            preferred_entry_point = preferred_entry_point_for_asset(
                node.asset_type, matched, declared_entry_points
            )
            context: dict[str, Any] = {
                "entry_point": preferred_entry_point,
                "asset_id": node.asset_id,
                "asset_type": node.asset_type,
            }
            for requirement in operation.get("prerequisites", []):
                if not isinstance(requirement, Mapping) or requirement.get("kind") != "input":
                    continue
                accepted_types = requirement.get("asset_types", ())
                if (
                    isinstance(accepted_types, (list, tuple))
                    and node.asset_type in accepted_types
                    and requirement.get("key")
                ):
                    context[str(requirement["key"])] = node.canonical_value
            operation_contexts = combined_inputs.setdefault(
                candidate.operation_id, []
            )
            context_key = _context_key(context)
            if context_key not in {_context_key(item) for item in operation_contexts}:
                operation_contexts.append(context)
            inputs_by_asset_operation[(node.asset_id, candidate.operation_id)] = context

    planner = build_campaign_operation_candidates(
        engagement=engagement,
        inputs_by_operation=combined_inputs,
        evidence=evidence,
        verified_evidence=verified_evidence,
    )
    planner_by_context = {
        (str(item.get("operation_id")), str(item.get("context_key"))): item
        for item in planner.get("candidates", [])
        if isinstance(item, Mapping)
    }

    coverage: list[dict[str, object]] = []
    next_actions: list[dict[str, object]] = []
    for node in surface.nodes:
        candidates = candidates_by_asset.get(node.asset_id, [])
        evidence_refs = _asset_evidence_refs(node)
        conflict_categories = sorted({
            str(item.get("category") or "unknown")
            for item in node.classification_conflicts
        })
        if conflict_categories:
            gap_type = "classification_conflict"
            status = "assessed_with_gaps"
            missing = [
                f"review conflicting {category} claims and their source observations"
                for category in conflict_categories
            ]
        elif node.domain is None:
            gap_type = "asset_domain_unclassified"
            status = "partial"
            missing = [
                "obtain domain/platform evidence sufficient to classify this asset",
                "select a manual or domain-specific assessment entry point",
            ]
        elif node.classification_status != "classified":
            gap_type = "classification_evidence_missing"
            status = "partial"
            missing = [
                "collect at least one provenance-bound observation for this asset",
                "corroborate the asset's platform, role, or technology before narrowing workflows",
            ]
        elif not candidates:
            gap_type = "no_registered_operation_for_entry_point"
            status = "not_assessed"
            missing = [
                "select a supported operation or import additional domain-specific evidence"
            ]
        elif all(item.get("status") == "profile_incompatible" for item in candidates):
            gap_type = "no_profile_compatible_operation"
            status = "assessed_with_gaps"
            missing = [
                "review the assessment profile or choose a compatible manual workflow"
            ]
        else:
            gap_type = None
            status = "partial" if node.classification_status != "classified" else "assessed"
            missing = []

        coverage_id = (
            _stable_id(engagement_id, node.asset_id, gap_type, *evidence_refs)
            if gap_type
            else None
        )
        coverage.append({
            "asset_id": node.asset_id,
            "asset_type": node.asset_type,
            "domain": node.domain,
            "classification_status": node.classification_status,
            "status": status,
            "gap_id": coverage_id,
            "gap_type": gap_type,
            "missing_evidence": missing,
            "evidence_refs": evidence_refs,
            "candidate_operation_count": len(candidates),
            "profile_compatible_operation_count": sum(
                item.get("status") == "candidate" for item in candidates
            ),
        })

        for item in candidates:
            if item.get("status") != "candidate":
                continue
            operation_id = str(item.get("operation_id") or "")
            matched = sorted(
                str(value) for value in item.get("matched_entry_points", [])
            )
            operation = operation_by_id.get(operation_id, {})
            prerequisite_summary = describe_operation_prerequisites(operation)
            required_inputs = prerequisite_summary["required_inputs"]
            required_evidence = prerequisite_summary["required_evidence"]
            action_inputs = inputs_by_asset_operation.get(
                (node.asset_id, operation_id),
                {"entry_point": matched[0] if matched else ""},
            )
            planner_candidate = planner_by_context.get(
                (operation_id, _context_key(action_inputs))
            )
            planner_plan = (
                planner_candidate.get("plan", {})
                if isinstance(planner_candidate, Mapping)
                else {}
            )
            suggested_branches = (
                list(planner_candidate.get("suggested_branches", []))
                if isinstance(planner_candidate, Mapping) else []
            )
            branch_by_operation = {
                str(branch.get("operation", {}).get("operation_id")): branch.get("operation", {})
                for branch in suggested_branches
                if isinstance(branch, Mapping)
                and isinstance(branch.get("operation"), Mapping)
            }
            evidence_requests = []
            for requirement in required_evidence:
                provider_records = [
                    {
                        "operation_id": provider_id,
                        "title": branch_by_operation.get(provider_id, {}).get("title"),
                        "phase": branch_by_operation.get(provider_id, {}).get("phase"),
                        "missing_inputs": list(
                            branch_by_operation.get(provider_id, {}).get(
                                "provider_missing_inputs", []
                            )
                        ),
                        "missing_evidence": list(
                            branch_by_operation.get(provider_id, {}).get(
                                "provider_missing_evidence", []
                            )
                        ),
                    }
                    for provider_id in requirement.get("providers", [])
                    if str(provider_id) in branch_by_operation
                ]
                evidence_requests.append({
                    **requirement,
                    "status": (
                        "verified" if requirement.get("key") in {
                            item.get("key") for item in (
                                planner_plan.get("verified_evidence", [])
                                if isinstance(planner_plan, Mapping) else []
                            ) if isinstance(item, Mapping)
                        }
                        else "provider_available" if provider_records
                        else "operator_evidence_required"
                    ),
                    "provider_candidates": provider_records,
                })
            next_actions.append({
                "action_id": _stable_id(
                    engagement_id, node.asset_id, operation_id, *matched
                ),
                "kind": "inspect_operation",
                "asset_id": node.asset_id,
                "asset_type": node.asset_type,
                "asset_value": node.canonical_value,
                "domain": item.get("domain"),
                "phase": item.get("phase"),
                "operation_id": operation_id,
                "title": item.get("title"),
                "summary": item.get("summary", ""),
                "operator_evidence_only": item.get("operator_evidence_only") is True,
                "reason": (
                    "The registered operation accepts this asset's declared entry "
                    "point; inspect its exact inputs and evidence prerequisites before planning."
                ),
                "matched_entry_points": matched,
                "inputs": dict(action_inputs),
                "required_inputs": required_inputs,
                "required_evidence": required_evidence,
                "evidence_requests": evidence_requests,
                "expected_evidence": list(operation.get("expected_evidence") or []),
                "planner_status": (
                    planner_candidate.get("status")
                    if isinstance(planner_candidate, Mapping)
                    else "not_evaluated"
                ),
                "missing_prerequisites": (
                    list(planner_candidate.get("missing_prerequisites", []))
                    if isinstance(planner_candidate, Mapping) else []
                ),
                "operator_input_requests": (
                    list(planner_candidate.get("operator_input_requests", []))
                    if isinstance(planner_candidate, Mapping) else []
                ),
                "suggested_branches": suggested_branches,
                "forward_candidates": (
                    list(planner_candidate.get("forward_candidates", []))
                    if isinstance(planner_candidate, Mapping) else []
                ),
                "verified_evidence": (
                    list(planner_plan.get("verified_evidence", []))
                    if isinstance(planner_plan, Mapping) else []
                ),
                "evidence_refs": evidence_refs,
                "requires_operator_selection": True,
                "planner_review_required": True,
                "automatic_task_creation": False,
                "automatic_execution": False,
            })

    next_actions.sort(key=lambda item: (
        str(item.get("phase") or ""),
        str(item.get("domain") or ""),
        str(item.get("operation_id") or ""),
        str(item.get("asset_id") or ""),
    ))
    coverage.sort(key=lambda item: (
        str(item.get("domain") or "unknown"),
        str(item.get("asset_type") or ""),
        str(item.get("asset_id") or ""),
    ))

    # Classification coverage alone is insufficient: an asset can be known while
    # its applicable operations still lack required inputs or verified Evidence.
    operation_gaps_by_asset: dict[str, dict[tuple[str, str, str], dict[str, object]]] = {}
    for action in next_actions:
        asset_id = str(action.get("asset_id") or "")
        operation_id = str(action.get("operation_id") or "")
        missing = action.get("missing_prerequisites", [])
        if not asset_id or not operation_id or not isinstance(missing, Sequence):
            continue
        for prerequisite in missing:
            if not isinstance(prerequisite, Mapping):
                continue
            kind = str(prerequisite.get("kind") or "unknown")
            key = str(prerequisite.get("key") or "")
            if not key:
                continue
            gap = {
                "operation_id": operation_id,
                "operation_title": str(action.get("title") or operation_id),
                "kind": kind,
                "key": key,
            }
            operation_gaps_by_asset.setdefault(asset_id, {})[(operation_id, kind, key)] = gap

    for item in coverage:
        asset_id = str(item.get("asset_id") or "")
        operation_gaps = sorted(
            operation_gaps_by_asset.get(asset_id, {}).values(),
            key=lambda gap: (
                str(gap["operation_id"]), str(gap["kind"]), str(gap["key"])
            ),
        )
        item["operation_prerequisite_gaps"] = operation_gaps
        item["operation_prerequisite_gap_count"] = len(operation_gaps)
        item["missing_prerequisites"] = [
            {"operation_id": gap["operation_id"], "kind": gap["kind"], "key": gap["key"]}
            for gap in operation_gaps
        ]
        if operation_gaps:
            if item.get("gap_type") is None:
                item["gap_type"] = "operation_prerequisites_missing"
            if item.get("status") == "assessed":
                item["status"] = "assessed_with_gaps"
            evidence_refs = item.get("evidence_refs", [])
            item["gap_id"] = _stable_id(
                engagement_id,
                asset_id,
                str(item.get("gap_type") or ""),
                *(str(value) for value in evidence_refs),
                *(
                    f"{gap['operation_id']}:{gap['kind']}:{gap['key']}"
                    for gap in operation_gaps
                ),
            )

    gap_count = sum(item["gap_id"] is not None for item in coverage)
    operation_prerequisite_gap_count = sum(
        item["operation_prerequisite_gap_count"] for item in coverage
    )
    worker_feedback_candidates = build_worker_feedback_candidates(
        engagement_id=engagement_id,
        events=worker_feedback_events,
        registry=operation_records,
        engagement=engagement,
        verified_evidence=verified_evidence,
        handoffs=core_operation_handoffs,
    )
    context_bound_evidence_categories = sorted({
        str(record.get("key"))
        for candidate in planner.get("candidates", [])
        if isinstance(candidate, Mapping)
        and isinstance(candidate.get("plan"), Mapping)
        for record in candidate["plan"].get("verified_evidence", [])
        if isinstance(record, Mapping) and record.get("key")
    })
    return {
        "engagement_id": engagement_id,
        "active_stage_id": engagement.get("active_stage_id"),
        "stage_progress": stage_progress_projection,
        "entry_point": "campaign_discovery",
        "attack_surface": surface.model_dump(mode="json"),
        "surface_workflows": workflows.model_dump(mode="json"),
        "campaign_operation_candidates": planner,
        "coverage": coverage,
        "next_actions": next_actions,
        "worker_feedback_candidates": worker_feedback_candidates,
        "summary": {
            "asset_count": len(surface.nodes),
            "stage_count": len(stage_progress_projection),
            "in_progress_stage_count": sum(
                item["status"] == "in_progress" for item in stage_progress_projection
            ),
            "completed_stage_count": sum(
                item["status"] == "completed" for item in stage_progress_projection
            ),
            "skipped_stage_count": sum(
                item["status"] == "skipped" for item in stage_progress_projection
            ),
            "classified_asset_count": sum(
                item["classification_status"] == "classified" for item in coverage
            ),
            "assets_with_conflicts": sum(
                item["gap_type"] == "classification_conflict" for item in coverage
            ),
            "unsupported_asset_count": len(workflows.unsupported_asset_ids),
            "coverage_gap_count": gap_count,
            "operation_prerequisite_gap_count": operation_prerequisite_gap_count,
            "asset_operation_candidate_count": len(next_actions),
            "worker_feedback_candidate_count": len(worker_feedback_candidates),
            "campaign_operation_count": planner["summary"]["operation_count"],
            "campaign_ready_operation_count": planner["summary"]["ready_count"],
            "verified_evidence_category_count": len(context_bound_evidence_categories),
            "verified_evidence_categories": context_bound_evidence_categories,
            "confirmed_relationship_count": surface.confirmed_edge_count,
            "hypothesis_relationship_count": surface.hypothesis_edge_count,
        },
        "automatic_task_creation": False,
        "automatic_execution": False,
        "interpretation": (
            "This is a read-only discovery snapshot, not a completed assessment. "
            "Asset operation candidates are derived from the exact declared asset "
            "entry point and retain classification/observation provenance. Campaign "
            "operation plans are evaluated separately against context-bound verified "
            "Evidence. Missing coverage remains explicit; hypotheses are not promoted "
            "to confirmed relationships, and no recommendation creates or executes a Task."
        ),
    }
