"""Shared Core operation-plan to Task Manager handoff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from vre.core.operations import list_core_operations
from vre.storage import (
    create_task,
    get_task,
    get_task_artifact,
    list_all_engagement_core_operation_refreshes,
    list_core_operation_handoffs,
    record_core_operation_handoff,
)


def handoff_core_operation_plan(
    *,
    engagement_id: str,
    engagement: Any,
    stored_plan: Mapping[str, Any],
    target: str,
    tool_id: str,
    idempotency_key: str,
    created_by: str,
    approval_required: bool = False,
    third_party: bool | None = None,
    priority: int = 50,
    access_contexts: Sequence[Any] | None = None,
    evidence_records: Sequence[Any] | None = None,
    defer_dispatch: bool = False,
    batch_satisfied_prerequisites: Sequence[str] = (),
) -> dict[str, object]:
    """Create, but never dispatch, a Task from an integrity-verified Core plan."""
    if getattr(engagement, "status", None) != "active":
        raise ValueError("Engagement is not active.")
    plan = stored_plan.get("plan")
    if not isinstance(plan, dict):
        raise ValueError("Stored Core operation plan is missing its plan payload.")
    if str(stored_plan.get("engagement_id") or "") != engagement_id:
        raise ValueError("Core operation plan belongs to a different engagement.")
    active_engagement_id = getattr(engagement, "engagement_id", None)
    if (
        active_engagement_id is not None
        and str(active_engagement_id) != engagement_id
    ):
        raise ValueError("Active Engagement identity does not match the handoff.")
    plan_id_value = stored_plan.get("plan_id")
    if not isinstance(plan_id_value, str) or not plan_id_value.strip():
        raise ValueError("Core operation plan has no valid immutable plan ID.")
    plan_payload = json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    expected_digest = hashlib.sha256(plan_payload).hexdigest()
    supplied_digest = stored_plan.get("plan_sha256")
    if (
        not isinstance(supplied_digest, str)
        or supplied_digest != expected_digest
    ):
        raise ValueError("Stored Core operation plan failed SHA-256 integrity.")
    operation_id = str(stored_plan.get("operation_id") or "")
    entry_point = stored_plan.get("entry_point")
    if (
        plan.get("engagement_id") != engagement_id
        or plan.get("selected_operation") != operation_id
        or plan.get("entry_point") != entry_point
    ):
        raise ValueError("Stored Core operation plan metadata is inconsistent.")
    operation = next(
        (
            item for item in list_core_operations()
            if item.get("operation_id") == operation_id
        ),
        None,
    )
    if operation is None or (
        entry_point not in operation["entry_points"]
        and "*" not in operation["entry_points"]
    ):
        raise ValueError(
            "Stored plan no longer matches a registered Core operation."
        )
    plan_status = str(plan.get("status") or "")
    missing_prerequisites = plan.get("missing_prerequisites", [])
    if not isinstance(missing_prerequisites, list):
        raise ValueError("Stored Core operation prerequisite metadata is invalid.")
    satisfied_keys = set(batch_satisfied_prerequisites)
    if any(not isinstance(item, str) or not item.strip() for item in satisfied_keys):
        raise ValueError("Batch-satisfied prerequisite keys must be non-empty strings.")
    unresolved_prerequisites = [
        item for item in missing_prerequisites
        if not isinstance(item, dict)
        or item.get("kind") != "evidence"
        or item.get("key") not in satisfied_keys
    ]
    if unresolved_prerequisites or plan_status == "incompatible_entry_point":
        raise ValueError(
            "Task handoff requires a compatible entry point and complete required "
            f"inputs/evidence; current plan status is {plan_status!r}."
        )
    expected_tool_id = {
        "network.subdomain_enumeration": "subfinder",
        "network.dns_resolution": "dnsx",
        "web.endpoint_inventory": "httpx",
        "web.vulnerability_scan": "nuclei",
        "network.service_inventory": "nmap",
    }.get(operation_id)
    # Operations with a concrete Worker integration are bound to that adapter.
    # Other Core operations retain the generic, operator-directed Task handoff
    # used by existing workflows; they are not advertised as executable adapters.
    if expected_tool_id is not None and tool_id != expected_tool_id:
        raise ValueError(
            "Core operation plan must use its explicitly mapped Worker adapter."
        )
    saved_request = stored_plan.get("request")
    operator_inputs = (
        saved_request.get("inputs", {})
        if isinstance(saved_request, dict)
        else {}
    )
    if not isinstance(operator_inputs, dict):
        operator_inputs = {}
    target_input_key = {
        "network.dns_resolution": "domain",
        "web.endpoint_inventory": "base_url",
        "web.vulnerability_scan": "base_url",
    }.get(operation_id) or {
        "network": "target",
        "web_api": "base_url",
        "source": "source_ref",
    }.get(str(operation.get("domain")))
    expected_target = (
        operator_inputs.get(target_input_key) if target_input_key else None
    )
    if expected_target not in (None, "") and target.strip() != str(expected_target).strip():
        raise ValueError(
            "Task target must exactly match the target or source context evaluated "
            "by the Core operation plan."
        )
    if entry_point == "post_access_context":
        _validate_post_access_lineage(
            engagement_id=engagement_id,
            stored_plan=stored_plan,
            access_contexts=access_contexts,
            evidence_records=evidence_records,
        )
    plan_id = plan_id_value
    source_feedback = (
        dict(saved_request["source_feedback"])
        if isinstance(saved_request, dict)
        and isinstance(saved_request.get("source_feedback"), dict)
        else None
    )
    task_input = {
        "aptt_core_operation": {
            "plan_id": plan_id,
            "plan_sha256": stored_plan["plan_sha256"],
            "operation_id": operation_id,
            "entry_point": entry_point,
        },
        "operator_inputs": operator_inputs,
        "verified_evidence": plan.get("verified_evidence", []),
        "expected_evidence": plan.get("expected_evidence", []),
        "source_feedback": source_feedback,
    }
    existing_handoffs = list_core_operation_handoffs(
        engagement_id, plan_id=plan_id, limit=1
    )
    if existing_handoffs:
        lifecycle = {**existing_handoffs[0], "duplicate": True}
        if (
            lifecycle.get("source_task_id") != (
                source_feedback.get("source_task_id") if source_feedback else None
            )
            or lifecycle.get("source_attempt") != (
                source_feedback.get("source_attempt") if source_feedback else None
            )
            or lifecycle.get("source_candidate_key") != (
                source_feedback.get("candidate_key") if source_feedback else None
            )
        ):
            raise ValueError(
                "Core plan already has a handoff with different source feedback lineage."
            )
        existing_task = get_task(str(lifecycle["task_id"]))
        if existing_task is None:
            raise RuntimeError("Persisted Core handoff references a missing Task.")
        existing_input = existing_task.input
        existing_lineage = (
            existing_input.get("aptt_core_operation")
            if isinstance(existing_input, dict) else None
        )
        existing_operator_inputs = (
            existing_input.get("operator_inputs")
            or existing_input.get("core_operation_inputs")
            if isinstance(existing_input, dict) else None
        )
        existing_expected_evidence = (
            existing_input.get("expected_evidence")
            or existing_input.get("core_expected_evidence")
            if isinstance(existing_input, dict) else None
        )
        if (
            existing_lineage != task_input["aptt_core_operation"]
            or existing_task.target != target
            or existing_task.action != operation["action_category"]
            or existing_task.tool_id != tool_id
            or existing_task.priority != priority
            or existing_task.approval_required != approval_required
            or existing_operator_inputs != operator_inputs
            or existing_expected_evidence != plan.get("expected_evidence", [])
            or (
                existing_input.get("source_feedback") if isinstance(existing_input, dict) else None
            ) != source_feedback
        ):
            raise ValueError(
                "Core plan already has a handoff: Task idempotency key is "
                "already associated with different parameters."
            )
        return {
            "task": existing_task.model_dump(mode="json"),
            "lifecycle": lifecycle,
            "plan": {
                "plan_id": plan_id,
                "plan_sha256": stored_plan["plan_sha256"],
                "operation_id": operation_id,
                "entry_point": entry_point,
            },
            "handoff": {
                "scope_advisory_recorded": True,
                "impact_profile_recorded": True,
                "operating_mode_applied": True,
                "automatic_execution": False,
            },
        }
    if source_feedback is not None:
        # Reject already-stale recommendations before creating a Task. The
        # storage layer repeats this validation transactionally when recording
        # the handoff, closing the race between this preflight and persistence.
        from vre.core.campaign_discovery import resolve_worker_feedback_candidate

        current_source = resolve_worker_feedback_candidate(
            engagement_id=engagement_id,
            source_task_id=str(source_feedback.get("source_task_id") or ""),
            source_attempt=source_feedback.get("source_attempt"),
            candidate_key=str(source_feedback.get("candidate_key") or ""),
            operation_id=operation_id,
            entry_point=str(entry_point),
            events=list_all_engagement_core_operation_refreshes(engagement_id),
        )
        if current_source != source_feedback:
            raise ValueError(
                "Worker feedback source lineage changed after the Core plan was saved."
            )

    task = create_task(
        engagement_id=engagement_id,
        task_type="core_operation",
        target=target,
        action=operation["action_category"],
        tool_id=tool_id,
        idempotency_key=f"core-plan-{plan_id}",
        created_by=created_by,
        input_data=task_input,
        approval_required=approval_required,
        third_party=third_party,
        priority=priority,
        stealth_strategy_snapshot=plan.get("stealth_strategy"),
        stealth_strategy_version_snapshot=plan.get("stealth_strategy_version"),
        defer_dispatch=defer_dispatch,
    )
    lifecycle = record_core_operation_handoff(
        engagement_id,
        plan_id=plan_id,
        task_id=str(task.task_id),
        idempotency_key=idempotency_key,
        created_by=created_by,
        source_feedback=source_feedback,
    )
    return {
        "task": task.model_dump(mode="json"),
        "lifecycle": lifecycle,
        "plan": {
            "plan_id": plan_id,
            "plan_sha256": stored_plan["plan_sha256"],
            "operation_id": operation_id,
            "entry_point": entry_point,
        },
        "handoff": {
            "scope_advisory_recorded": True,
            "impact_profile_recorded": True,
            "operating_mode_applied": True,
            "automatic_execution": False,
        },
    }



def _validate_post_access_lineage(
    *,
    engagement_id: str,
    stored_plan: Mapping[str, Any],
    access_contexts: Sequence[Any] | None,
    evidence_records: Sequence[Any] | None,
) -> None:
    """Revalidate post-access session and artifact provenance immediately before handoff."""
    if access_contexts is None or evidence_records is None:
        raise ValueError(
            "Post-access handoff requires current Access Context and evidence history."
        )
    request = stored_plan.get("request")
    inputs = request.get("inputs", {}) if isinstance(request, Mapping) else {}
    session_ref = inputs.get("session_ref") if isinstance(inputs, Mapping) else None
    if not isinstance(session_ref, str) or not session_ref.strip():
        raise ValueError("Post-access plan has no exact Access Context session reference.")

    context = next(
        (
            item for item in access_contexts
            if str(getattr(item, "session_id", "")) == session_ref
            and str(getattr(item, "engagement_id", "")) == engagement_id
        ),
        None,
    )
    if context is None:
        raise ValueError("Post-access Access Context is no longer available in this Engagement.")
    context_state = getattr(context, "state", None)
    context_state = getattr(context_state, "value", context_state)
    if context_state not in {"observed", "validated"}:
        raise ValueError("Post-access Access Context is no longer eligible for analysis.")
    asset_id = getattr(context, "asset_id", None)
    if not asset_id:
        raise ValueError("Post-access Access Context has no linked asset.")
    linked_record_ids = {str(item) for item in (getattr(context, "evidence_record_ids", ()) or ())}

    plan = stored_plan.get("plan")
    verified = plan.get("verified_evidence", []) if isinstance(plan, Mapping) else []
    lineage = next(
        (
            item for item in verified
            if isinstance(item, Mapping)
            and item.get("key") == "access.session_observations"
        ),
        None,
    ) if isinstance(verified, list) else None
    sources = lineage.get("sources", []) if isinstance(lineage, Mapping) else []
    if not isinstance(sources, list) or not sources:
        raise ValueError("Post-access plan has no linked validated session evidence.")

    current_records = {
        str(getattr(record, "record_id", "")): record
        for record in evidence_records
        if str(getattr(record, "engagement_id", "")) == engagement_id
    }
    superseded_ids = {
        str(record.supersedes_id)
        for record in current_records.values()
        if record.supersedes_id
    }
    for source in sources:
        if not isinstance(source, Mapping):
            raise ValueError("Post-access evidence lineage is malformed.")
        record_id = str(source.get("record_id") or "")
        record = current_records.get(record_id)
        if record is None or record_id in superseded_ids:
            raise ValueError(
                "Post-access evidence was removed, superseded, or moved out of this Engagement."
            )
        outcome = getattr(record, "outcome", None)
        evidence_kind = getattr(record, "evidence_kind", None)
        subject_kind = getattr(record, "subject_kind", None)
        if (
            outcome != "validated"
            or evidence_kind != "validation"
            or subject_kind != "asset"
            or str(getattr(record, "subject_id", "")) != str(asset_id)
            or record_id not in linked_record_ids
            or not getattr(record, "task_id", None)
            or not getattr(record, "artifact_id", None)
            or not isinstance(getattr(record, "artifact_sha256", None), str)
            or len(str(record.artifact_sha256)) != 64
            or any(
                char not in "0123456789abcdef"
                for char in str(record.artifact_sha256)
            )
        ):
            raise ValueError(
                "Post-access evidence no longer matches the validated session, asset, and artifact."
            )
        if (
            str(source.get("artifact_id") or "") != str(record.artifact_id)
            or str(source.get("artifact_sha256") or "") != str(record.artifact_sha256)
            or str(source.get("session_ref") or "") != session_ref
            or str(source.get("task_id") or "") != str(record.task_id)
            or str(source.get("subject_id") or "") != str(record.subject_id)
        ):
            raise ValueError("Post-access evidence lineage does not match current source records.")
        artifact = get_task_artifact(str(record.task_id), str(record.artifact_id))
        if artifact is not None and (
            artifact.get("attempt") is None
            or artifact.get("attempt") != artifact.get("task_attempt")
            or artifact.get("task_status") != "succeeded"
        ):
            raise ValueError(
                "Post-access source artifact is not from the current successful Task attempt."
            )
        content = artifact.get("content") if isinstance(artifact, Mapping) else None
        if (
            artifact is None
            or str(artifact.get("engagement_id") or "") != engagement_id
            or str(artifact.get("task_id") or "") != str(record.task_id)
            or str(artifact.get("artifact_id") or "") != str(record.artifact_id)
            or not isinstance(content, (bytes, bytearray, memoryview))
            or hashlib.sha256(bytes(content)).hexdigest() != str(record.artifact_sha256)
            or artifact.get("sha256") != str(record.artifact_sha256)
            or (
                artifact.get("size_bytes") is not None
                and int(artifact["size_bytes"]) != len(bytes(content))
            )
        ):
            raise ValueError(
                "Post-access source artifact is missing or failed SHA-256 integrity."
            )
