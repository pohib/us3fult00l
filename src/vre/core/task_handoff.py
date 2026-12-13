"""Shared Core operation-plan to Task Manager handoff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from vre.core.operations import list_core_operations
from vre.storage import create_task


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
) -> dict[str, object]:
    """Create, but never dispatch, a Task from an integrity-verified ready plan."""
    if getattr(engagement, "status", None) != "active":
        raise ValueError("Engagement is not active.")
    plan = stored_plan.get("plan")
    if not isinstance(plan, dict) or plan.get("status") != "ready_for_analysis":
        raise ValueError(
            "Only a ready Core operation plan can be handed to Task Manager."
        )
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
    plan_id = plan_id_value
    task = create_task(
        engagement_id=engagement_id,
        task_type="core_operation",
        target=target,
        action=operation["action_category"],
        tool_id=tool_id,
        idempotency_key=idempotency_key,
        created_by=created_by,
        input_data={
            "aptt_core_operation": {
                "plan_id": plan_id,
                "plan_sha256": stored_plan["plan_sha256"],
                "operation_id": operation_id,
                "entry_point": entry_point,
            },
            "operator_inputs": operator_inputs,
            "verified_evidence": plan.get("verified_evidence", []),
            "expected_evidence": plan.get("expected_evidence", []),
        },
        approval_required=approval_required,
        third_party=third_party,
        stealth_strategy_snapshot=plan.get("stealth_strategy"),
        stealth_strategy_version_snapshot=plan.get("stealth_strategy_version"),
    )
    return {
        "task": task.model_dump(mode="json"),
        "plan": {
            "plan_id": plan_id,
            "plan_sha256": stored_plan["plan_sha256"],
            "operation_id": operation_id,
            "entry_point": entry_point,
        },
        "handoff": {
            "scope_rechecked": True,
            "impact_profile_rechecked": True,
            "operating_mode_applied": True,
            "automatic_execution": False,
        },
    }
