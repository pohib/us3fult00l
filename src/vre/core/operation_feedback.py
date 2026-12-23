"""Deterministic Worker-result feedback into the Core operation planner."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from vre.core.campaign_discovery import (
    build_campaign_discovery_snapshot,
    current_worker_feedback_events,
)
from vre.core.evidence_resolver import (
    resolve_core_evidence_sources,
    resolve_core_worker_report_evidence,
)
from vre.core.operations import build_campaign_operation_candidates, list_core_operations
from vre.core.tasks import TaskStatus
from vre.storage import (
    get_core_operation_plan,
    get_engagement,
    get_engagement_report_source,
    get_engagement_sbom_document,
    get_kubernetes_assessment_analysis,
    get_report,
    get_task,
    list_asset_relationships,
    list_assets,
    list_core_operation_handoffs,
    list_core_operation_task_results,
    list_engagement_asset_observations,
    list_engagement_core_operation_refreshes,
    list_engagement_stage_progress,
    list_tasks,
    record_core_operation_refresh_event,
    resolve_core_task_artifact_evidence,
)


def _source_input_bindings(
    operation: Mapping[str, Any] | None,
    request_inputs: Mapping[str, Any],
) -> dict[str, dict[str, object]]:
    """Retain only bounded, typed asset inputs that are safe to reuse in branches."""
    if not isinstance(operation, Mapping):
        return {}
    bindings: dict[str, dict[str, object]] = {}
    sensitive_markers = frozenset({
        "password", "passwd", "secret", "token", "credential", "authorization",
        "auth", "key", "apikey", "cookie", "session", "bearer", "private",
    })
    for prerequisite in operation.get("prerequisites", ()):
        if not isinstance(prerequisite, Mapping) or prerequisite.get("kind") != "input":
            continue
        key = str(prerequisite.get("key") or "")
        normalized_key = "".join(character for character in key.casefold() if character.isalnum())
        key_tokens = {
            token for token in re.split(r"[^a-z0-9]+", key.casefold()) if token
        }
        asset_types = tuple(
            str(value) for value in prerequisite.get("asset_types", ())
            if isinstance(value, str) and value
        )
        value = request_inputs.get(key)
        if (
            not key
            or key_tokens.intersection(sensitive_markers)
            or any(marker in normalized_key for marker in ("apikey", "privatekey", "clientsecret"))
            or not asset_types or not isinstance(value, str) or not value.strip()
            or len(value) > 2048 or any(ord(character) < 32 for character in value)
        ):
            continue
        try:
            parsed = urlsplit(value)
        except ValueError:
            continue
        if parsed.username is not None or parsed.password is not None:
            continue
        query_names = {
            name.casefold()
            for name, _value in parse_qsl(parsed.query, keep_blank_values=True)
        }
        if any(
            marker in name for name in query_names
            for marker in (
                "token", "secret", "password", "passwd", "signature", "auth",
                "key", "credential", "cookie", "session", "bearer",
            )
        ):
            continue
        bindings[key] = {"value": value, "asset_types": list(asset_types)}
    return bindings


def _refresh_discovery_projection(
    *,
    engagement: Any,
    engagement_id: str,
    inputs_by_operation: dict[str, list[dict[str, object]]],
    verified_evidence: dict[str, dict[str, object]],
    refresh_event: Mapping[str, object],
) -> dict[str, object]:
    """Persist Discovery from the same post-Task evidence and current attempt."""
    try:
        refresh_events = list_engagement_core_operation_refreshes(
            engagement_id, limit=200
        )
        refresh_events.append({
            **dict(refresh_event),
            "task_type": "core_operation",
            "task_status": "succeeded",
        })
        snapshot = build_campaign_discovery_snapshot(
            engagement=engagement.model_dump(mode="json"),
            assets=list_assets(engagement_id),
            observations=list_engagement_asset_observations(engagement_id),
            relationships=list_asset_relationships(engagement_id),
            inputs_by_operation=inputs_by_operation,
            verified_evidence=verified_evidence,
            registry=tuple(list_core_operations()),
            worker_feedback_events=current_worker_feedback_events(
                engagement_id=engagement_id,
                events=refresh_events,
            ),
            core_operation_handoffs=list_core_operation_handoffs(
                engagement_id, limit=500
            ),
            stage_progress=list_engagement_stage_progress(engagement_id),
        )
        snapshot.setdefault("engagement_id", engagement_id)
        from vre.core.discovery_service import refresh_campaign_discovery_snapshot

        persisted = refresh_campaign_discovery_snapshot(
            engagement_id,
            actor="worker",
            snapshot_override=snapshot,
        )
        return {
            "status": "refreshed",
            "snapshot_id": persisted.get("snapshot_id"),
            "snapshot_revision": persisted.get("revision"),
            "snapshot_sha256": persisted.get("snapshot_sha256"),
            "snapshot_duplicate": persisted.get("duplicate") is True,
            "summary": snapshot["summary"],
            "coverage": [
                {
                    key: item.get(key)
                    for key in (
                        "asset_id", "status", "gap_id", "gap_type",
                        "operation_prerequisite_gap_count",
                    )
                }
                for item in snapshot.get("coverage", [])[:200]
            ],
            "next_actions": [
                {
                    key: item.get(key)
                    for key in (
                        "action_id", "asset_id", "operation_id", "entry_point",
                        "planner_status", "missing_prerequisites",
                        "requires_operator_selection",
                    )
                }
                for item in snapshot.get("next_actions", [])[:200]
            ],
            "worker_feedback_candidates": [
                {
                    key: item.get(key)
                    for key in (
                        "action_id", "kind", "operation_id", "title",
                        "planner_status", "missing_prerequisites",
                        "lifecycle_status", "handoff", "worker_feedback",
                        "requires_operator_selection",
                    )
                }
                for item in snapshot.get("worker_feedback_candidates", [])[:200]
            ],
            "truncated": (
                len(snapshot.get("coverage", [])) > 200
                or len(snapshot.get("next_actions", [])) > 200
                or len(snapshot.get("worker_feedback_candidates", [])) > 200
            ),
            "automatic_task_creation": False,
            "automatic_execution": False,
        }
    except Exception as exc:
        # Discovery is secondary: its failure must not fail a completed Task.
        return {
            "status": "unavailable",
            "error": f"{type(exc).__name__}: {exc}"[:1000],
            "automatic_task_creation": False,
            "automatic_execution": False,
        }

def refresh_core_operation_candidates_after_task(
    task_id: str, *, actor: str, refresh_revision: str | None = None
) -> dict[str, object] | None:
    """Refresh and append planner candidates after one successful Core Worker Task.

    Only the exact immutable plan lineage may supply operation inputs. Nmap and
    Nuclei reports use raw-source resolvers where available; legacy Nmap reports
    may fall back to a lineage-checked normalized Worker report with an explicit
    raw-source-integrity limitation. Other Worker observations remain unverified.
    Task artifacts satisfy Evidence prerequisites only after append-only review.
    """
    task = get_task(task_id)
    if task is None or task.status is not TaskStatus.SUCCEEDED:
        return None
    lineage = task.input.get("aptt_core_operation")
    if not isinstance(lineage, dict):
        return None

    refresh_key = f"{task.task_id}:{task.attempt}"
    if refresh_revision is not None:
        revision = refresh_revision.strip()
        if (
            not revision
            or len(revision) > 128
            or not revision.replace("-", "").replace("_", "").isalnum()
        ):
            raise ValueError("Planner refresh revision must be a short stable identifier.")
        refresh_key = f"{refresh_key}:review:{revision}"
    try:
        engagement_id = str(task.engagement_id)
        plan_id = str(lineage.get("plan_id") or "")
        if not plan_id:
            raise ValueError("Completed Core Task has no plan ID lineage.")
        stored_plan = get_core_operation_plan(engagement_id, plan_id)
        if stored_plan is None:
            raise ValueError("Completed Core Task references a missing plan.")
        expected_lineage = {
            "plan_id": stored_plan["plan_id"],
            "plan_sha256": stored_plan["plan_sha256"],
            "operation_id": stored_plan["operation_id"],
            "entry_point": stored_plan["entry_point"],
        }
        if lineage != expected_lineage:
            raise ValueError("Completed Core Task does not match its immutable plan lineage.")
        request = stored_plan.get("request")
        if not isinstance(request, dict):
            raise ValueError("Core operation plan request is unavailable.")
        operation_id = str(stored_plan["operation_id"])
        entry_point = str(stored_plan["entry_point"])
        request_inputs = request.get("inputs", {})
        if (
            request.get("operation_id") != operation_id
            or request.get("entry_point") != entry_point
            or not isinstance(request_inputs, dict)
        ):
            raise ValueError("Core operation plan request does not match its saved identity.")
        tasks = list_tasks(engagement_id, limit=500)
        plan_cache: dict[str, dict[str, object] | None] = {}
        result_cache: dict[str, list[dict[str, object]]] = {}
        successful_core_tasks: list[
            tuple[Any, dict[str, object], dict[str, object]]
        ] = []
        for candidate_task in tasks:
            if candidate_task.status is not TaskStatus.SUCCEEDED:
                continue
            candidate_lineage = candidate_task.input.get("aptt_core_operation")
            if not isinstance(candidate_lineage, dict):
                continue
            candidate_plan_id = str(candidate_lineage.get("plan_id") or "")
            if not candidate_plan_id:
                continue
            if candidate_plan_id not in plan_cache:
                plan_cache[candidate_plan_id] = get_core_operation_plan(
                    engagement_id, candidate_plan_id
                )
            candidate_plan = plan_cache[candidate_plan_id]
            if candidate_plan is None:
                continue
            candidate_expected_lineage = {
                "plan_id": candidate_plan["plan_id"],
                "plan_sha256": candidate_plan["plan_sha256"],
                "operation_id": candidate_plan["operation_id"],
                "entry_point": candidate_plan["entry_point"],
            }
            if candidate_lineage != candidate_expected_lineage:
                continue
            if candidate_plan_id not in result_cache:
                result_cache[candidate_plan_id] = list_core_operation_task_results(
                    engagement_id, candidate_plan_id
                )
            candidate_result = next(
                (
                    item for item in result_cache[candidate_plan_id]
                    if (
                        item.get("task_id") == candidate_task.task_id
                        and item.get("attempt") == candidate_task.attempt
                    )
                ),
                None,
            )
            if (
                candidate_result is None
                or candidate_result.get("status") != TaskStatus.SUCCEEDED.value
                or candidate_result.get("attempt") != candidate_task.attempt
            ):
                continue
            successful_core_tasks.append((
                candidate_task, candidate_plan, candidate_result
            ))

        trigger_result = next(
            (
                item for item in successful_core_tasks
                if item[0].task_id == task_id
            ),
            None,
        )
        if trigger_result is None:
            raise ValueError(
                "Completed Core Task result or artifact lineage is inconsistent."
            )

        engagement = get_engagement(engagement_id)
        if engagement is None or engagement.status != "active":
            raise ValueError("Planner refresh requires the active Task Engagement.")

        inputs_by_operation: dict[str, list[dict[str, object]]] = {}
        evidence_sources: list[dict[str, object]] = []
        seen_reports: set[tuple[str, str]] = set()
        for candidate_task, candidate_plan, candidate_result in successful_core_tasks:
            candidate_operation_id = str(candidate_plan["operation_id"])
            candidate_entry_point = str(candidate_plan["entry_point"])
            candidate_request = candidate_plan.get("request")
            candidate_inputs = (
                candidate_request.get("inputs", {})
                if isinstance(candidate_request, dict) else {}
            )
            if (
                isinstance(candidate_request, dict)
                and isinstance(candidate_inputs, dict)
                and candidate_request.get("operation_id") == candidate_operation_id
                and candidate_request.get("entry_point") == candidate_entry_point
            ):
                operation_context = {
                    **candidate_inputs,
                    "entry_point": candidate_entry_point,
                }
                contexts = inputs_by_operation.setdefault(
                    candidate_operation_id, []
                )
                if operation_context not in contexts:
                    contexts.append(operation_context)
            candidate_payload = candidate_result.get("result")
            if not isinstance(candidate_payload, dict):
                continue
            raw_report_id = candidate_payload.get("report_id")
            report_id = (
                str(raw_report_id)
                if isinstance(raw_report_id, int) and not isinstance(raw_report_id, bool)
                else raw_report_id.strip()
                if isinstance(raw_report_id, str) and raw_report_id.isdecimal()
                else None
            )
            if report_id is None:
                continue
            source_type = (
                "network_report_artifact" if candidate_task.tool_id == "nmap"
                else "web_report_artifact" if candidate_task.tool_id == "nuclei"
                else None
            )
            if source_type is None or (source_type, report_id) in seen_reports:
                continue
            seen_reports.add((source_type, report_id))
            source: dict[str, object] = {
                "source_type": source_type,
                "source_id": report_id,
                "task_id": str(candidate_task.task_id),
            }
            if source_type == "network_report_artifact":
                source["target"] = candidate_task.target
            else:
                source["base_url"] = candidate_task.target
            evidence_sources.append(source)

        verified_evidence: dict[str, dict[str, object]] = {}
        rejected_report_sources: list[dict[str, object]] = []
        normalized_report_fallbacks: list[dict[str, object]] = []
        for source in evidence_sources:
            resolver_source = {
                key: value for key, value in source.items() if key != "task_id"
            }
            try:
                resolved_source = resolve_core_evidence_sources(
                    engagement_id,
                    [resolver_source],
                    load_kubernetes_analysis=get_kubernetes_assessment_analysis,
                    load_sbom_document=get_engagement_sbom_document,
                    load_network_report=get_engagement_report_source,
                    load_web_report=get_engagement_report_source,
                    load_source_code_report=get_engagement_report_source,
                )
            except (OSError, RuntimeError, ValueError) as exc:
                fallback_error: Exception | None = None
                fallback_resolved: dict[str, dict[str, object]] = {}
                if source.get("source_type") == "network_report_artifact":
                    source_task = next(
                        (
                            candidate_task
                            for candidate_task, _candidate_plan, _candidate_result
                            in successful_core_tasks
                            if str(candidate_task.task_id) == str(source.get("task_id"))
                        ),
                        None,
                    )
                    try:
                        report = get_report(int(str(source["source_id"])))
                        if source_task is not None and report is not None:
                            fallback_resolved = resolve_core_worker_report_evidence(
                                engagement_id,
                                source_task,
                                report,
                                target=str(source.get("target", "")),
                            )
                        else:
                            raise ValueError(
                                "Normalized report or its succeeded source Task is unavailable."
                            )
                    except (OSError, RuntimeError, ValueError, TypeError) as fallback_exc:
                        fallback_error = fallback_exc
                if fallback_resolved:
                    for category, record in fallback_resolved.items():
                        current = verified_evidence.setdefault(
                            category,
                            {"resolver": "combined_verified_sources", "sources": []},
                        )
                        current_sources = current["sources"]
                        record_sources = record.get("sources", [])
                        if isinstance(current_sources, list) and isinstance(
                            record_sources, list
                        ):
                            current_sources.extend(record_sources)
                    normalized_report_fallbacks.append({
                        "task_id": str(source.get("task_id")),
                        "report_id": str(source["source_id"]),
                        "categories": sorted(fallback_resolved),
                        "raw_source_integrity_verified": False,
                        "normalized_report_lineage_verified": True,
                    })
                    continue
                reason = (
                    f"{type(exc).__name__}: {exc}"
                    if fallback_error is None
                    else (
                        f"Raw source resolver: {type(exc).__name__}: {exc}; "
                        f"normalized report fallback: "
                        f"{type(fallback_error).__name__}: {fallback_error}"
                    )
                )
                rejected_report_sources.append({
                    "source_type": source["source_type"],
                    "source_id": source["source_id"],
                    "task_id": source.get("task_id"),
                    "reason": reason[:1000],
                    "evidence_promoted": False,
                })
                continue
            for category, record in resolved_source.items():
                current = verified_evidence.setdefault(
                    category, {"resolver": "combined_verified_sources", "sources": []}
                )
                current_sources = current["sources"]
                if isinstance(current_sources, list):
                    current_sources.extend(record.get("sources", []))

        inputs_by_operation.setdefault(
            operation_id,
            {**request_inputs, "entry_point": entry_point},
        )
        reviewed_artifact_evidence = resolve_core_task_artifact_evidence(
            engagement_id
        )
        for category, record in reviewed_artifact_evidence.items():
            current = verified_evidence.setdefault(
                category, {"resolver": "combined_verified_sources", "sources": []}
            )
            current["sources"].extend(record["sources"])

        refreshed = build_campaign_operation_candidates(
            engagement=engagement.model_dump(mode="json"),
            inputs_by_operation=inputs_by_operation,
            evidence=(),
            verified_evidence=verified_evidence,
        )
        candidates: list[dict[str, object]] = []
        seen: set[str] = set()
        public_fields = (
            "operation_id", "title", "domain", "phase", "entry_point", "context_key", "status",
            "missing_prerequisites", "operator_input_requests", "suggested_branches",
            "forward_candidates", "expected_evidence",
        )
        for candidate in refreshed.get("candidates", []):
            if not isinstance(candidate, dict):
                continue
            operation_key = (
                f"{candidate.get('operation_id', '')}:"
                f"{candidate.get('entry_point', '')}:"
                f"{candidate.get('context_key', '')}"
            )
            if operation_key in seen:
                continue
            seen.add(operation_key)
            projected = {key: candidate[key] for key in public_fields if key in candidate}
            projected["candidate_key"] = hashlib.sha256(
                operation_key.encode("utf-8")
            ).hexdigest()
            projected["automatic_task_creation"] = False
            projected["automatic_execution"] = False
            candidates.append(projected)

        summary = refreshed.get("summary", {})
        source_operation = next(
            (
                item for item in list_core_operations()
                if item.get("operation_id") == operation_id
            ),
            None,
        )
        source_input_bindings = _source_input_bindings(
            source_operation, request_inputs if isinstance(request_inputs, dict) else {}
        )

        refresh_payload: dict[str, object] = {
            "refresh_key": refresh_key,
            "source_input_bindings": source_input_bindings,
            "engagement_id": engagement_id,
            "source_task_id": task_id,
            "source_attempt": task.attempt,
            "source_plan_id": plan_id,
            "source_plan_sha256": stored_plan["plan_sha256"],
            "source_operation_id": operation_id,
            "status": "completed",
            "summary": summary,
            "ready_operations": refreshed.get("ready_operations", []),
            "verified_evidence_categories": sorted(verified_evidence),
            "evidence_sources": evidence_sources,
            "rejected_report_sources": rejected_report_sources,
            "normalized_report_fallbacks": normalized_report_fallbacks,
            "source_resolution_warning_count": len(rejected_report_sources),
            "candidate_count": len(candidates),
            "candidates": candidates,
            "automatic_task_creation": False,
            "automatic_execution": False,
        }
        discovery_refresh = _refresh_discovery_projection(
            engagement=engagement,
            engagement_id=engagement_id,
            inputs_by_operation=inputs_by_operation,
            verified_evidence=verified_evidence,
            refresh_event={
                "task_id": task_id,
                "task_attempt": task.attempt,
                "event_type": "core_operation_candidates_refreshed",
                "payload": refresh_payload,
            },
        )
        payload: dict[str, object] = {
            **refresh_payload,
            "refresh_key": refresh_key,
            "engagement_id": engagement_id,
            "source_task_id": task_id,
            "source_attempt": task.attempt,
            "source_plan_id": plan_id,
            "source_plan_sha256": stored_plan["plan_sha256"],
            "source_operation_id": operation_id,
            "status": "completed",
            "discovery_refresh": discovery_refresh,
            "automatic_task_creation": False,
            "automatic_execution": False,
            "interpretation": (
                "Planner candidates were refreshed from the completed Task's exact "
                "plan context and trusted Evidence resolvers. Raw observations and "
                "unreviewed artifacts remain unverified; no Task was created or run."
            ),
        }
        return record_core_operation_refresh_event(
            task_id,
            expected_attempt=task.attempt,
            actor=actor,
            event_type="core_operation_candidates_refreshed",
            payload=payload,
        )
    except Exception as exc:
        failure: dict[str, object] = {
            "refresh_key": refresh_key,
            "engagement_id": str(task.engagement_id),
            "source_task_id": task_id,
            "source_attempt": task.attempt,
            "status": "failed",
            "error": f"{type(exc).__name__}: {exc}"[:4000],
            "automatic_task_creation": False,
            "automatic_execution": False,
        }
        return record_core_operation_refresh_event(
            task_id,
            expected_attempt=task.attempt,
            actor=actor,
            event_type="core_operation_candidates_refresh_failed",
            payload=failure,
        )
