# ruff: noqa: I001
from __future__ import annotations

import hashlib
import json

import pytest

from vre.core.task_handoff import handoff_core_operation_plan


_EVIDENCE_CONTENT = b"validated session evidence"
_EVIDENCE_SHA256 = hashlib.sha256(_EVIDENCE_CONTENT).hexdigest()


class _Namespace:
    def __init__(self, **values):
        self.__dict__.update(values)


def _namespace(**values):
    return _Namespace(**values)


def _stored_plan(*, operation_id: str, entry_point: str) -> dict[str, object]:
    plan = {
        "engagement_id": "engagement-1",
        "selected_operation": operation_id,
        "entry_point": entry_point,
        "status": "ready_for_analysis",
        "stealth_strategy": {},
        "stealth_strategy_version": 1,
        "verified_evidence": [
            {
                "key": "access.session_observations",
                "sources": [
                    {
                        "record_id": "evidence-1",
                        "subject_id": "asset-1",
                        "task_id": "task-source-1",
                        "artifact_id": "artifact-1",
                        "artifact_sha256": _EVIDENCE_SHA256,
                        "session_ref": "session-1",
                    }
                ],
            }
        ],
        "expected_evidence": ["internal.host_inventory"],
    }
    digest = hashlib.sha256(
        json.dumps(
            plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    return {
        "plan_id": "plan-1",
        "engagement_id": "engagement-1",
        "plan_sha256": digest,
        "operation_id": operation_id,
        "entry_point": entry_point,
        "request": {"inputs": {"session_ref": "session-1"}},
        "plan": plan,
    }


def _fresh_post_access_lineage(*, state: str = "validated", superseded: bool = False):
    context = _namespace(
        engagement_id="engagement-1",
        session_id="session-1",
        state=state,
        asset_id="asset-1",
        evidence_record_ids=("evidence-1",),
    )
    record = _namespace(
        record_id="evidence-1",
        engagement_id="engagement-1",
        subject_kind="asset",
        subject_id="asset-1",
        evidence_kind="validation",
        outcome="validated",
        task_id="task-source-1",
        artifact_id="artifact-1",
        artifact_sha256=_EVIDENCE_SHA256,
        supersedes_id=None,
    )
    records = [record]
    if superseded:
        records.append(_namespace(
            record_id="evidence-replacement",
            engagement_id="engagement-1",
            supersedes_id="evidence-1",
        ))
    return [context], records


def test_wildcard_core_operation_accepts_post_access_entry_point(monkeypatch) -> None:
    created: dict[str, object] = {}

    def create_task(**kwargs):
        created.update(kwargs)
        return _namespace(
            task_id="task-1",
            model_dump=lambda mode="json": {
                "task_id": "task-1",
                "status": "awaiting_operator",
            }
        )

    monkeypatch.setattr("vre.core.task_handoff.create_task", create_task)
    monkeypatch.setattr(
        "vre.core.task_handoff.list_core_operation_handoffs",
        lambda *_args, **_kwargs: [],
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.record_core_operation_handoff",
        lambda engagement_id, **kwargs: {
            "handoff_id": "handoff-1", "engagement_id": engagement_id,
            "task_id": kwargs["task_id"], "task_status": "awaiting_operator",
            "duplicate": False,
        },
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.get_task_artifact",
        lambda task_id, artifact_id: {
            "task_id": task_id,
            "artifact_id": artifact_id,
            "engagement_id": "engagement-1",
            "content": _EVIDENCE_CONTENT,
            "sha256": _EVIDENCE_SHA256,
            "size_bytes": len(_EVIDENCE_CONTENT),
            "attempt": 1,
            "task_attempt": 1,
            "task_status": "succeeded",
        },
    )

    result = handoff_core_operation_plan(
        engagement_id="engagement-1",
        engagement=_namespace(status="active"),
        stored_plan=_stored_plan(
            operation_id="internal.environment_review",
            entry_point="post_access_context",
        ),
        target="session-1",
        tool_id="operator-review",
        idempotency_key="handoff-1",
        created_by="operator",
        priority=85,
        access_contexts=_fresh_post_access_lineage()[0],
        evidence_records=_fresh_post_access_lineage()[1],
    )

    assert result["task"]["task_id"] == "task-1"
    assert created["priority"] == 85
    assert result["plan"]["entry_point"] == "post_access_context"
    assert created["input_data"]["aptt_core_operation"]["entry_point"] == (
        "post_access_context"
    )
    assert result["handoff"]["automatic_execution"] is False
    task_input = created["input_data"]
    assert task_input["verified_evidence"][0]["sources"][0]["record_id"] == (
        "evidence-1"
    )
    assert task_input["verified_evidence"][0]["sources"][0]["artifact_sha256"] == (
        _EVIDENCE_SHA256
    )
    assert task_input["expected_evidence"] == ["internal.host_inventory"]


def test_explicit_core_operation_entry_points_remain_restricted(monkeypatch) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("Task creation must not happen for an unsupported entry point.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )

    with pytest.raises(ValueError, match="no longer matches"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=_stored_plan(
                operation_id="network.service_inventory",
                entry_point="post_access_context",
            ),
            target="192.0.2.10",
            tool_id="nmap",
            idempotency_key="handoff-2",
            created_by="operator",
        )



def test_tampered_core_plan_is_rejected_before_task_creation(monkeypatch) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("A tampered plan must never create a Task.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )
    stored = _stored_plan(
        operation_id="internal.environment_review",
        entry_point="post_access_context",
    )
    stored["plan"]["verified_evidence"] = []

    with pytest.raises(ValueError, match="SHA-256 integrity"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=stored,
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-tampered",
            created_by="operator",
        )


def test_cross_engagement_core_plan_is_rejected_before_task_creation(monkeypatch) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("A foreign Engagement plan must never create a Task.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )
    stored = _stored_plan(
        operation_id="internal.environment_review",
        entry_point="post_access_context",
    )
    stored["engagement_id"] = "engagement-2"

    with pytest.raises(ValueError, match="different engagement"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=stored,
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-cross-engagement",
            created_by="operator",
        )


def test_core_plan_metadata_must_match_hashed_plan_before_handoff(monkeypatch) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("Inconsistent plan metadata must never create a Task.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )
    stored = _stored_plan(
        operation_id="internal.environment_review",
        entry_point="post_access_context",
    )
    stored["entry_point"] = "different_entry_point"

    with pytest.raises(ValueError, match="metadata is inconsistent"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=stored,
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-metadata",
            created_by="operator",
        )



def test_active_engagement_identity_must_match_handoff_scope(monkeypatch) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("A mismatched active Engagement must never create a Task.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )
    stored = _stored_plan(
        operation_id="internal.environment_review",
        entry_point="post_access_context",
    )

    with pytest.raises(ValueError, match="Active Engagement identity"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(
                status="active", engagement_id="engagement-2"
            ),
            stored_plan=stored,
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-wrong-active-engagement",
            created_by="operator",
        )



@pytest.mark.parametrize(
    ("context_state", "superseded", "message"),
    [
        ("revoked", False, "no longer eligible"),
        ("validated", True, "superseded"),
    ],
)
def test_post_access_handoff_rejects_stale_session_or_superseded_evidence(
    monkeypatch, context_state: str, superseded: bool, message: str
) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("Stale post-access evidence must never create a Task.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )
    contexts, records = _fresh_post_access_lineage(
        state=context_state, superseded=superseded
    )
    with pytest.raises(ValueError, match=message):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=_stored_plan(
                operation_id="internal.environment_review",
                entry_point="post_access_context",
            ),
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-stale-lineage",
            created_by="operator",
            access_contexts=contexts,
            evidence_records=records,
        )


@pytest.mark.parametrize(
    ("artifact_attempt", "task_attempt", "task_status"),
    [
        (1, 2, "succeeded"),
        (1, 1, "failed"),
    ],
)
def test_post_access_handoff_rejects_artifacts_outside_successful_current_attempt(
    monkeypatch, artifact_attempt: int, task_attempt: int, task_status: str
) -> None:
    monkeypatch.setattr(
        "vre.core.task_handoff.create_task",
        lambda **_kwargs: pytest.fail("Stale source artifacts must not create a Task."),
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.get_task_artifact",
        lambda *_args: {
            "task_id": "task-source-1",
            "artifact_id": "artifact-1",
            "engagement_id": "engagement-1",
            "content": _EVIDENCE_CONTENT,
            "sha256": _EVIDENCE_SHA256,
            "size_bytes": len(_EVIDENCE_CONTENT),
            "attempt": artifact_attempt,
            "task_attempt": task_attempt,
            "task_status": task_status,
        },
    )
    contexts, records = _fresh_post_access_lineage()
    with pytest.raises(ValueError, match="current successful Task attempt"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=_stored_plan(
                operation_id="internal.environment_review",
                entry_point="post_access_context",
            ),
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-stale-source-attempt",
            created_by="operator",
            access_contexts=contexts,
            evidence_records=records,
        )


def test_post_access_handoff_requires_current_engagement_lineage(
    monkeypatch,
) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("Missing current lineage must never create a Task.")

    monkeypatch.setattr(
        "vre.core.task_handoff.create_task", unexpected_create_task
    )
    contexts, records = _fresh_post_access_lineage()
    records[0].engagement_id = "engagement-2"
    with pytest.raises(ValueError, match="removed, superseded"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=_stored_plan(
                operation_id="internal.environment_review",
                entry_point="post_access_context",
            ),
            target="session-1",
            tool_id="operator-review",
            idempotency_key="handoff-foreign-lineage",
            created_by="operator",
            access_contexts=contexts,
            evidence_records=records,
        )


@pytest.mark.parametrize("artifact_mode", ["missing", "corrupt"])
def test_post_access_handoff_rejects_missing_or_corrupt_source_artifact(
    monkeypatch, artifact_mode: str
) -> None:
    def unexpected_create_task(**_kwargs):
        pytest.fail("An unverified source artifact must never create a Task.")

    monkeypatch.setattr("vre.core.task_handoff.create_task", unexpected_create_task)
    if artifact_mode == "missing":
        artifact = None
    else:
        artifact = {
            "task_id": "task-source-1",
            "artifact_id": "artifact-1",
            "engagement_id": "engagement-1",
            "content": b"tampered bytes",
            "sha256": _EVIDENCE_SHA256,
            "size_bytes": len(b"tampered bytes"),
            "attempt": 1,
            "task_attempt": 1,
            "task_status": "succeeded",
        }
    monkeypatch.setattr("vre.core.task_handoff.get_task_artifact", lambda *_args: artifact)
    contexts, records = _fresh_post_access_lineage()
    with pytest.raises(ValueError, match="missing or failed SHA-256"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active"),
            stored_plan=_stored_plan(
                operation_id="internal.environment_review",
                entry_point="post_access_context",
            ),
            target="session-1",
            tool_id="operator-review",
            idempotency_key=f"handoff-artifact-{artifact_mode}",
            created_by="operator",
            access_contexts=contexts,
            evidence_records=records,
        )



@pytest.mark.parametrize(
    "plan_status", ["impact_profile_mismatch", "profile_incompatible"]
)
def test_integrity_verified_plan_with_advisory_status_can_be_handed_off(
    monkeypatch, plan_status: str
) -> None:
    created: dict[str, object] = {}

    def create_task(**kwargs):
        created.update(kwargs)
        return _namespace(
            task_id="task-advisory-status",
            model_dump=lambda mode="json": {
                "task_id": "task-advisory-status",
                "status": "awaiting_operator",
            }
        )

    monkeypatch.setattr("vre.core.task_handoff.create_task", create_task)
    monkeypatch.setattr(
        "vre.core.task_handoff.list_core_operation_handoffs",
        lambda *_args, **_kwargs: [],
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.record_core_operation_handoff",
        lambda engagement_id, **kwargs: {
            "handoff_id": "handoff-1", "engagement_id": engagement_id,
            "task_id": kwargs["task_id"], "task_status": "awaiting_operator",
            "duplicate": False,
        },
    )
    stored = _stored_plan(
        operation_id="network.service_inventory",
        entry_point="network_target",
    )
    stored["request"]["inputs"] = {"target": "192.0.2.10"}
    stored["plan"]["status"] = plan_status
    stored["plan_sha256"] = hashlib.sha256(
        json.dumps(
            stored["plan"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()

    result = handoff_core_operation_plan(
        engagement_id="engagement-1",
        engagement=_namespace(status="active", engagement_id="engagement-1"),
        stored_plan=stored,
        target="192.0.2.10",
        tool_id="nmap",
        idempotency_key=f"handoff-advisory-status-{plan_status}",
        created_by="operator",
    )

    assert result["task"]["task_id"] == "task-advisory-status"
    assert created["tool_id"] == "nmap"
    assert result["handoff"]["scope_advisory_recorded"] is True
    assert result["handoff"]["impact_profile_recorded"] is True


def test_stale_worker_feedback_is_rejected_before_task_creation(monkeypatch) -> None:
    stored = _stored_plan(
        operation_id="network.service_inventory",
        entry_point="network_target",
    )
    stored["request"] = {
        "inputs": {"target": "192.0.2.10"},
        "source_feedback": {
            "source_task_id": "source-task",
            "source_attempt": 1,
            "source_plan_id": "source-plan",
            "source_plan_sha256": "a" * 64,
            "candidate_key": "stale-candidate",
        },
    }
    created: list[dict[str, object]] = []

    monkeypatch.setattr(
        "vre.core.task_handoff.list_core_operation_handoffs",
        lambda *_args, **_kwargs: [],
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.list_engagement_core_operation_refreshes",
        lambda *_args, **_kwargs: [],
    )
    monkeypatch.setattr(
        "vre.core.campaign_discovery.resolve_worker_feedback_candidate",
        lambda **_kwargs: (_ for _ in ()).throw(
            ValueError("Worker feedback candidate is no longer present.")
        ),
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.create_task",
        lambda **kwargs: created.append(kwargs),
    )

    with pytest.raises(ValueError, match="no longer present"):
        handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=_namespace(status="active", engagement_id="engagement-1"),
            stored_plan=stored,
            target="192.0.2.10",
            tool_id="nmap",
            idempotency_key="stale-feedback-handoff",
            created_by="operator",
        )

    assert created == []


def test_worker_feedback_preflight_preserves_exact_source_lineage(monkeypatch) -> None:
    stored = _stored_plan(
        operation_id="network.service_inventory",
        entry_point="network_target",
    )
    source_feedback = {
        "source_task_id": "source-task",
        "source_attempt": 1,
        "source_plan_id": "source-plan",
        "source_plan_sha256": "a" * 64,
        "candidate_key": "candidate-1",
    }
    stored["request"] = {
        "inputs": {"target": "192.0.2.10"},
        "source_feedback": source_feedback,
    }
    created: dict[str, object] = {}
    monkeypatch.setattr(
        "vre.core.task_handoff.list_core_operation_handoffs",
        lambda *_args, **_kwargs: [],
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.list_engagement_core_operation_refreshes",
        lambda *_args, **_kwargs: [{"event_type": "core_operation_candidates_refreshed"}],
    )
    monkeypatch.setattr(
        "vre.core.campaign_discovery.resolve_worker_feedback_candidate",
        lambda **kwargs: {
            "source_task_id": kwargs["source_task_id"],
            "source_attempt": kwargs["source_attempt"],
            "source_plan_id": "source-plan",
            "source_plan_sha256": "a" * 64,
            "candidate_key": kwargs["candidate_key"],
        },
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.create_task",
        lambda **kwargs: (
            created.update(kwargs)
            or _namespace(
                task_id="follow-up-task",
                model_dump=lambda mode="json": {"task_id": "follow-up-task"},
            )
        ),
    )
    monkeypatch.setattr(
        "vre.core.task_handoff.record_core_operation_handoff",
        lambda engagement_id, **kwargs: {
            "handoff_id": "handoff-1",
            "task_id": kwargs["task_id"],
            "task_status": "awaiting_operator",
            "duplicate": False,
        },
    )

    result = handoff_core_operation_plan(
        engagement_id="engagement-1",
        engagement=_namespace(status="active", engagement_id="engagement-1"),
        stored_plan=stored,
        target="192.0.2.10",
        tool_id="nmap",
        idempotency_key="current-feedback-handoff",
        created_by="operator",
    )
    assert result["task"]["task_id"] == "follow-up-task"
    assert created["input_data"]["source_feedback"] == source_feedback



def test_handoff_resolves_feedback_from_complete_refresh_history(monkeypatch) -> None:
    from vre.core import task_handoff
    from vre.storage import list_all_engagement_core_operation_refreshes

    seen = []

    def complete_history(engagement_id):
        seen.append(engagement_id)
        return [{"event_id": value} for value in range(450, 0, -1)]

    monkeypatch.setattr(
        task_handoff,
        "list_all_engagement_core_operation_refreshes",
        complete_history,
    )
    assert task_handoff.list_all_engagement_core_operation_refreshes(
        "engagement-with-long-history"
    )[-1]["event_id"] == 1
    assert seen == ["engagement-with-long-history"]
