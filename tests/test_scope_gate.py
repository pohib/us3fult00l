import asyncio
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from vre.core.scope import ScopeAction, ScopeDecision, ScopeRequest
from vre.tools.adapter import ExecutionContext, ExecutionDenied
from vre.tools.scope_gate import PersistentScopeExecutionGate


def _context(decision_id: str | None = None) -> ExecutionContext:
    return ExecutionContext(
        engagement_id=str(uuid4()),
        target="192.0.2.10",
        action=ScopeAction.ACTIVE_SCANNING.value,
        scope_decision_id=decision_id or str(uuid4()),
        port=443,
        protocol="tcp",
        third_party=False,
        task_id=str(uuid4()),
    )


def _prior(context: ExecutionContext, *, allowed: bool = True) -> dict[str, object]:
    request = ScopeRequest(
        engagement_id=context.engagement_id,
        target=context.target,
        action=ScopeAction(context.action),
        port=context.port,
        protocol=context.protocol,
        third_party=context.third_party,
    )
    decision = ScopeDecision(
        decision_id=context.scope_decision_id,
        allowed=allowed,
        engagement_id=context.engagement_id,
        policy_version=1,
        target=context.target,
        action=ScopeAction(context.action),
        reason="preflight decision",
        decided_at=datetime.now(UTC),
    )
    return {
        "request": request,
        "decision": decision,
        "policy_version": 1,
        "task_id": context.task_id,
        "scope_mode": "scoped",
    }


def test_persistent_gate_revalidates_and_records_fresh_decision(monkeypatch) -> None:
    context = _context()
    calls: list[tuple[ScopeRequest, str, str | None]] = []
    monkeypatch.setattr(
        "vre.storage.get_scope_decision",
        lambda engagement_id, decision_id: _prior(context),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement",
        lambda engagement_id: type("Engagement", (), {"status": "active", "scope_mode": "scoped"})(),
    )

    def record(request, *, created_by, task_id=None):
        calls.append((request, created_by, task_id))
        return ScopeDecision(
            allowed=True,
            engagement_id=request.engagement_id,
            policy_version=2,
            target=request.target,
            action=request.action,
            reason="current policy still allows action",
            decided_at=datetime.now(UTC),
        )

    monkeypatch.setattr("vre.storage.record_scope_decision", record)

    permit = asyncio.run(
        PersistentScopeExecutionGate(actor="operator").authorize(context)
    )

    assert permit.scope_decision_id == context.scope_decision_id
    assert permit.expires_at > datetime.now(UTC)
    assert len(calls) == 1
    assert calls[0][0].requested_at.tzinfo is not None
    assert calls[0][1:] == ("operator", context.task_id)


def test_persistent_gate_rejects_missing_preflight_decision(monkeypatch) -> None:
    context = _context()
    monkeypatch.setattr("vre.storage.get_scope_decision", lambda *_: None)

    with pytest.raises(ExecutionDenied, match="preflight scope decision"):
        asyncio.run(
            PersistentScopeExecutionGate(actor="operator").authorize(context)
        )


def test_persistent_gate_rejects_mismatched_target_before_revalidation(monkeypatch) -> None:
    context = _context()
    monkeypatch.setattr(
        "vre.storage.get_scope_decision",
        lambda *_: _prior(context.model_copy(update={"target": "192.0.2.11"})),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement",
        lambda engagement_id: type("Engagement", (), {"status": "active", "scope_mode": "scoped"})(),
    )
    recorded = False

    def record(*args, **kwargs):
        nonlocal recorded
        recorded = True
        raise AssertionError("A mismatched preflight must not be revalidated.")

    monkeypatch.setattr("vre.storage.record_scope_decision", record)

    with pytest.raises(ExecutionDenied, match="does not match"):
        __import__("asyncio").run(
            PersistentScopeExecutionGate(actor="operator").authorize(context)
        )
    assert recorded is False


def test_persistent_gate_fails_closed_when_current_policy_denies(monkeypatch) -> None:
    context = _context()
    monkeypatch.setattr(
        "vre.storage.get_scope_decision",
        lambda *_: _prior(context),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement",
        lambda engagement_id: type("Engagement", (), {"status": "active", "scope_mode": "scoped"})(),
    )

    def record(request, *, created_by, task_id=None):
        return ScopeDecision(
            allowed=False,
            engagement_id=request.engagement_id,
            policy_version=2,
            target=request.target,
            action=request.action,
            reason="policy was narrowed",
            decided_at=datetime.now(UTC),
        )

    monkeypatch.setattr("vre.storage.record_scope_decision", record)

    with pytest.raises(ExecutionDenied, match="policy was narrowed"):
        __import__("asyncio").run(
            PersistentScopeExecutionGate(actor="operator").authorize(context)
        )


def test_gate_rejects_invalid_actor_and_permit_lifetime() -> None:
    with pytest.raises(ValueError):
        PersistentScopeExecutionGate(actor=" ")
    with pytest.raises(ValueError):
        PersistentScopeExecutionGate(
            actor="operator", permit_lifetime=timedelta(minutes=2)
        )



def test_persistent_gate_rejects_task_lineage_mismatch(monkeypatch) -> None:
    context = _context()
    prior = _prior(context)
    prior["task_id"] = str(uuid4())
    monkeypatch.setattr("vre.storage.get_scope_decision", lambda *_: prior)
    monkeypatch.setattr(
        "vre.storage.get_engagement",
        lambda engagement_id: type("Engagement", (), {"status": "active", "scope_mode": "scoped"})(),
    )

    def record(*args, **kwargs):
        raise AssertionError("Mismatched task lineage must be rejected before revalidation.")

    monkeypatch.setattr("vre.storage.record_scope_decision", record)

    with pytest.raises(ExecutionDenied, match="task"):
        asyncio.run(PersistentScopeExecutionGate(actor="operator").authorize(context))
