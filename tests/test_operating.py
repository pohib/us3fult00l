from __future__ import annotations

import pytest

from vre.core.operating import (
    DispatchState,
    ExecutionImpactProfile,
    OperatingMode,
    decide_task_dispatch,
    impact_profile_allows_action,
)
from vre.core.scope import ScopeAction


@pytest.mark.parametrize(
    ("profile", "action", "allowed"),
    [
        ("passive", ScopeAction.PASSIVE_COLLECTION, True),
        ("passive", ScopeAction.ACTIVE_SCANNING, False),
        ("low_impact", ScopeAction.LOW_IMPACT_DISCOVERY, True),
        ("low_impact", ScopeAction.AUTHENTICATED_CHECKS, False),
        ("active", ScopeAction.DIAGNOSTIC_VALIDATION, True),
        ("active", ScopeAction.EXPLOIT_EXECUTION, False),
        ("intrusive", ScopeAction.EXPLOIT_EXECUTION, True),
    ],
)
def test_impact_profiles_are_action_ceilings(
    profile: str, action: ScopeAction, allowed: bool
) -> None:
    assert impact_profile_allows_action(profile, action) is allowed


def test_manual_mode_requires_explicit_operator_start() -> None:
    decision = decide_task_dispatch(
        operating_mode=OperatingMode.MANUAL,
        policy_allowed=True,
        impact_allowed=True,
        approval_required=False,
    )

    assert decision.state is DispatchState.WAITING_FOR_OPERATOR


def test_assisted_mode_requires_approval_even_if_policy_does_not() -> None:
    decision = decide_task_dispatch(
        operating_mode="assisted",
        policy_allowed=True,
        impact_allowed=True,
        approval_required=False,
    )

    assert decision.state is DispatchState.WAITING_FOR_APPROVAL


def test_automated_mode_dispatches_only_policy_eligible_tasks() -> None:
    ready = decide_task_dispatch(
        operating_mode="automated",
        policy_allowed=True,
        impact_allowed=True,
        approval_required=False,
    )
    approval = decide_task_dispatch(
        operating_mode="automated",
        policy_allowed=True,
        impact_allowed=True,
        approval_required=True,
    )
    denied = decide_task_dispatch(
        operating_mode="automated",
        policy_allowed=False,
        impact_allowed=True,
        approval_required=False,
    )

    assert ready.state is DispatchState.READY
    assert approval.state is DispatchState.WAITING_FOR_APPROVAL
    assert denied.state is DispatchState.BLOCKED_POLICY


def test_manual_start_does_not_bypass_separate_approval() -> None:
    decision = decide_task_dispatch(
        operating_mode="manual",
        policy_allowed=True,
        impact_allowed=True,
        approval_required=True,
        operator_started=True,
    )

    assert decision.state is DispatchState.WAITING_FOR_APPROVAL


def test_impact_denial_is_independent_of_operating_mode() -> None:
    decision = decide_task_dispatch(
        operating_mode="automated",
        policy_allowed=True,
        impact_allowed=False,
        approval_required=False,
    )

    assert decision.state is DispatchState.BLOCKED_IMPACT
