"""Operating-mode and execution-impact policy primitives.

Operating mode controls task orchestration only. It never grants target or
action authorization; those decisions remain separate policy inputs.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from vre.core.scope import ScopeAction


class OperatingMode(StrEnum):
    MANUAL = "manual"
    ASSISTED = "assisted"
    AUTOMATED = "automated"


class ExecutionImpactProfile(StrEnum):
    PASSIVE = "passive"
    LOW_IMPACT = "low_impact"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"


class DispatchState(StrEnum):
    BLOCKED_POLICY = "blocked_policy"
    BLOCKED_IMPACT = "blocked_impact"
    WAITING_FOR_OPERATOR = "waiting_for_operator"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    READY = "ready"


class DispatchDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    state: DispatchState
    reason: str


_ACTION_CEILINGS: dict[ExecutionImpactProfile, frozenset[ScopeAction]] = {
    ExecutionImpactProfile.PASSIVE: frozenset({ScopeAction.PASSIVE_COLLECTION}),
    ExecutionImpactProfile.LOW_IMPACT: frozenset(
        {ScopeAction.PASSIVE_COLLECTION, ScopeAction.LOW_IMPACT_DISCOVERY}
    ),
    ExecutionImpactProfile.ACTIVE: frozenset(
        {
            ScopeAction.PASSIVE_COLLECTION,
            ScopeAction.LOW_IMPACT_DISCOVERY,
            ScopeAction.ACTIVE_SCANNING,
            ScopeAction.AUTHENTICATED_CHECKS,
            ScopeAction.DIAGNOSTIC_VALIDATION,
        }
    ),
    ExecutionImpactProfile.INTRUSIVE: frozenset(ScopeAction),
}


def impact_profile_allows_action(
    profile: ExecutionImpactProfile | str,
    action: ScopeAction | str,
) -> bool:
    """Return whether an action is below the engagement's impact ceiling."""
    normalized_profile = ExecutionImpactProfile(profile)
    normalized_action = ScopeAction(action)
    return normalized_action in _ACTION_CEILINGS[normalized_profile]


def decide_task_dispatch(
    *,
    operating_mode: OperatingMode | str,
    policy_allowed: bool,
    impact_allowed: bool,
    approval_required: bool,
    operator_started: bool = False,
    approval_granted: bool = False,
) -> DispatchDecision:
    """Resolve orchestration eligibility without granting policy permissions."""
    mode = OperatingMode(operating_mode)
    if not policy_allowed:
        return DispatchDecision(
            state=DispatchState.BLOCKED_POLICY,
            reason="Independent target/action policy denied this task.",
        )
    if not impact_allowed:
        return DispatchDecision(
            state=DispatchState.BLOCKED_IMPACT,
            reason="The engagement execution-impact profile does not permit this task.",
        )
    if mode is OperatingMode.MANUAL and not operator_started:
        return DispatchDecision(
            state=DispatchState.WAITING_FOR_OPERATOR,
            reason="Manual mode requires the operator to start each task explicitly.",
        )
    if mode is OperatingMode.ASSISTED and not approval_granted:
        return DispatchDecision(
            state=DispatchState.WAITING_FOR_APPROVAL,
            reason="Assisted mode requires operator approval before task execution.",
        )
    if approval_required and not approval_granted:
        return DispatchDecision(
            state=DispatchState.WAITING_FOR_APPROVAL,
            reason="This action requires a separate approval before execution.",
        )
    if mode is OperatingMode.AUTOMATED:
        return DispatchDecision(
            state=DispatchState.READY,
            reason="Automated mode may dispatch this policy-eligible task.",
        )
    return DispatchDecision(
        state=DispatchState.READY,
        reason="The operator's required task initiation/approval is present.",
    )
