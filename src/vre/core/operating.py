"""Operating-mode and execution-impact policy primitives.

Operating mode controls task orchestration only. It never grants target or
action authorization; those decisions remain separate policy inputs.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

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


class LifecycleEntryPoint(StrEnum):
    """Campaign starting phase, distinct from an operation input entry point."""

    CAMPAIGN_PLANNING = "campaign_planning"
    EXTERNAL_RECONNAISSANCE = "external_reconnaissance"
    ENUMERATION = "enumeration"
    VULNERABILITY_ASSESSMENT = "vulnerability_assessment"
    VULNERABILITY_RESEARCH = "vulnerability_research"
    EXPLOIT_RESEARCH = "exploit_research"
    EXPLOIT_POC = "exploit_poc"
    INITIAL_ACCESS = "initial_access"
    INTERNAL_RECONNAISSANCE = "internal_reconnaissance"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PERSISTENCE_ASSESSMENT = "persistence_assessment"
    LATERAL_MOVEMENT = "lateral_movement"
    POST_EXPLOITATION = "post_exploitation"
    CLEANUP_RECOVERY = "cleanup_recovery"
    REPORTING = "reporting"


class StealthStrategy(BaseModel):
    """Campaign-wide visibility and detection-assessment strategy.

    This configuration shapes planning and evidence expectations. It does not
    grant permissions, bypass policy, or promise that activity is undetectable.
    """

    model_config = ConfigDict(frozen=True)

    profile: str = Field(
        default="standard",
        pattern=r"^(standard|low_observability|controlled_detection_validation)$",
    )
    execution_mode: str = Field(
        default="controlled_validation",
        pattern=r"^(simulation|controlled_validation|analysis)$",
    )
    request_rate_per_second: int = Field(default=5, ge=1, le=100)
    max_concurrency: int = Field(default=1, ge=1, le=32)
    collection_depth: str = Field(
        default="standard", pattern=r"^(minimal|standard|comprehensive)$"
    )
    retry_budget: int = Field(default=2, ge=0, le=10)
    scheduling_windows: list[str] = Field(default_factory=list, max_length=20)
    defenders_informed: bool | None = None
    expected_telemetry: list[str] = Field(default_factory=list, max_length=50)
    detection_objectives: list[str] = Field(default_factory=list, max_length=20)
    stop_conditions: list[str] = Field(default_factory=list, max_length=20)
    recovery_plan: str = Field(default="", max_length=4000)
    operator_pause_between_phases: bool = False


_PHASE_OBJECTIVES: dict[str, str] = {
    "campaign_planning": (
        "Set visibility objectives, approved windows, expected telemetry, "
        "and recovery criteria."
    ),
    "external_reconnaissance": (
        "Collect the minimum evidence needed to characterize the external attack surface."
    ),
    "enumeration": (
        "Keep enumeration depth and collection volume aligned with the selected campaign posture."
    ),
    "vulnerability_assessment": (
        "Correlate candidate weaknesses with evidence while tracking observable test activity."
    ),
    "vulnerability_research": (
        "Correlate candidate weaknesses with evidence while tracking observable "
        "research and validation activity."
    ),
    
    "exploit_research": (
        "Research exploitability and preconditions without treating research as target execution."
    ),
    "exploit_poc": (
        "Separate PoC generation from execution and preserve an explicit execution-risk review."
    ),
    "initial_access": (
        "Distinguish attempted validation from confirmed access and record resulting telemetry."
    ),
    "internal_reconnaissance": (
        "Keep internal evidence collection tied to the active access context "
        "and campaign objectives."
    ),
    "privilege_escalation": (
        "Track privilege hypotheses, validation outcomes, and corresponding security telemetry."
    ),
    "persistence_assessment": (
        "Assess persistence exposure through simulation or controlled validation "
        "and track recovery."
    ),
    "lateral_movement": (
        "Assess candidate paths and trust relationships without inferring a successful transition."
    ),
    "post_exploitation": (
        "Record the exact permitted observation objective, evidence collected, and residual impact."
    ),
    "cleanup_recovery": (
        "Verify restoration and account for assessment-created artifacts "
        "without altering the audit record."
    ),
    "reporting": (
        "Report tested coverage, observed telemetry, unknowns, and recovery status."
    ),
}


def build_stealth_phase_context(
    phase: str,
    strategy: StealthStrategy | dict[str, object] | None = None,
) -> dict[str, object]:
    """Build phase-specific visibility guidance without imposing lifecycle order."""
    selected = (
        strategy
        if isinstance(strategy, StealthStrategy)
        else StealthStrategy.model_validate(strategy or {})
    )
    objective = _PHASE_OBJECTIVES.get(
        phase,
        (
            "Apply the campaign visibility objectives to the selected operation "
            "and retain attributable evidence."
        ),
    )
    if selected.profile == "low_observability":
        posture = (
            "Prefer passive or low-impact evidence collection; honor the configured "
            "rate, concurrency, collection-depth, retry, and scheduling parameters. "
            "Do not interpret low-observability as invisibility."
        )
    elif selected.profile == "controlled_detection_validation":
        posture = (
            "Plan a bounded detection-validation exercise around the declared "
            "objective, expected telemetry, approved window, stop conditions, and "
            "recovery plan. Compare observed telemetry with expected coverage."
        )
    else:
        posture = (
            "Use the normal campaign collection posture and preserve complete "
            "operator-visible activity and evidence provenance."
        )
    return {
        "profile": selected.profile,
        "execution_mode": selected.execution_mode,
        "phase": phase,
        "phase_objective": objective,
        "collection_posture": posture,
        "operational_parameters": {
            "request_rate_per_second": selected.request_rate_per_second,
            "max_concurrency": selected.max_concurrency,
            "collection_depth": selected.collection_depth,
            "retry_budget": selected.retry_budget,
            "scheduling_windows": list(selected.scheduling_windows),
        },
        "expected_telemetry": list(selected.expected_telemetry),
        "detection_objectives": list(selected.detection_objectives),
        "defenders_informed": selected.defenders_informed,
        "stop_conditions": list(selected.stop_conditions),
        "recovery_plan": selected.recovery_plan,
        "operator_pause_between_phases": selected.operator_pause_between_phases,
        "execution_semantics": {
            "simulation": (
                "Use a harmless simulation or lab harness; "
                "do not imply target execution."
            ),
            "controlled_validation": (
                "Any execution remains subject to independent target/action policy "
                "and task lifecycle checks."
            ),
            "analysis": "Analyze visibility and telemetry without executing a technique.",
        }[selected.execution_mode],
        "changes_tool_availability": False,
        "changes_scope_or_action_permissions": False,
        "audit_visibility": "All APTT activity remains visible in its operator audit trail.",
    }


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
