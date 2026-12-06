from __future__ import annotations

import pytest

from vre.core.operating import (
    StealthStrategy,
    build_stealth_phase_context,
)
from vre.core.operations import build_operation_plan


def _engagement(**overrides):
    return {
        "engagement_id": "11111111-1111-4111-8111-111111111111",
        "assessment_profile": "black_box",
        "operating_mode": "manual",
        "scope_mode": "scoped",
        "execution_impact_profile": "passive",
        "stealth_strategy": {},
        **overrides,
    }


def test_default_strategy_is_standard_analysis_and_non_intrusive():
    strategy = StealthStrategy()
    assert strategy.profile == "standard"
    assert strategy.execution_mode == "analysis"
    context = build_stealth_phase_context("external_reconnaissance", strategy)
    assert context["changes_tool_availability"] is False
    assert context["changes_scope_or_action_permissions"] is False
    assert context["audit_visibility"]


@pytest.mark.parametrize(
    "phase",
    [
        "campaign_planning",
        "external_reconnaissance",
        "enumeration",
        "vulnerability_assessment",
        "exploit_research",
        "exploit_poc",
        "initial_access",
        "internal_reconnaissance",
        "privilege_escalation",
        "persistence_assessment",
        "lateral_movement",
        "post_exploitation",
        "cleanup_recovery",
        "reporting",
    ],
)
def test_low_observability_strategy_has_guidance_at_every_lifecycle_phase(phase):
    strategy = StealthStrategy(
        profile="low_observability",
        request_rate_per_second=3,
        max_concurrency=2,
        collection_depth="minimal",
        retry_budget=1,
        scheduling_windows=["weekdays 20:00-22:00 UTC"],
        stop_conditions=["unexpected service impact"],
        recovery_plan="Restore the documented baseline.",
    )
    context = build_stealth_phase_context(phase, strategy)
    assert context["phase"] == phase
    assert context["operational_parameters"]["request_rate_per_second"] == 3
    assert context["operational_parameters"]["max_concurrency"] == 2
    assert "low-observability" in context["collection_posture"]
    assert context["changes_scope_or_action_permissions"] is False


def test_controlled_detection_validation_carries_telemetry_and_recovery_objectives():
    strategy = StealthStrategy(
        profile="controlled_detection_validation",
        execution_mode="controlled_validation",
        expected_telemetry=["EDR alert", "SIEM correlation"],
        detection_objectives=["Confirm alert routing"],
        defenders_informed=True,
        stop_conditions=["SOC requests stop"],
        recovery_plan="Remove only documented lab artifacts.",
    )
    context = build_stealth_phase_context("initial_access", strategy)
    assert context["execution_mode"] == "controlled_validation"
    assert context["expected_telemetry"] == ["EDR alert", "SIEM correlation"]
    assert context["detection_objectives"] == ["Confirm alert routing"]
    assert "independent target/action policy" in context["execution_semantics"]


def test_strategy_is_independent_of_scope_and_operating_mode_in_core_planner():
    strategy = StealthStrategy(
        profile="low_observability",
        execution_mode="simulation",
    ).model_dump(mode="json")
    plans = []
    for mode, scope_mode in (
        ("manual", "scoped"),
        ("assisted", "unscoped"),
        ("automated", "scoped"),
    ):
        plans.append(
            build_operation_plan(
                engagement=_engagement(
                    operating_mode=mode,
                    scope_mode=scope_mode,
                    stealth_strategy=strategy,
                ),
                operation_id="network.service_inventory",
                entry_point="ip",
                inputs={"target": "192.0.2.10"},
            )
        )
    assert {plan["status"] for plan in plans} == {"ready_for_analysis"}
    assert all(plan["stealth_strategy"] == strategy for plan in plans)
    assert all(
        plan["execution_gate"]["stealth_strategy_changes_permissions"] is False
        for plan in plans
    )
    assert [
        plan["orchestration_context"]["operating_mode"] for plan in plans
    ] == ["manual", "assisted", "automated"]


def test_stealth_profile_does_not_gate_operation_or_force_a_lifecycle_entry_point():
    strategy = {
        "profile": "controlled_detection_validation",
        "execution_mode": "analysis",
    }
    plan = build_operation_plan(
        engagement=_engagement(
            assessment_profile="gray_box", stealth_strategy=strategy
        ),
        operation_id="kubernetes.rbac_path_review",
        entry_point="audit_events",
        inputs={"cluster_id": "cluster-1"},
    )
    assert plan["selected_phase"] == "internal_reconnaissance"
    assert plan["entry_point"] == "audit_events"
    assert plan["stealth_context"]["profile"] == "controlled_detection_validation"
    assert plan["status"] == "needs_prerequisites"


@pytest.mark.parametrize(
    "payload",
    [
        {"profile": "invisible"},
        {"execution_mode": "evasion"},
        {"request_rate_per_second": 0},
        {"max_concurrency": 33},
        {"retry_budget": 11},
    ],
)
def test_stealth_strategy_rejects_unknown_profiles_modes_and_unbounded_values(payload):
    with pytest.raises(ValueError):
        StealthStrategy.model_validate(payload)
