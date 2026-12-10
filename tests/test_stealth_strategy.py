"""Campaign-wide Stealth Strategy validation and Core planning tests."""

import pytest

from vre.core.operating import StealthStrategy, build_stealth_phase_context
from vre.core.operations import build_operation_plan


def test_default_strategy_preserves_normal_controlled_execution():
    strategy = StealthStrategy()
    assert strategy.profile == "standard"
    assert strategy.execution_mode == "controlled_validation"


def _engagement(**overrides):
    return {
        "engagement_id": "11111111-1111-4111-8111-111111111111",
        "assessment_profile": "gray_box",
        "operating_mode": "manual",
        "scope_mode": "scoped",
        "execution_impact_profile": "passive",
        "stealth_strategy": {},
        **overrides,
    }


@pytest.mark.parametrize(
    "phase",
    [
        "campaign_planning",
        "external_reconnaissance",
        "enumeration",
        "vulnerability_assessment",
        "vulnerability_research",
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
def test_low_observability_strategy_produces_phase_guidance(phase):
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
    assert context["changes_tool_availability"] is False
    assert context["changes_scope_or_action_permissions"] is False
    assert context["audit_visibility"]


def test_controlled_detection_validation_preserves_telemetry_and_recovery_context():
    strategy = StealthStrategy(
        profile="controlled_detection_validation",
        execution_mode="controlled_validation",
        expected_telemetry=["EDR alert", "SIEM correlation"],
        detection_objectives=["Confirm alert routing"],
        defenders_informed=True,
        stop_conditions=["SOC requests stop"],
        recovery_plan="Restore the documented lab baseline.",
    )
    context = build_stealth_phase_context("initial_access", strategy)
    assert context["expected_telemetry"] == ["EDR alert", "SIEM correlation"]
    assert context["detection_objectives"] == ["Confirm alert routing"]
    assert "independent target/action policy" in context["execution_semantics"]


def test_strategy_is_independent_of_operating_mode_and_scope_mode():
    strategy = StealthStrategy(
        profile="low_observability",
        execution_mode="simulation",
    ).model_dump(mode="json")
    plans = [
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
        for mode, scope_mode in (
            ("manual", "scoped"),
            ("assisted", "unscoped"),
            ("automated", "scoped"),
        )
    ]
    assert {plan["status"] for plan in plans} == {"ready_for_analysis"}
    assert all(plan["stealth_strategy"] == strategy for plan in plans)
    assert all(plan["stealth_strategy_version"] == 1 for plan in plans)
    assert all(
        plan["execution_gate"]["stealth_strategy_changes_permissions"] is False
        for plan in plans
    )
    assert [
        plan["orchestration_context"]["operating_mode"] for plan in plans
    ] == ["manual", "assisted", "automated"]


def test_strategy_does_not_force_reconnaissance_as_campaign_entry():
    strategy = {
        "profile": "controlled_detection_validation",
        "execution_mode": "analysis",
    }
    plan = build_operation_plan(
        engagement=_engagement(stealth_strategy=strategy),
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
def test_strategy_rejects_unknown_profiles_and_unbounded_parameters(payload):
    with pytest.raises(ValueError):
        StealthStrategy.model_validate(payload)



def test_campaign_lifecycle_entry_point_is_context_not_an_operation_restriction():
    engagement = _engagement(
        lifecycle_entry_point="privilege_escalation",
        assessment_profile="hybrid",
    )
    plan = build_operation_plan(
        engagement=engagement,
        operation_id="network.service_inventory",
        entry_point="ip",
        inputs={"target": "192.0.2.10"},
    )

    assert plan["campaign_lifecycle_entry_point"] == "privilege_escalation"
    assert plan["selected_phase"] == "external_reconnaissance"
    assert plan["status"] == "ready_for_analysis"
