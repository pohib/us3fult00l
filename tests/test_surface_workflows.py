from __future__ import annotations


ENGAGEMENT = "engagement-00000000-0000-0000-0000-000000000001"
ASSET_IP = "asset-00000000-0000-0000-0000-000000000001"
ASSET_URL = "asset-00000000-0000-0000-0000-000000000002"
ASSET_UNKNOWN = "asset-00000000-0000-0000-0000-000000000003"


def _build_workflow_registry(**kwargs):
    from vre.core.surface_workflows import build_surface_workflow_registry

    return build_surface_workflow_registry(**kwargs)


def _surface(*asset_types: tuple[str, str]):
    from vre.core.attack_surface import AttackSurfaceMap, AttackSurfaceNode

    return AttackSurfaceMap(
        engagement_id=ENGAGEMENT,
        nodes=[
            AttackSurfaceNode(
                asset_id=asset_id,
                asset_type=asset_type,
                canonical_value=asset_id,
                classification_status="insufficient_evidence",
                observation_count=0,
            )
            for asset_id, asset_type in asset_types
        ],
    )


def test_surface_workflows_group_cross_domain_candidates_by_phase() -> None:
    registry = (
        {
            "operation_id": "network.inventory",
            "title": "Network inventory",
            "domain": "network",
            "phase": "external_reconnaissance",
            "entry_points": ("ip",),
            "assessment_profiles": ("black_box", "gray_box"),
        },
        {
            "operation_id": "web.inventory",
            "title": "Web inventory",
            "domain": "web_api",
            "phase": "external_reconnaissance",
            "entry_points": ("web_url",),
            "assessment_profiles": ("black_box",),
        },
    )
    result = _build_workflow_registry(
        surface=_surface((ASSET_IP, "ip_address"), (ASSET_URL, "url")),
        assessment_profile="black_box",
        registry=registry,
    )

    assert {(group.domain, group.phase) for group in result.groups} == {
        ("network", "external_reconnaissance"),
        ("web_api", "external_reconnaissance"),
    }
    assert result.candidate_count == 2
    assert result.profile_incompatible_count == 0
    assert {item.asset_id for group in result.groups for item in group.candidates} == {
        ASSET_IP,
        ASSET_URL,
    }


def test_surface_workflows_preserve_profile_incompatibility_and_planner_gates() -> None:
    registry = (
        {
            "operation_id": "network.whitebox_review",
            "title": "White-box network review",
            "domain": "network",
            "phase": "vulnerability_research",
            "entry_points": ("ip",),
            "assessment_profiles": ("white_box",),
        },
    )
    result = build_surface_workflow_registry(
        surface=_surface((ASSET_IP, "ip_address")),
        assessment_profile="black_box",
        registry=registry,
    )

    candidate = result.groups[0].candidates[0]
    assert candidate.status == "profile_incompatible"
    assert candidate.planner_review_required is True
    assert candidate.scope_evaluated is False
    assert candidate.prerequisites_evaluated is False
    assert candidate.automatic_execution is False
    assert result.profile_incompatible_count == 1
    assert result.candidate_count == 0


def test_surface_workflows_report_unknown_asset_types_without_guessing() -> None:
    result = build_surface_workflow_registry(
        surface=_surface((ASSET_UNKNOWN, "future_asset_kind")),
        assessment_profile="hybrid",
        registry=(),
    )

    assert result.unsupported_asset_ids == [ASSET_UNKNOWN]
    assert result.groups == []
    assert result.automatic_execution is False
