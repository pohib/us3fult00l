from __future__ import annotations

import copy

import pytest

from vre.core.campaign_discovery import build_campaign_discovery_snapshot

ENGAGEMENT = "engagement-00000000-0000-0000-0000-000000000001"
ASSET_IP = "asset-00000000-0000-0000-0000-000000000001"
ASSET_UNKNOWN = "asset-00000000-0000-0000-0000-000000000002"


def _asset(asset_id: str, asset_type: str, value: str) -> dict[str, object]:
    return {
        "asset": {
            "asset_id": asset_id,
            "engagement_id": ENGAGEMENT,
            "asset_type": asset_type,
            "canonical_value": value,
            "created_at": "2026-12-19T10:00:00+00:00",
        },
        "observation_count": 0,
    }


def _build(**kwargs):
    return build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[_asset(ASSET_IP, "ip_address", "192.0.2.10")],
        observations=[],
        relationships=[],
        **kwargs,
    )


def test_campaign_discovery_composes_surface_workflows_and_campaign_planner() -> None:
    registry = (
        {
            "operation_id": "network.inventory",
            "title": "Network inventory",
            "domain": "network",
            "phase": "external_reconnaissance",
            "entry_points": ("ip",),
            "assessment_profiles": ("black_box",),
        },
    )
    result = _build(registry=registry)

    assert result["entry_point"] == "campaign_discovery"
    assert result["summary"]["asset_count"] == 1
    assert result["summary"]["asset_operation_candidate_count"] == 1
    assert result["summary"]["coverage_gap_count"] == 1
    assert result["coverage"][0]["gap_type"] == "classification_evidence_missing"
    action = result["next_actions"][0]
    assert action["operation_id"] == "network.inventory"
    assert action["asset_id"] == ASSET_IP
    assert action["requires_operator_selection"] is True
    assert action["automatic_task_creation"] is False
    assert result["campaign_operation_candidates"]["automatic_execution"] is False


def test_campaign_discovery_reports_unknown_assets_and_conflicts_without_guessing() -> None:
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[
            _asset(ASSET_UNKNOWN, "future_asset_kind", "unknown-asset"),
        ],
        observations=[],
        relationships=[],
        registry=(),
    )

    coverage = result["coverage"][0]
    assert coverage["status"] == "partial"
    assert coverage["gap_type"] == "asset_domain_unclassified"
    assert coverage["missing_evidence"]
    assert result["next_actions"] == []
    assert result["summary"]["coverage_gap_count"] == 1


def test_campaign_discovery_is_engagement_scoped_and_deterministic() -> None:
    asset = _asset(ASSET_IP, "ip_address", "192.0.2.10")
    observations = [
        {
            "observation_id": "00000000-0000-0000-0000-000000000001",
            "engagement_id": ENGAGEMENT,
            "asset_id": ASSET_IP,
            "source": "nmap",
            "source_ref": "task:00000000-0000-0000-0000-000000000001",
            "confidence": "high",
            "observed_at": "2026-12-19T10:00:00+00:00",
            "details": {"platform": "Linux"},
        },
        {
            "observation_id": "00000000-0000-0000-0000-000000000002",
            "engagement_id": "engagement-00000000-0000-0000-0000-000000000099",
            "asset_id": ASSET_IP,
            "source": "foreign",
            "confidence": "high",
            "details": {"platform": "Windows"},
        },
    ]
    kwargs = {
        "engagement": {
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        "assets": [asset],
        "observations": observations,
        "relationships": [],
        "registry": (),
    }
    first = build_campaign_discovery_snapshot(**kwargs)
    second = build_campaign_discovery_snapshot(
        **{**kwargs, "assets": copy.deepcopy(kwargs["assets"]),
           "observations": list(reversed(kwargs["observations"]))}
    )

    node = first["attack_surface"]["nodes"][0]
    assert node["observation_count"] == 1
    platforms = {
        item["value"]
        for item in node["classification_claims"]
        if item["category"] == "platform"
    }
    assert platforms == {"linux"}
    assert first["coverage"] == second["coverage"]
    assert first["next_actions"] == second["next_actions"]


def test_campaign_discovery_requires_engagement_identity() -> None:
    with pytest.raises(ValueError, match="Engagement identifier"):
        build_campaign_discovery_snapshot(
            engagement={},
            assets=[],
            observations=[],
            relationships=[],
        )
