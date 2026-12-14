from __future__ import annotations

from datetime import UTC, datetime

from vre.core.classification import classify_asset


def _asset(asset_type: str = "ip_address") -> dict[str, object]:
    return {
        "asset_id": "asset-00000000-0000-0000-0000-000000000001",
        "project_id": "project-00000000-0000-0000-0000-000000000001",
        "asset_type": asset_type,
        "canonical_value": "192.0.2.10",
        "created_at": datetime(2026, 12, 14, tzinfo=UTC).isoformat(),
    }


def _observation(
    observation_id: str,
    *,
    source: str,
    details: dict[str, object],
    confidence: str = "medium",
    engagement_id: str = "engagement-00000000-0000-0000-0000-000000000001",
    asset_id: str = "asset-00000000-0000-0000-0000-000000000001",
) -> dict[str, object]:
    return {
        "observation_id": observation_id,
        "engagement_id": engagement_id,
        "asset_id": asset_id,
        "source": source,
        "source_ref": f"report:{observation_id}",
        "confidence": confidence,
        "details": details,
        "observed_at": datetime(2026, 12, 14, tzinfo=UTC).isoformat(),
    }


def test_classification_extracts_platform_technology_and_service_roles() -> None:
    result = classify_asset(
        asset=_asset(),
        engagement_id="engagement-00000000-0000-0000-0000-000000000001",
        observations=[_observation(
            "observation-00000001",
            source="nmap_xml",
            confidence="high",
            details={
                "host": {"os_matches": ["Linux 5.15"]},
                "services": [
                    {
                        "service": "http",
                        "product": "nginx",
                        "version": "1.24",
                        "port": 443,
                        "protocol": "tcp",
                    },
                    {
                        "service": "postgresql",
                        "product": "PostgreSQL",
                        "version": "16",
                        "port": 5432,
                        "protocol": "tcp",
                    },
                ],
            },
        )],
    )

    assert result.status == "classified"
    assert result.evaluated_observation_count == 1
    assert {item.value for item in result.claims if item.category == "platform"} == {"linux"}
    assert {"nginx", "postgresql"} <= {
        item.value for item in result.claims if item.category == "technology"
    }
    assert {"web_server", "database"} <= {
        item.value for item in result.claims if item.category == "role"
    }
    assert all(
        item.observation_id == "observation-00000001"
        for item in result.claims if item.category in {"platform", "technology", "role"}
    )


def test_classification_preserves_conflicting_platform_observations() -> None:
    engagement_id = "engagement-00000000-0000-0000-0000-000000000001"
    result = classify_asset(
        asset=_asset(),
        engagement_id=engagement_id,
        observations=[
            _observation(
                "observation-linux",
                source="nmap_xml",
                details={"host": {"os_matches": ["Linux 6.x"]}},
            ),
            _observation(
                "observation-windows",
                source="authenticated_inventory",
                details={"operating_system": "Microsoft Windows Server 2022"},
            ),
        ],
    )

    assert result.status == "conflicting"
    assert len(result.conflicts) == 1
    conflict = result.conflicts[0]
    assert conflict.category == "platform"
    assert conflict.values == ["linux", "windows"]
    assert len(conflict.claim_ids) == 2
    assert {item.source for item in result.claims if item.category == "platform"} == {
        "nmap_xml", "authenticated_inventory"
    }


def test_classification_is_engagement_scoped_and_unknown_is_not_absence() -> None:
    result = classify_asset(
        asset=_asset(),
        engagement_id="engagement-00000000-0000-0000-0000-000000000001",
        observations=[
            _observation(
                "observation-other-engagement",
                source="nmap_xml",
                details={"host": {"os_matches": ["Linux"]}},
                engagement_id="engagement-00000000-0000-0000-000000000002",
            ),
        ],
    )

    assert result.status == "insufficient_evidence"
    assert result.evaluated_observation_count == 0
    assert not [item for item in result.claims if item.category == "platform"]


def test_asset_type_provides_explicit_domain_without_inventing_platform() -> None:
    result = classify_asset(
        asset=_asset("k8s_pod"),
        engagement_id="engagement-00000000-0000-0000-000000000001",
        observations=[],
    )

    assert result.status == "insufficient_evidence"
    assert any(
        item.category == "domain" and item.value == "kubernetes"
        for item in result.claims
    )
    assert not [item for item in result.claims if item.category == "platform"]


def test_classification_claim_ids_are_deterministic() -> None:
    args = {
        "asset": _asset(),
        "engagement_id": "engagement-00000000-0000-0000-0000-000000000001",
        "observations": [_observation(
            "observation-stable",
            source="nmap_xml",
            details={"services": [{"product": "nginx"}]},
        )],
    }

    first = classify_asset(**args)
    second = classify_asset(**args)

    assert [item.claim_id for item in first.claims] == [
        item.claim_id for item in second.claims
    ]
