from __future__ import annotations


ENGAGEMENT = "engagement-00000000-0000-0000-0000-000000000001"
OTHER_ENGAGEMENT = "engagement-00000000-0000-0000-000000000002"
ASSET_A = "asset-00000000-0000-0000-0000-000000000001"
ASSET_B = "asset-00000000-0000-0000-0000-000000000002"
ASSET_UNKNOWN = "asset-00000000-0000-0000-0000-000000000003"
OBSERVED_AT = dt.datetime(2026, 12, 14, tzinfo=dt.UTC).isoformat()


def _build_attack_surface_map(**kwargs):
    from vre.core.attack_surface import build_attack_surface_map

    return build_attack_surface_map(**kwargs)


def _asset(asset_id: str, asset_type: str, value: str) -> dict[str, object]:
    return {
        "asset": {
            "asset_id": asset_id,
            "project_id": "project-00000000-0000-0000-0000-000000000001",
            "asset_type": asset_type,
            "canonical_value": value,
            "display_name": None,
        }
    }


def _observation(
    asset_id: str,
    *,
    engagement_id: str = ENGAGEMENT,
    observation_id: str = "observation-00000000-0000-0000-0000-000000000001",
    details: dict[str, object] | None = None,
) -> dict[str, object]:
    import datetime as dt

    return {
        "observation_id": observation_id,
        "engagement_id": engagement_id,
        "asset_id": asset_id,
        "source": "nmap_xml",
        "source_ref": f"report:{observation_id}",
        "confidence": "high",
        "details": details or {},
        "observed_at": OBSERVED_AT,
    }


def _relationship(
    source_asset_id: str,
    target_asset_id: str,
    *,
    confidence: str = "high",
    inference: bool = False,
    engagement_id: str = ENGAGEMENT,
) -> dict[str, object]:
    return {
        "relationship_id": f"relationship-{source_asset_id[-1]}-{target_asset_id[-1]}",
        "engagement_id": engagement_id,
        "source_asset_id": source_asset_id,
        "target_asset_id": target_asset_id,
        "relationship_type": "resolves_to",
        "source": "dnsx",
        "source_ref": "task-artifact://dnsx/output.jsonl",
        "confidence": confidence,
        "evidence": {"inference": inference, "record_type": "A"},
        "observed_at": OBSERVED_AT,
    }


def test_attack_surface_groups_existing_assets_and_preserves_provenance() -> None:
    surface = _build_attack_surface_map(
        engagement_id=ENGAGEMENT,
        assets=[
            _asset(ASSET_A, "domain", "example.test"),
            _asset(ASSET_B, "ip_address", "192.0.2.10"),
        ],
        observations=[_observation(ASSET_A, observation_id="observation-domain")],
        relationships=[_relationship(ASSET_A, ASSET_B)],
    )

    assert surface.domains == {"network": [ASSET_A, ASSET_B]}
    assert surface.confirmed_edge_count == 1
    assert surface.hypothesis_edge_count == 0
    domain_node = next(node for node in surface.nodes if node.asset_id == ASSET_A)
    assert domain_node.observation_count == 1
    assert domain_node.provenance[0]["source"] == "nmap_xml"
    assert domain_node.provenance[0]["source_ref"] == "report:observation-domain"
    assert domain_node.relationship_count == 1


def test_attack_surface_keeps_inferred_and_unverified_edges_as_hypotheses() -> None:
    surface = build_attack_surface_map(
        engagement_id=ENGAGEMENT,
        assets=[
            _asset(ASSET_A, "domain", "example.test"),
            _asset(ASSET_B, "ip_address", "192.0.2.10"),
        ],
        observations=[],
        relationships=[
            _relationship(ASSET_A, ASSET_B, inference=True),
            _relationship(ASSET_B, ASSET_A, confidence="unverified"),
        ],
    )

    assert surface.confirmed_edge_count == 0
    assert surface.hypothesis_edge_count == 2
    assert {edge.status for edge in surface.edges} == {"hypothesis"}


def test_attack_surface_keeps_unknown_types_and_drops_cross_engagement_records() -> None:
    surface = build_attack_surface_map(
        engagement_id=ENGAGEMENT,
        assets=[
            _asset(ASSET_A, "domain", "example.test"),
            _asset(ASSET_UNKNOWN, "future_asset_kind", "custom://asset"),
        ],
        observations=[
            _observation(ASSET_A, engagement_id=OTHER_ENGAGEMENT),
            _observation(ASSET_UNKNOWN, observation_id="observation-unknown"),
        ],
        relationships=[
            _relationship(ASSET_A, ASSET_UNKNOWN, engagement_id=OTHER_ENGAGEMENT),
        ],
    )

    assert surface.unknown_asset_ids == [ASSET_UNKNOWN]
    assert surface.hypothesis_edge_count == 0
    unknown = next(node for node in surface.nodes if node.asset_id == ASSET_UNKNOWN)
    assert unknown.domain is None
    assert unknown.classification_status == "insufficient_evidence"
    assert unknown.observation_count == 1


def test_attack_surface_retains_conflicting_classification_claims() -> None:
    surface = build_attack_surface_map(
        engagement_id=ENGAGEMENT,
        assets=[_asset(ASSET_A, "ip_address", "192.0.2.10")],
        observations=[
            _observation(
                ASSET_A,
                observation_id="observation-linux",
                details={"host": {"os_matches": ["Linux 6.x"]}},
            ),
            _observation(
                ASSET_A,
                observation_id="observation-windows",
                details={"operating_system": "Microsoft Windows Server 2022"},
            ),
        ],
        relationships=[],
    )

    node = surface.nodes[0]
    assert node.classification_status == "conflicting"
    assert node.classification_conflicts
    platform_claims = {
        claim["value"]
        for claim in node.classification_claims
        if claim["category"] == "platform"
    }
    assert platform_claims == {"linux", "windows"}


def test_attack_surface_is_deterministic_for_reordered_inputs() -> None:
    assets = [
        _asset(ASSET_A, "domain", "example.test"),
        _asset(ASSET_B, "ip_address", "192.0.2.10"),
    ]
    relationships = [_relationship(ASSET_A, ASSET_B)]
    first = _build_attack_surface_map(
        engagement_id=ENGAGEMENT, assets=assets, observations=[], relationships=relationships
    )
    second = _build_attack_surface_map(
        engagement_id=ENGAGEMENT,
        assets=list(reversed(assets)),
        observations=[],
        relationships=list(reversed(relationships)),
    )

    assert first.model_dump(mode="json") == second.model_dump(mode="json")
