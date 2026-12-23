from __future__ import annotations

import pytest

from vre.core.discovery import build_assessment_discovery_plan


def test_ip_entry_point_selects_network_discovery_without_execution() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="ip_address")

    assert plan["status"] == "candidates"
    ids = {item["operation_id"] for item in plan["candidates"]}
    assert "network.service_inventory" in ids
    assert plan["automatic_execution"] is False
    assert plan["authorization"] == "not_evaluated"


def test_domain_entry_point_selects_dns_and_subdomain_workflows() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="domain")

    ids = {item["operation_id"] for item in plan["candidates"]}
    assert "network.subdomain_enumeration" in ids
    assert "network.dns_resolution" in ids


def test_web_entry_point_selects_web_operations() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="url")

    ids = {item["operation_id"] for item in plan["candidates"]}
    assert "web.endpoint_inventory" in ids
    assert "web.vulnerability_scan" in ids


def test_source_entry_point_is_not_forced_through_network_discovery() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="source_repository")

    ids = {item["operation_id"] for item in plan["candidates"]}
    assert "source.dependency_review" in ids
    assert "source.code_review" in ids
    assert all(item["domain"] == "source" for item in plan["candidates"])


def test_kubernetes_asset_uses_existing_kubernetes_entry_points() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="k8s_cluster")

    ids = {item["operation_id"] for item in plan["candidates"]}
    assert "kubernetes.inventory_import" in ids
    assert all(item["domain"] == "kubernetes" for item in plan["candidates"])


def test_unknown_entry_point_is_explicit_and_does_not_fall_back_to_wildcards() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="unknown")

    assert plan["status"] == "unknown_entry_point"
    assert plan["entry_point_recognized"] is True
    assert plan["entry_point_domain"] == "unknown"
    assert plan["candidates"] == []



@pytest.mark.parametrize(
    ("entry_point_type", "domain", "expected_operations"),
    [
        ("mobile_application", "mobile", {
            "mobile.evidence_intake", "mobile.application_surface_review",
        }),
        ("wifi", "wireless", {
            "wireless.evidence_intake", "wireless.security_review",
        }),
        ("bluetooth", "wireless", {
            "wireless.evidence_intake", "wireless.security_review",
        }),
        ("windows_host", "endpoint", {
            "endpoint.evidence_intake", "endpoint.privilege_boundary_review",
        }),
        ("cloud_account", "cloud", {
            "cloud.evidence_intake", "cloud.identity_policy_review",
        }),
        ("database_instance", "database", {
            "database.evidence_intake", "database.access_control_review",
        }),
        ("firmware_image", "iot_firmware", {
            "iot.evidence_intake", "iot.firmware_security_review",
        }),
        ("network_appliance", "network_appliance", {
            "network_appliance.evidence_intake",
            "network_appliance.management_review",
        }),
        ("container_image", "containers", {
            "container.evidence_intake", "container.image_supply_chain_review",
        }),
        ("container_instance", "containers", {
            "container.evidence_intake", "container.runtime_security_review",
        }),
        ("container_runtime", "containers", {
            "container.evidence_intake", "container.runtime_security_review",
        }),
        ("oci_image", "containers", {
            "container.evidence_intake", "container.image_supply_chain_review",
        }),
    ],
)
def test_discovery_recognizes_cross_domain_entry_points_with_registered_workflows(
    entry_point_type: str,
    domain: str,
    expected_operations: set[str],
) -> None:
    plan = build_assessment_discovery_plan(
        entry_point_type=entry_point_type,
        assessment_profile="gray_box",
    )
    candidates = {item["operation_id"]: item for item in plan["candidates"]}
    assert plan["status"] == "candidates"
    assert plan["entry_point_recognized"] is True
    assert plan["entry_point_domain"] == domain
    assert expected_operations.issubset(candidates)
    assert all(
        candidates[item]["operator_evidence_only"] is True
        for item in expected_operations
    )
    assert all(
        candidates[item]["automatic_execution"] is False
        for item in expected_operations
    )


@pytest.mark.parametrize(
    ("entry_point_type", "domain"),
    [("manual_evidence", "manual")],
)
def test_recognized_domains_without_registered_workflows_remain_explicit(
    entry_point_type: str,
    domain: str,
) -> None:
    plan = build_assessment_discovery_plan(entry_point_type=entry_point_type)
    assert plan["status"] == "recognized_no_operations"
    assert plan["entry_point_recognized"] is True
    assert plan["entry_point_domain"] == domain
    assert plan["candidates"] == []
    assert plan["automatic_execution"] is False
    assert any(
        "no matching domain-specific Core operation" in item
        for item in plan["limitations"]
    )


def test_manual_entry_point_is_a_valid_read_only_discovery_start() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="manual")

    assert plan["status"] == "recognized_no_operations"
    assert plan["entry_point_domain"] == "manual"
    assert plan["entry_point_recognized"] is True


def test_profile_incompatible_candidates_remain_visible_but_not_eligible() -> None:
    plan = build_assessment_discovery_plan(
        entry_point_type="k8s_cluster",
        assessment_profile="black_box",
    )

    rbac = next(
        item for item in plan["candidates"]
        if item["operation_id"] == "kubernetes.rbac_path_review"
    )
    assert rbac["status"] == "profile_incompatible"


def test_invalid_profile_and_empty_entry_point_are_rejected() -> None:
    with pytest.raises(ValueError, match="assessment profile"):
        build_assessment_discovery_plan(
            entry_point_type="domain",
            assessment_profile="root",
        )
    with pytest.raises(ValueError, match="Entry-point type"):
        build_assessment_discovery_plan(entry_point_type=" ")


def test_discovery_exposes_operator_input_and_evidence_requests_from_registry() -> None:
    plan = build_assessment_discovery_plan(entry_point_type="source_repository")
    dependency = next(
        item for item in plan["candidates"]
        if item["operation_id"] == "source.dependency_review"
    )
    assert dependency["required_evidence"]
    assert dependency["evidence_requests"][0]["kind"] == "evidence"
    assert dependency["evidence_requests"][0]["providers"] == ["source.sbom_import"]

    web = build_assessment_discovery_plan(entry_point_type="url")
    endpoint = next(
        item for item in web["candidates"]
        if item["operation_id"] == "web.endpoint_inventory"
    )
    assert endpoint["required_inputs"][0]["key"] == "base_url"
    assert endpoint["operator_input_requests"][0]["kind"] == "input"
    assert endpoint["expected_evidence"]
    assert endpoint["automatic_execution"] is False


def test_preferred_entry_point_uses_asset_specific_alias_priority() -> None:
    from vre.core.discovery import preferred_entry_point_for_asset

    assert preferred_entry_point_for_asset(
        "ip_address", ["network_target", "ip"], ["network_target", "ip"]
    ) == "ip"
    assert preferred_entry_point_for_asset(
        "web_api", ["graphql_schema", "openapi_schema", "web_url"],
        ["web_url", "openapi_schema", "graphql_schema"],
    ) == "web_url"
    assert preferred_entry_point_for_asset(
        "future_asset", ["z", "a"], ["z", "a"]
    ) == "a"



@pytest.mark.parametrize(
    ("asset_type", "expected_domain"),
    [
        ("mobile", "mobile"),
        ("mobile_application", "mobile"),
        ("mobile_device", "mobile"),
        ("wifi", "wireless"),
        ("wireless", "wireless"),
        ("bluetooth", "wireless"),
        ("wireless_access_point", "wireless"),
        ("endpoint", "endpoint"),
        ("linux_host", "endpoint"),
        ("windows_host", "endpoint"),
        ("cloud", "cloud"),
        ("cloud_account", "cloud"),
        ("cloud_resource", "cloud"),
        ("container", "containers"),
        ("container_runtime", "containers"),
        ("container_image", "container"),
        ("container_instance", "container"),
        ("oci_image", "container"),
        ("database", "database"),
        ("database_instance", "database"),
        ("iot", "iot_firmware"),
        ("iot_device", "iot_firmware"),
        ("firmware", "iot_firmware"),
        ("firmware_image", "iot_firmware"),
        ("network_appliance", "network_appliance"),
        ("manual", "manual"),
        ("manual_evidence", "manual"),
    ],
)
def test_asset_classification_recognizes_declared_non_network_domains(
    asset_type: str, expected_domain: str
) -> None:
    from vre.core.classification import classify_asset

    result = classify_asset(
        asset={
            "asset_id": f"asset-{asset_type}",
            "asset_type": asset_type,
            "canonical_value": f"example-{asset_type}",
        },
        engagement_id="engagement-classification-domains",
        observations=[],
    )

    domain_claims = [
        item.value for item in result.claims if item.category == "domain"
    ]
    assert expected_domain in domain_claims
    assert result.status == "insufficient_evidence"
    assert result.conflicts == []


def test_unknown_asset_type_remains_unclassified_instead_of_guessing_domain() -> None:
    from vre.core.classification import classify_asset

    result = classify_asset(
        asset={
            "asset_id": "asset-unrecognized",
            "asset_type": "future_unknown_kind",
            "canonical_value": "opaque-reference",
        },
        engagement_id="engagement-classification-domains",
        observations=[],
    )

    assert not [item for item in result.claims if item.category == "domain"]
    assert result.status == "insufficient_evidence"



@pytest.mark.parametrize(
    "asset_domain",
    [
        "network",
        "web_api",
        "endpoint",
        "cloud",
        "containers",
        "kubernetes",
        "database",
        "mobile",
        "wireless",
        "iot_firmware",
        "network_appliance",
        "software_supply_chain",
        "manual",
    ],
)
def test_generic_asset_uses_explicit_provenance_bound_domain_metadata(
    asset_domain: str,
) -> None:
    from vre.core.classification import classify_asset

    observation = {
        "observation_id": "observation-domain-hint",
        "engagement_id": "engagement-domain-hint",
        "asset_id": "asset-generic-device",
        "source": "operator_inventory",
        "source_ref": "inventory:asset-domain",
        "confidence": "medium",
        "observed_at": "2026-12-22T10:00:00+00:00",
        "details": {"asset_domain": asset_domain},
    }
    result = classify_asset(
        asset={
            "asset_id": "asset-generic-device",
            "asset_type": "device",
            "canonical_value": "operator-device-1",
        },
        engagement_id="engagement-domain-hint",
        observations=[observation],
    )

    claim = next(
        item for item in result.claims
        if item.category == "domain" and item.rule_id == "inventory.explicit_asset_domain"
    )
    assert claim.value == asset_domain
    assert claim.confidence == "medium"
    assert claim.source_ref == "inventory:asset-domain"
    assert claim.observation_id == "observation-domain-hint"


def test_generic_asset_rejects_unrecognized_domain_metadata() -> None:
    from vre.core.classification import classify_asset

    result = classify_asset(
        asset={
            "asset_id": "asset-generic-device",
            "asset_type": "device",
            "canonical_value": "operator-device-1",
        },
        engagement_id="engagement-domain-hint",
        observations=[{
            "observation_id": "observation-unknown-domain",
            "engagement_id": "engagement-domain-hint",
            "asset_id": "asset-generic-device",
            "source": "operator_inventory",
            "source_ref": "inventory:asset-domain",
            "confidence": "high",
            "details": {"asset_domain": "made_up_domain"},
        }],
    )

    assert not [item for item in result.claims if item.category == "domain"]



def test_explicit_domain_evidence_cannot_override_typed_asset_identity() -> None:
    from vre.core.classification import classify_asset

    result = classify_asset(
        asset={
            "asset_id": "asset-ip",
            "asset_type": "ip_address",
            "canonical_value": "192.0.2.10",
        },
        engagement_id="engagement-domain-hint",
        observations=[{
            "observation_id": "observation-conflicting-domain",
            "engagement_id": "engagement-domain-hint",
            "asset_id": "asset-ip",
            "source": "operator_inventory",
            "source_ref": "inventory:asset-domain",
            "confidence": "high",
            "details": {"asset_domain": "cloud"},
        }],
    )

    domain_claims = [item for item in result.claims if item.category == "domain"]
    assert [item.value for item in domain_claims] == ["network"]
    assert all(item.rule_id != "inventory.explicit_asset_domain" for item in domain_claims)


def test_explicit_domain_evidence_from_another_engagement_is_ignored() -> None:
    from vre.core.classification import classify_asset

    result = classify_asset(
        asset={
            "asset_id": "asset-generic-device",
            "asset_type": "device",
            "canonical_value": "operator-device-1",
        },
        engagement_id="engagement-domain-hint",
        observations=[{
            "observation_id": "observation-foreign-domain",
            "engagement_id": "engagement-other",
            "asset_id": "asset-generic-device",
            "source": "operator_inventory",
            "source_ref": "inventory:foreign-domain",
            "confidence": "high",
            "details": {"asset_domain": "wireless"},
        }],
    )

    assert not [item for item in result.claims if item.category == "domain"]
    assert result.evaluated_observation_count == 0


@pytest.mark.parametrize(
    ("asset_type", "expected_domain", "expected_operations"),
    [
        ("mobile_application", "mobile", {
            "mobile.evidence_intake", "mobile.application_surface_review",
        }),
        ("wifi", "wireless", {
            "wireless.evidence_intake", "wireless.security_review",
        }),
        ("wireless_access_point", "wireless", {
            "wireless.evidence_intake", "wireless.security_review",
        }),
        ("windows_host", "endpoint", {
            "endpoint.evidence_intake", "endpoint.privilege_boundary_review",
        }),
        ("cloud_account", "cloud", {
            "cloud.evidence_intake", "cloud.identity_policy_review",
        }),
        ("database_instance", "database", {
            "database.evidence_intake", "database.access_control_review",
        }),
        ("firmware_image", "iot_firmware", {
            "iot.evidence_intake", "iot.firmware_security_review",
        }),
        ("network_appliance", "network_appliance", {
            "network_appliance.evidence_intake",
            "network_appliance.management_review",
        }),
        ("container_image", "containers", {
            "container.evidence_intake", "container.image_supply_chain_review",
        }),
        ("container_instance", "containers", {
            "container.evidence_intake", "container.runtime_security_review",
        }),
        ("oci_image", "containers", {
            "container.evidence_intake", "container.image_supply_chain_review",
        }),
    ],
)
def test_discovery_offers_domain_specific_evidence_workflows_for_supported_assets(
    asset_type: str, expected_domain: str, expected_operations: set[str]
) -> None:
    plan = build_assessment_discovery_plan(
        entry_point_type=asset_type,
        assessment_profile="gray_box",
    )
    candidates = {item["operation_id"]: item for item in plan["candidates"]}
    assert plan["status"] == "candidates"
    assert plan["entry_point_domain"] == expected_domain
    assert expected_operations.issubset(candidates)
    assert all(
        candidates[item]["automatic_execution"] is False
        for item in expected_operations
    )
    assert all(
        candidates[item]["status"] == "candidate"
        for item in expected_operations
    )
    assert all(
        candidates[item]["required_inputs"]
        for item in expected_operations
        if item.endswith("evidence_intake")
    )


def test_discovery_keeps_deeper_domain_reviews_profile_aware() -> None:
    cases = [
        ("mobile_application", "mobile.application_surface_review"),
        ("wifi", "wireless.security_review"),
        ("windows_host", "endpoint.privilege_boundary_review"),
        ("cloud_account", "cloud.identity_policy_review"),
        ("database_instance", "database.access_control_review"),
        ("firmware_image", "iot.firmware_security_review"),
        ("network_appliance", "network_appliance.management_review"),
    ]
    for asset_type, operation_id in cases:
        plan = build_assessment_discovery_plan(
            entry_point_type=asset_type,
            assessment_profile="black_box",
        )
        candidate = next(
            item for item in plan["candidates"]
            if item["operation_id"] == operation_id
        )
        assert candidate["status"] == "profile_incompatible"
        assert candidate["automatic_execution"] is False
