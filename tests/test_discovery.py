from __future__ import annotations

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

    assert plan["status"] == "unsupported_entry_point"
    assert plan["candidates"] == []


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
    import pytest

    with pytest.raises(ValueError, match="assessment profile"):
        build_assessment_discovery_plan(
            entry_point_type="domain",
            assessment_profile="root",
        )
    with pytest.raises(ValueError, match="Entry-point type"):
        build_assessment_discovery_plan(entry_point_type=" ")
