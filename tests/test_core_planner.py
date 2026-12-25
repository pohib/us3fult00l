import pytest

from vre.core.planner import build_engagement_follow_up_plan


def _build_plan(*, count=1, hypotheses=None, cwe_id="CWE-89"):
    return build_engagement_follow_up_plan(
        engagement={"engagement_id": "engagement-1", "assessment_profile": "hybrid"},
        gaps=[], recommendations=[],
        cwe_correlations=[{
            "cwe_id": cwe_id, "asset_key": "api.example.test:443/v1/items",
            "finding_ids": ["finding-000000000000000000000001"],
            "sources": ["nuclei"] if count == 1 else ["burp", "nuclei"],
            "independent_source_count": count,
        }],
        cwe_hypotheses=hypotheses or [],
    )


def test_single_source_signal_requests_independent_evidence():
    action = _build_plan()["cwe_follow_up_actions"][0]
    assert action["corroboration_state"] == "single_source_follow_up"
    assert "independent source family" in action["next_action"]
    assert action["confirmation_status"] == "not_confirmed"
    assert action["automatic_validation"] is False


def test_independent_sources_request_focused_reproduction_not_confirmation():
    plan = _build_plan(count=2)
    action = plan["cwe_follow_up_actions"][0]
    assert action["corroboration_state"] == "independent_sources_correlated"
    assert action["independent_source_count"] == 2
    assert "Reproduce" in action["next_action"]
    assert plan["summary"]["cwe_correlation_count"] == 1
    assert action["confirmation_status"] == "not_confirmed"


def test_contradictory_evidence_is_reviewed_before_reproduction():
    action = _build_plan(count=2, hypotheses=[{
        "finding_id": "finding-000000000000000000000001", "cwe_id": "CWE-89",
        "hypothesis_id": "hypothesis-1", "status": "needs_evidence",
        "confidence": "medium", "contradictory_evidence_refs": ["counter-1"],
        "missing_evidence": ["authenticated reproduction"],
    }])["cwe_follow_up_actions"][0]
    assert action["corroboration_state"] == "contradictory_evidence_review"
    assert action["contradictory_evidence_refs"] == ["counter-1"]
    assert action["missing_evidence"][0] == "analyst disposition of contradictory evidence"
    assert "Review and disposition" in action["next_action"]


def test_malformed_correlation_without_asset_or_findings_is_ignored():
    plan = build_engagement_follow_up_plan(
        engagement={"engagement_id": "engagement-1"}, gaps=[], recommendations=[],
        cwe_correlations=[
            {"cwe_id": "CWE-89", "finding_ids": ["f1"], "sources": ["nuclei"]},
            {"asset_key": "host:443", "finding_ids": ["f2"], "sources": ["burp"]},
        ],
    )
    assert plan["cwe_follow_up_actions"] == []



def test_container_cwe_follow_up_exposes_container_and_kubernetes_operations():
    plan = _build_plan(cwe_id="CWE-269", hypotheses=[{
        "finding_id": "finding-000000000000000000000001",
        "cwe_id": "CWE-269",
        "hypothesis_id": "hypothesis-container",
        "domain": "containers",
        "status": "needs_evidence",
        "confidence": "medium",
    }])
    action = plan["cwe_follow_up_actions"][0]
    candidates = {
        item["operation_id"]: item for item in action["operation_candidates"]
    }

    assert {
        "kubernetes.inventory_import",
        "kubernetes.rbac_path_review",
        "container.evidence_intake",
        "container.runtime_security_review",
        "container.image_supply_chain_review",
    }.issubset(candidates)
    assert "cluster_id" in {
        item["key"] for item in candidates["kubernetes.inventory_import"]["missing_prerequisites"]
    }
    assert candidates["kubernetes.rbac_path_review"]["status"] == "needs_prerequisites"
    assert candidates["kubernetes.rbac_path_review"]["automatic_execution"] is False
    assert candidates["kubernetes.rbac_path_review"]["automatic_task_creation"] is False


def test_source_code_cwe_follow_up_uses_source_review_operations():
    action = _build_plan(hypotheses=[{
        "finding_id": "finding-000000000000000000000001",
        "cwe_id": "CWE-89",
        "hypothesis_id": "hypothesis-source",
        "domain": "source_code",
        "status": "needs_evidence",
        "confidence": "medium",
    }])["cwe_follow_up_actions"][0]

    candidates = {item["operation_id"] for item in action["operation_candidates"]}
    assert candidates == {"source.code_review", "source.dependency_review"}
    source_review = next(
        item for item in action["operation_candidates"]
        if item["operation_id"] == "source.code_review"
    )
    assert source_review["status"] == "needs_prerequisites"
    assert any(
        item["key"] == "source_ref"
        for item in source_review["operator_input_requests"]
    )


def test_core_operation_catalog_declares_asset_binding_contracts():
    from vre.core.operations import list_core_operations

    operations = {
        item["operation_id"]: item for item in list_core_operations()
    }
    expected = {
        "network.service_inventory": (
            "target", {"ip_address", "hostname", "domain", "host", "network"}
        ),
        "web.endpoint_inventory": ("base_url", {"url"}),
        "source.sbom_import": ("source_ref", {"sbom_document"}),
        "kubernetes.inventory_import": ("cluster_id", {"k8s_cluster"}),
        "persistence.research_review": ("host_ref", {"host", "ip_address", "hostname", "device"}),
        "lateral_movement.path_review": ("network_ref", {"network"}),
    }
    for operation_id, (input_key, asset_types) in expected.items():
        contracts = [
            item for item in operations[operation_id]["prerequisites"]
            if item["kind"] == "input" and item["asset_types"]
        ]
        assert len(contracts) == 1
        assert contracts[0]["key"] == input_key
        assert set(contracts[0]["asset_types"]) == asset_types



def test_forward_candidates_surface_new_inputs_and_evidence_gaps():
    from vre.core.operations import build_operation_plan

    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-1",
            "assessment_profile": "hybrid",
            "execution_impact_profile": "passive",
        },
        operation_id="internal.environment_review",
        entry_point="campaign_context",
        inputs={"session_ref": "session-1"},
        verified_evidence={
            "access.session_observations": {
                "sources": [{"session_ref": "session-1"}],
            },
        },
    )

    assert plan["status"] == "ready_for_analysis"
    lateral = next(
        item for item in plan["forward_candidates"]
        if item["operation_id"] == "lateral_movement.path_review"
    )
    assert lateral["enabled_by"] == ["internal.network_inventory"]
    assert lateral["status_after_selected_result"] == "needs_prerequisites"
    assert lateral["remaining_prerequisites"] == [
        "network_ref", "privilege.escalation_candidates"
    ]
    assert lateral["missing_prerequisites"] == [
        {
            "kind": "input",
            "key": "network_ref",
            "description": "The assessed internal network or trust boundary.",
        },
        {
            "kind": "evidence",
            "key": "privilege.escalation_candidates",
            "description": "Reviewed identity and privilege-path hypotheses.",
        },
    ]
    assert lateral["selection_required"] is True
    assert lateral["automatic_task_creation"] is False
    assert lateral["automatic_execution"] is False

def test_missing_cwe_domain_uses_generic_finding_review_operation():
    action = _build_plan()["cwe_follow_up_actions"][0]

    assert action["domains"] == ["general"]
    assert [
        item["operation_id"] for item in action["operation_candidates"]
    ] == ["vulnerability.finding_review"]
    candidate = action["operation_candidates"][0]
    assert candidate["selection_required"] is True
    assert candidate["automatic_execution"] is False



def test_cwe_asset_resolution_requires_one_exact_engagement_identity():
    from vre.core.planner import _resolve_cwe_asset_context

    assets = [{
        "asset": {
            "asset_id": "asset-ip",
            "asset_type": "ip_address",
            "canonical_value": "192.0.2.160",
            "display_name": "API host",
        },
        "observation_count": 2,
    }]
    resolved = _resolve_cwe_asset_context("192.0.2.160:443/api/items", assets)
    assert resolved["status"] == "resolved"
    assert resolved["asset"]["asset_id"] == "asset-ip"
    assert resolved["target_binding"] is False

    exact_url = _resolve_cwe_asset_context("api.example.test:443/v1/items", [
        {
            "asset": {
                "asset_id": "asset-host",
                "asset_type": "hostname",
                "canonical_value": "api.example.test",
            },
        },
        {
            "asset": {
                "asset_id": "asset-url",
                "asset_type": "url",
                "canonical_value": "https://api.example.test/v1/items",
            },
        },
    ])
    assert exact_url["status"] == "resolved"
    assert exact_url["asset"]["asset_id"] == "asset-url"
    assert exact_url["match_kind"] == "exact_url"

    ambiguous = _resolve_cwe_asset_context("api.example.test:443/v1/items", [
        {
            "asset": {
                "asset_id": "asset-host",
                "asset_type": "hostname",
                "canonical_value": "api.example.test",
            },
            "observation_count": 1,
        },
        {
            "asset": {
                "asset_id": "asset-domain",
                "asset_type": "domain",
                "canonical_value": "api.example.test",
            },
            "observation_count": 1,
        },
    ])
    assert ambiguous["status"] == "ambiguous"
    assert len(ambiguous["candidates"]) == 2

    absent = _resolve_cwe_asset_context("192.0.2.161:443/api/items", assets)
    assert absent["status"] == "not_in_inventory"



def test_cwe_asset_resolution_exposes_httpx_serving_relationships_without_binding():
    from vre.core.planner import _resolve_cwe_asset_context

    assets = [
        {
            "asset": {
                "asset_id": "asset-ip",
                "asset_type": "ip_address",
                "canonical_value": "192.0.2.160",
            },
        },
        {
            "asset": {
                "asset_id": "asset-url",
                "asset_type": "url",
                "canonical_value": "https://api.example.test/v1/items",
            },
        },
    ]
    relationship = {
        "source_asset_id": "asset-ip",
        "target_asset_id": "asset-url",
        "relationship_type": "serves_application",
        "confidence": "unverified",
        "source": "httpx",
        "source_ref": "httpx-task-artifact",
        "evidence": {
            "endpoint_ip": "192.0.2.160",
            "requested_url": "https://api.example.test/v1/items",
            "inference": False,
        },
    }

    url_context = _resolve_cwe_asset_context(
        "api.example.test:443/v1/items", assets, [relationship]
    )
    assert url_context["status"] == "resolved"
    assert url_context["asset"]["asset_id"] == "asset-url"
    assert url_context["target_binding"] is False
    assert url_context["related_assets"] == [{
        "asset_id": "asset-ip",
        "asset_type": "ip_address",
        "canonical_value": "192.0.2.160",
        "role": "serving_endpoint",
        "relationship_type": "serves_application",
        "confidence": "unverified",
        "source": "httpx",
        "source_ref": "httpx-task-artifact",
        "evidence": relationship["evidence"],
    }]

    ip_context = _resolve_cwe_asset_context(
        "192.0.2.160:443/v1/items", assets, [relationship]
    )
    assert ip_context["status"] == "resolved"
    assert ip_context["asset"]["asset_id"] == "asset-ip"
    assert ip_context["related_assets"][0]["asset_id"] == "asset-url"
    assert ip_context["related_assets"][0]["role"] == "served_application"
    assert ip_context["target_binding"] is False


def test_cwe_asset_resolution_ignores_unrelated_and_wrong_direction_relationships():
    from vre.core.planner import _resolve_cwe_asset_context

    assets = [{
        "asset": {
            "asset_id": "asset-url",
            "asset_type": "url",
            "canonical_value": "https://api.example.test/v1/items",
        },
    }, {
        "asset": {
            "asset_id": "asset-other",
            "asset_type": "url",
            "canonical_value": "https://other.example.test/",
        },
    }]
    resolution = _resolve_cwe_asset_context(
        "api.example.test:443/v1/items",
        assets,
        [{
            "source_asset_id": "asset-url",
            "target_asset_id": "asset-other",
            "relationship_type": "serves_application",
        }, {
            "source_asset_id": "asset-other",
            "target_asset_id": "asset-url",
            "relationship_type": "unrelated",
        }],
    )
    assert resolution["status"] == "resolved"
    assert resolution["related_assets"] == []

def test_attack_graph_finding_service_context_is_available_to_planner_without_edges():
    plan = build_engagement_follow_up_plan(
        engagement={"engagement_id": "engagement-1"},
        gaps=[],
        recommendations=[],
        cwe_correlations=[{
            "cwe_id": "CWE-89",
            "asset_key": "192.0.2.10:8443/",
            "finding_ids": ["finding-1"],
            "sources": ["nuclei"],
            "independent_source_count": 1,
        }],
        attack_graph={
            "nodes": [{
                "asset_id": "service-1",
                "asset_type": "network_service",
                "canonical_value": "tcp://192.0.2.10:8443",
            }],
            "edges": [{
                "relationship_id": "edge-1",
                "state": "observed",
            }],
            "paths": [{
                "evaluation": {"state": "hypothesized"},
            }],
            "finding_links": [{
                "finding_id": "finding-1",
                "finding_title": "Exposed management endpoint",
                "finding_severity": "high",
                "asset_id": "service-1",
                "confidence": "unverified",
                "source": "nuclei",
                "source_ref": "finding:finding-1",
                "evidence": {"match_method": "exact_ip_port_protocol"},
            }],
        },
    )

    context = plan["attack_graph_context"]
    assert context["node_count"] == 1
    assert context["edge_state_counts"] == {"observed": 1}
    assert context["path_state_counts"] == {"hypothesized": 1}
    assert context["finding_service_link_count"] == 1
    link = context["finding_service_context"][0]
    assert link["service"] == "tcp://192.0.2.10:8443"
    assert link["confidence"] == "unverified"
    assert link["is_attack_path_edge"] is False
    assert link["confirmation_status"] == "not_confirmed"
    cwe_action = plan["cwe_follow_up_actions"][0]
    assert cwe_action["finding_service_context"] == [link]



def test_post_access_contexts_produce_prerequisite_gated_core_candidates():
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord, AssetRelationshipRecord

    engagement_id = str(uuid4())
    project_id = str(uuid4())
    host_id = str(uuid4())
    service_id = str(uuid4())
    context = AccessContextRecord(
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="operator-user",
        method="ssh",
        privilege="user",
        state="validated",
        source="operator_observation",
        actor="tester",
    )
    host = AssetRecord(
        asset_id=host_id,
        project_id=project_id,
        asset_type="host",
        canonical_value="host.internal",
    )
    service = AssetRecord(
        asset_id=service_id,
        project_id=project_id,
        asset_type="network_service",
        canonical_value="tcp://192.0.2.10:8443",
    )
    relationship = AssetRelationshipRecord(
        engagement_id=engagement_id,
        source_asset_id=host_id,
        target_asset_id=service_id,
        relationship_type="hosts_service",
        source="nmap",
        source_ref="test:nmap:host-service",
        confidence="unverified",
        evidence={"inference": False},
    )

    plan = build_engagement_follow_up_plan(
        engagement={
            "engagement_id": engagement_id,
            "assessment_profile": "hybrid",
            "execution_impact_profile": "passive",
        },
        gaps=[],
        recommendations=[],
        post_access_contexts=[context],
        post_access_assets=[{"asset": host}, {"asset": service}],
        post_access_relationships=[relationship],
    )

    assert plan["summary"]["post_access_hypothesis_count"] == 2
    candidates = plan["post_access_operation_candidates"]
    assert {item["operation_id"] for item in candidates} == {
        "internal.environment_review",
        "privilege_escalation.path_review",
    }
    assert all(item["status"] == "needs_prerequisites" for item in candidates)
    assert all(item["automatic_task_creation"] is False for item in candidates)
    assert all(item["automatic_execution"] is False for item in candidates)
    privilege = next(
        item for item in candidates
        if item["operation_id"] == "privilege_escalation.path_review"
    )
    assert "internal.host_inventory" in {
        item["key"] for item in privilege["missing_prerequisites"]
    }
    assert all(item["confidence"] == "unverified"
               for item in plan["post_access_hypotheses"])


def test_post_access_planner_excludes_expired_contexts_and_unlinked_assets():
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord

    engagement_id = str(uuid4())
    expired = AccessContextRecord(
        engagement_id=engagement_id,
        principal="old-user",
        method="ssh",
        privilege="user",
        state="expired",
        source="operator_observation",
        actor="tester",
    )
    unlinked = AccessContextRecord(
        engagement_id=engagement_id,
        principal="service-user",
        method="ssh",
        privilege="service",
        source="operator_observation",
        actor="tester",
    )
    plan = build_engagement_follow_up_plan(
        engagement={"engagement_id": engagement_id, "assessment_profile": "hybrid"},
        gaps=[],
        recommendations=[],
        post_access_contexts=[expired, unlinked],
    )

    assert plan["summary"]["post_access_hypothesis_count"] == 1
    assert plan["post_access_hypotheses"][0]["analysis"] == "asset_linkage_gap"
    assert plan["post_access_operation_candidates"] == []


def test_post_access_session_prerequisite_requires_linked_validated_artifact_evidence():
    from types import SimpleNamespace
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord

    engagement_id = str(uuid4())
    session_id = str(uuid4())
    host_id = str(uuid4())
    evidence_id = str(uuid4())
    context = AccessContextRecord(
        session_id=session_id,
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="operator-user",
        method="ssh",
        privilege="user",
        state="validated",
        source="operator_observation",
        actor="tester",
        evidence_record_ids=(evidence_id,),
    )
    project_id = str(uuid4())
    service_id = str(uuid4())
    host = AssetRecord(
        asset_id=host_id,
        project_id=project_id,
        asset_type="host",
        canonical_value="host.internal",
    )
    service = AssetRecord(
        asset_id=service_id,
        project_id=project_id,
        asset_type="network_service",
        canonical_value="tcp://192.0.2.10:8443",
    )
    relationship = SimpleNamespace(
        engagement_id=engagement_id,
        source_asset_id=host_id,
        target_asset_id=service_id,
        relationship_type="hosts_service",
        confidence="unverified",
    )
    evidence = SimpleNamespace(
        record_id=evidence_id,
        engagement_id=engagement_id,
        subject_kind="asset",
        subject_id=host_id,
        evidence_kind="validation",
        outcome="validated",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="a" * 64,
        supersedes_id=None,
    )
    plan = build_engagement_follow_up_plan(
        engagement={
            "engagement_id": engagement_id,
            "assessment_profile": "hybrid",
            "execution_impact_profile": "passive",
        },
        gaps=[],
        recommendations=[],
        post_access_contexts=[context],
        post_access_assets=[{"asset": host}, {"asset": service}],
        post_access_relationships=[relationship],
        post_access_evidence_records=[evidence],
    )
    candidates = plan["post_access_operation_candidates"]
    assert candidates
    assert all(
        "access.session_observations" not in {
            item["key"] for item in candidate["missing_prerequisites"]
        }
        for candidate in candidates
    )
    assert {
        item["operation_id"]: item["status"] for item in candidates
    } == {
        "internal.environment_review": "ready_for_analysis",
        "privilege_escalation.path_review": "needs_prerequisites",
    }
    assert all(candidate["automatic_execution"] is False for candidate in candidates)
    for candidate in candidates:
        resolved = next(
            item for item in candidate["verified_evidence"]
            if item["key"] == "access.session_observations"
        )
        assert resolved["sources"][0]["record_id"] == evidence_id
        assert resolved["sources"][0]["artifact_sha256"] == "a" * 64


def test_post_access_unlinked_or_superseded_evidence_does_not_satisfy_session():
    from types import SimpleNamespace
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord

    engagement_id = str(uuid4())
    session_id = str(uuid4())
    host_id = str(uuid4())
    evidence_id = str(uuid4())
    context = AccessContextRecord(
        session_id=session_id,
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="operator-user",
        method="ssh",
        privilege="user",
        state="validated",
        source="operator_observation",
        actor="tester",
        evidence_record_ids=(evidence_id,),
    )
    host = AssetRecord(
        asset_id=host_id,
        project_id=str(uuid4()),
        asset_type="host",
        canonical_value="host.internal",
    )
    evidence = SimpleNamespace(
        record_id=evidence_id,
        engagement_id=engagement_id,
        subject_kind="asset",
        subject_id=host_id,
        evidence_kind="validation",
        outcome="validated",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="b" * 64,
        supersedes_id=None,
    )
    replacement = SimpleNamespace(
        engagement_id=engagement_id,
        supersedes_id=evidence_id,
    )
    plan = build_engagement_follow_up_plan(
        engagement={
            "engagement_id": engagement_id,
            "assessment_profile": "hybrid",
            "execution_impact_profile": "passive",
        },
        gaps=[],
        recommendations=[],
        post_access_contexts=[context],
        post_access_assets=[{"asset": host}],
        post_access_evidence_records=[evidence, replacement],
    )
    assert all(
        "access.session_observations" in {
            item["key"] for item in candidate["missing_prerequisites"]
        }
        for candidate in plan["post_access_operation_candidates"]
    )



def test_post_access_evidence_supersession_is_engagement_scoped():
    from types import SimpleNamespace
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord

    engagement_id = str(uuid4())
    session_id = str(uuid4())
    host_id = str(uuid4())
    evidence_id = str(uuid4())
    context = AccessContextRecord(
        session_id=session_id,
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="operator-user",
        method="ssh",
        privilege="user",
        state="validated",
        source="operator_observation",
        actor="tester",
        evidence_record_ids=(evidence_id,),
    )
    host = AssetRecord(
        asset_id=host_id,
        project_id=str(uuid4()),
        asset_type="host",
        canonical_value="host.internal",
    )
    evidence = SimpleNamespace(
        record_id=evidence_id,
        engagement_id=engagement_id,
        subject_kind="asset",
        subject_id=host_id,
        evidence_kind="validation",
        outcome="validated",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="c" * 64,
        supersedes_id=None,
    )
    foreign_replacement = SimpleNamespace(
        engagement_id=str(uuid4()),
        supersedes_id=evidence_id,
    )

    plan = build_engagement_follow_up_plan(
        engagement={
            "engagement_id": engagement_id,
            "assessment_profile": "hybrid",
            "execution_impact_profile": "passive",
        },
        gaps=[],
        recommendations=[],
        post_access_contexts=[context],
        post_access_assets=[{"asset": host}],
        post_access_evidence_records=[evidence, foreign_replacement],
    )

    assert plan["post_access_operation_candidates"]
    assert all(
        "access.session_observations" not in {
            item["key"] for item in candidate["missing_prerequisites"]
        }
        for candidate in plan["post_access_operation_candidates"]
    )


@pytest.mark.parametrize(
    ("operation_id", "entry_point", "evidence_key"),
    [
        ("network.dns_resolution", "domain", "network.dns_records"),
        ("network.dns_resolution", "domain", "network.resolved_addresses"),
        ("network.subdomain_enumeration", "domain", "network.subdomains"),
    ],
)
def test_network_domain_evidence_is_bound_to_the_selected_domain(
    operation_id, entry_point, evidence_key
):
    from vre.core.operations import build_operation_plan

    engagement = {
        "engagement_id": "engagement-1",
        "assessment_profile": "hybrid",
        "execution_impact_profile": "low_impact",
        "operating_mode": "manual",
        "scope_mode": "unscoped",
    }
    evidence = {
        evidence_key: {
            "resolver": "operator_reviewed_core_task_artifact",
            "sources": [{"domain": "example.test"}],
        }
    }
    matching = build_operation_plan(
        engagement=engagement,
        operation_id=operation_id,
        entry_point=entry_point,
        inputs={"domain": "example.test"},
        verified_evidence=evidence,
    )
    assert matching["status"] == "ready_for_analysis"
    assert evidence_key in {item["key"] for item in matching["verified_evidence"]}

    mismatched = build_operation_plan(
        engagement=engagement,
        operation_id=operation_id,
        entry_point=entry_point,
        inputs={"domain": "other.test"},
        verified_evidence=evidence,
    )
    assert evidence_key not in {item["key"] for item in mismatched["verified_evidence"]}


def test_network_service_evidence_remains_bound_to_target_not_domain():
    from vre.core.operations import build_operation_plan

    plan = build_operation_plan(
        engagement={
            "engagement_id": "engagement-1",
            "assessment_profile": "hybrid",
            "execution_impact_profile": "active",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
        },
        operation_id="network.service_inventory",
        entry_point="network_target",
        inputs={"target": "192.0.2.10"},
        verified_evidence={
            "network.services": {"sources": [{"target": "192.0.2.10"}]},
        },
    )
    assert "network.services" in {item["key"] for item in plan["verified_evidence"]}


def test_cross_domain_evidence_workflows_expose_backward_providers_and_verified_inputs():
    from vre.core.operations import build_operation_plan

    cases = [
        ("mobile.application_surface_review", "mobile_package",
         "mobile.application_metadata", "mobile.permissions", "mobile.evidence_intake"),
        ("wireless.security_review", "wifi_capture",
         "wireless.observations", "wireless.security_configuration", "wireless.evidence_intake"),
        ("endpoint.privilege_boundary_review", "endpoint_inventory",
         "endpoint.os_inventory", "endpoint.security_controls", "endpoint.evidence_intake"),
        ("cloud.identity_policy_review", "cloud_inventory",
         "cloud.resources", "cloud.identity_policies", "cloud.evidence_intake"),
        ("database.access_control_review", "database_inventory",
         "database.instances", "database.configurations", "database.evidence_intake"),
        ("iot.firmware_security_review", "firmware_inventory",
         "iot.firmware_components", "iot.interfaces", "iot.evidence_intake"),
        ("network_appliance.management_review", "appliance_configuration",
         "appliance.configuration", "appliance.management_plane",
         "network_appliance.evidence_intake"),
    ]
    engagement = {
        "engagement_id": "engagement-domain-workflows",
        "assessment_profile": "gray_box",
        "operating_mode": "manual",
        "execution_impact_profile": "passive",
        "scope_mode": "unscoped",
    }
    for operation_id, entry_point, first, second, provider in cases:
        plan = build_operation_plan(
            engagement=engagement,
            operation_id=operation_id,
            entry_point=entry_point,
            inputs={"asset_ref": "asset-123"},
        )
        assert plan["status"] == "needs_prerequisites"
        assert {item["key"] for item in plan["missing_prerequisites"]} == {
            first, second,
        }
        assert provider in {
            item["operation"]["operation_id"]
            for item in plan["suggested_branches"]
        }
        complete = build_operation_plan(
            engagement=engagement,
            operation_id=operation_id,
            entry_point=entry_point,
            inputs={"asset_ref": "asset-123"},
            evidence=(first, second),
            verified_evidence={
                first: {"sources": [{"asset_ref": "asset-123"}]},
                second: {"sources": [{"asset_ref": "asset-123"}]},
            },
        )
        assert complete["status"] == "ready_for_analysis"
        assert complete["execution_gate"]["automatic_execution"] is False


@pytest.mark.parametrize(
    ("domain", "expected_operations", "review_operation_id"),
    [
        ("mobile", {
            "vulnerability.finding_review", "mobile.evidence_intake",
            "mobile.application_surface_review",
        }, "mobile.application_surface_review"),
        ("wireless", {
            "network.service_inventory", "wireless.evidence_intake",
            "wireless.security_review",
        }, "wireless.security_review"),
        ("linux_windows", {
            "internal.environment_review", "privilege_escalation.path_review",
            "endpoint.evidence_intake", "endpoint.privilege_boundary_review",
        }, "endpoint.privilege_boundary_review"),
        ("cloud", {
            "vulnerability.finding_review", "cloud.evidence_intake",
            "cloud.identity_policy_review",
        }, "cloud.identity_policy_review"),
        ("database", {
            "vulnerability.finding_review", "database.evidence_intake",
            "database.access_control_review",
        }, "database.access_control_review"),
        ("iot_firmware", {
            "network.service_inventory", "vulnerability.finding_review",
            "iot.evidence_intake", "iot.firmware_security_review",
        }, "iot.firmware_security_review"),
        ("network_appliance", {
            "network.service_inventory", "vulnerability.finding_review",
            "network_appliance.evidence_intake",
            "network_appliance.management_review",
        }, "network_appliance.management_review"),
    ],
)
def test_cwe_follow_up_uses_domain_specific_evidence_workflows(
    domain: str,
    expected_operations: set[str],
    review_operation_id: str,
) -> None:
    action = _build_plan(hypotheses=[{
        "finding_id": "finding-000000000000000000000001",
        "cwe_id": "CWE-89",
        "hypothesis_id": f"hypothesis-{domain}",
        "domain": domain,
        "status": "needs_evidence",
        "confidence": "medium",
    }])["cwe_follow_up_actions"][0]
    candidates = {
        item["operation_id"]: item for item in action["operation_candidates"]
    }
    assert set(candidates) == expected_operations
    assert candidates[review_operation_id]["status"] == "needs_prerequisites"
    assert action["confirmation_status"] == "not_confirmed"
    assert all(
        item["automatic_task_creation"] is False
        for item in candidates.values()
    )



def _stored_operation_plan(plan_id, operation_id, *, missing=None):
    import hashlib
    import json

    plan = {
        "engagement_id": "engagement-dag",
        "selected_operation": operation_id,
        "entry_point": "source_repository",
        "status": "needs_prerequisites" if missing else "ready_for_analysis",
        "missing_prerequisites": missing or [],
    }
    digest = hashlib.sha256(
        json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        .encode("utf-8")
    ).hexdigest()
    return {
        "engagement_id": "engagement-dag",
        "plan_id": plan_id,
        "operation_id": operation_id,
        "plan": plan,
        "plan_sha256": digest,
    }


def test_operation_plan_dag_links_selected_evidence_provider_in_topological_order():
    from vre.core.planner import build_core_operation_plan_dag

    provider = _stored_operation_plan("plan-sbom", "source.sbom_import")
    consumer = _stored_operation_plan(
        "plan-review",
        "source.dependency_review",
        missing=[{"kind": "evidence", "key": "source.components"}],
    )
    dag = build_core_operation_plan_dag(
        engagement_id="engagement-dag", stored_plans=[consumer, provider]
    )

    assert dag["topological_order"] == [
        "source.sbom_import", "source.dependency_review"
    ]
    assert dag["edges"] == [{
        "depends_on_operation_id": "source.sbom_import",
        "operation_id": "source.dependency_review",
        "evidence_key": "source.components",
    }]
    assert dag["summary"]["task_creation_performed"] is False


def test_operation_plan_dag_keeps_unselected_provider_as_external_prerequisite():
    from vre.core.planner import build_core_operation_plan_dag

    consumer = _stored_operation_plan(
        "plan-review",
        "source.dependency_review",
        missing=[{"kind": "evidence", "key": "source.components"}],
    )
    dag = build_core_operation_plan_dag(
        engagement_id="engagement-dag", stored_plans=[consumer]
    )

    assert dag["edges"] == []
    assert dag["nodes"][0]["external_prerequisites"] == ["source.components"]


def test_operation_plan_dag_rejects_tampered_and_cross_engagement_plans():
    from vre.core.planner import build_core_operation_plan_dag

    valid = _stored_operation_plan("plan-sbom", "source.sbom_import")
    tampered = {**valid, "plan": {**valid["plan"], "status": "tampered"}}
    with pytest.raises(ValueError, match="SHA-256"):
        build_core_operation_plan_dag(
            engagement_id="engagement-dag", stored_plans=[tampered]
        )

    foreign = {**valid, "engagement_id": "another-engagement"}
    with pytest.raises(ValueError, match="same engagement"):
        build_core_operation_plan_dag(
            engagement_id="engagement-dag", stored_plans=[foreign]
        )


def test_operation_plan_dag_rejects_unknown_provider_choice_keys_and_values():
    from vre.core.planner import build_core_operation_plan_dag

    consumer = _stored_operation_plan(
        "plan-review",
        "source.dependency_review",
        missing=[{"kind": "evidence", "key": "source.components"}],
    )
    with pytest.raises(ValueError, match="Unknown operation DAG provider choice"):
        build_core_operation_plan_dag(
            engagement_id="engagement-dag",
            stored_plans=[consumer],
            provider_choices={"not-a-real-choice": "source.sbom_import"},
        )
    with pytest.raises(ValueError, match="non-empty string"):
        build_core_operation_plan_dag(
            engagement_id="engagement-dag",
            stored_plans=[consumer],
            provider_choices={"source.dependency_review:source.components": ""},
        )


def test_operation_plan_dag_rejects_incompatible_stored_entry_point():
    import hashlib
    import json

    from vre.core.planner import build_core_operation_plan_dag

    plan = _stored_operation_plan("plan-review", "source.dependency_review")
    plan["plan"]["entry_point"] = "unregistered_entry_point"
    plan["plan_sha256"] = hashlib.sha256(
        json.dumps(
            plan["plan"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    with pytest.raises(ValueError, match="metadata is inconsistent"):
        build_core_operation_plan_dag(
            engagement_id="engagement-dag", stored_plans=[plan]
        )


def test_operation_plan_dag_does_not_require_a_provider_for_verified_evidence():
    import hashlib
    import json

    from vre.core.planner import build_core_operation_plan_dag

    consumer = _stored_operation_plan(
        "plan-review",
        "source.dependency_review",
        missing=[],
    )
    consumer["plan"]["verified_evidence"] = [
        {"key": "source.components", "resolver": "canonical_sbom"}
    ]
    consumer["plan_sha256"] = hashlib.sha256(
        json.dumps(
            consumer["plan"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    ).hexdigest()
    provider = _stored_operation_plan("plan-sbom", "source.sbom_import")
    dag = build_core_operation_plan_dag(
        engagement_id="engagement-dag", stored_plans=[consumer, provider]
    )
    assert dag["edges"] == []
    node = next(
        item for item in dag["nodes"]
        if item["operation_id"] == "source.dependency_review"
    )
    assert node["verified_evidence"] == ["source.components"]
