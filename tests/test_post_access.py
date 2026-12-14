from uuid import uuid4

from vre.core.access_context import AccessContextRecord
from vre.core.assets import AssetRecord, AssetRelationshipRecord
from vre.core.post_access import build_post_access_hypotheses


def test_post_access_analysis_derives_only_unverified_review_hypotheses() -> None:
    engagement_id = str(uuid4())
    project_id = str(uuid4())
    host_id = str(uuid4())
    service_id = str(uuid4())
    host = AssetRecord(
        asset_id=host_id,
        project_id=project_id,
        asset_type="host",
        canonical_value="app.internal",
    )
    service = AssetRecord(
        asset_id=service_id,
        project_id=project_id,
        asset_type="network_service",
        canonical_value="tcp://192.0.2.10:8443",
    )
    observed = AccessContextRecord(
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="alice",
        method="ssh",
        privilege="user",
        source="operator_observation",
        actor="tester",
    )
    revoked = AccessContextRecord(
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="old-session",
        method="ssh",
        privilege="root",
        state="revoked",
        source="operator_observation",
        actor="tester",
    )
    relationship = AssetRelationshipRecord(
        engagement_id=engagement_id,
        source_asset_id=host_id,
        target_asset_id=service_id,
        relationship_type="hosts_service",
        source="nmap",
        source_ref="scan-1",
        confidence="unverified",
        evidence={"inference": False},
    )
    serving_relationship = AssetRelationshipRecord(
        engagement_id=engagement_id,
        source_asset_id=host_id,
        target_asset_id=service_id,
        relationship_type="serves_application",
        source="httpx",
        source_ref="probe-1",
        confidence="unverified",
        evidence={"inference": False},
    )

    result = build_post_access_hypotheses(
        [observed, revoked],
        [{"asset": host}, {"asset": service}],
        [relationship, serving_relationship],
    )

    assert len(result) == 3
    assert {item["analysis"] for item in result} == {
        "privilege_boundary_review",
        "service_inventory_review",
        "application_surface_review",
    }
    assert all(item["status"] == "hypothesis" for item in result)
    assert all(item["confidence"] == "unverified" for item in result)
    assert all("confirm scope and actual access independently" in item["basis"]
               for item in result if item["analysis"] == "application_surface_review")


def test_post_access_analysis_reports_missing_asset_link_without_inference() -> None:
    context = AccessContextRecord(
        engagement_id=str(uuid4()),
        principal="service-account",
        method="kubernetes",
        privilege="service",
        source="operator_observation",
        actor="tester",
    )

    result = build_post_access_hypotheses([context], [], [])

    assert len(result) == 1
    assert result[0]["analysis"] == "asset_linkage_gap"
    assert result[0]["status"] == "hypothesis"
    assert result[0]["confidence"] == "unverified"


def test_post_access_analysis_can_be_limited_to_selected_context() -> None:
    engagement_id = str(uuid4())
    first = AccessContextRecord(
        engagement_id=engagement_id,
        principal="first",
        method="ssh",
        source="operator_observation",
        actor="tester",
    )
    second = AccessContextRecord(
        engagement_id=engagement_id,
        principal="second",
        method="rdp",
        source="operator_observation",
        actor="tester",
    )

    result = build_post_access_hypotheses(
        [first, second], [], [], selected_session_id=second.session_id
    )

    assert len(result) == 1
    assert result[0]["principal"] == "second"
