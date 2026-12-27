import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from vre.config import settings
from vre.core.access_context import AccessContextRecord
from vre.core.models import (
    ComponentAdvisory,
    ComponentFingerprint,
    ComponentResearch,
    Finding,
    FollowUpRecommendation,
    HostFingerprint,
    ResearchReport,
    ScanInput,
    ServiceFingerprint,
    ServiceResearch,
)
from vre.core.scope import (
    ScopeAction,
    ScopePolicy,
    ScopeRequest,
    ScopeRule,
)
from vre.core.tasks import TaskAction
from vre.input.parser import parse_scan
from vre.storage import (
    add_asset_observation,
    add_asset_relationship,
    claim_next_task,
    count_engagement_attack_path_claims,
    count_engagement_reports,
    create_access_context,
    create_attack_path_claim,
    create_engagement,
    create_project,
    create_task,
    get_access_context,
    get_asset,
    get_campaign_discovery_snapshot,
    get_engagement,
    get_engagement_findings,
    get_engagement_recommendations,
    get_engagement_timeline,
    get_latest_campaign_discovery_snapshot,
    get_project,
    get_recommendation_statuses,
    get_report,
    get_sbom_document,
    get_scope_policy,
    get_task,
    get_task_queue_overview,
    list_access_context_events,
    list_access_contexts,
    list_all_engagement_core_operation_handoffs,
    list_asset_observations,
    list_asset_relationships,
    list_assets,
    list_campaign_discovery_snapshots,
    list_core_operation_handoffs,
    list_engagement_asset_observations,
    list_engagement_core_operation_refreshes,
    list_engagement_evidence_gaps,
    list_engagement_stage_events,
    list_engagement_stage_progress,
    list_engagement_stealth_strategy_events,
    list_engagements,
    list_finding_events,
    list_reports,
    list_scope_decisions,
    list_scope_policy_history,
    list_task_events,
    recommendation_exists,
    record_core_operation_handoff,
    record_core_operation_refresh_event,
    record_scope_decision,
    save_core_operation_plan,
    save_report,
    save_scope_policy,
    set_engagement_active_stage,
    set_engagement_status,
    set_project_status,
    transition_access_context,
    transition_engagement_stage,
    transition_task_record,
    update_engagement,
    update_engagement_stealth_strategy,
    update_finding_status,
    update_project,
    update_recommendation_status,
)


def test_stealth_strategy_updates_are_versioned_and_history_is_immutable() -> None:
    project = create_project("Stealth strategy version history")
    engagement = create_engagement(
        project.project_id,
        "Controlled visibility assessment",
        scope_mode="unscoped",
        stealth_strategy={
            "profile": "low_observability",
            "execution_mode": "controlled_validation",
            "request_rate_per_second": 3,
        },
    )
    assert engagement.stealth_strategy_version == 1
    initial = list_engagement_stealth_strategy_events(engagement.engagement_id)
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="evidence_capture",
        target="192.0.2.10",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="test-fixture",
        idempotency_key="strategy-snapshot-before-update",
        created_by="test-analyst",
    )
    assert task.stealth_strategy == engagement.stealth_strategy
    assert task.stealth_strategy_version == engagement.stealth_strategy_version
    assert len(initial) == 1
    assert initial[0].version == 1
    assert initial[0].previous_strategy is None

    updated = update_engagement_stealth_strategy(
        engagement.engagement_id,
        {
            "profile": "controlled_detection_validation",
            "execution_mode": "simulation",
            "expected_telemetry": ["SIEM event"],
        },
        expected_version=1,
        actor="test-analyst",
        change_reason="Validate telemetry in a lab harness",
    )
    assert updated.stealth_strategy_version == 2
    assert updated.stealth_strategy.profile == "controlled_detection_validation"
    events = list_engagement_stealth_strategy_events(engagement.engagement_id)
    assert [item.version for item in events] == [1, 2]
    assert events[1].previous_strategy == engagement.stealth_strategy
    assert events[1].strategy == updated.stealth_strategy
    assert get_task(task.task_id).stealth_strategy == engagement.stealth_strategy
    assert get_task(task.task_id).stealth_strategy_version == 1

    with pytest.raises(ValueError, match="Stale Stealth Strategy version"):
        update_engagement_stealth_strategy(
            engagement.engagement_id,
            {"profile": "standard"},
            expected_version=1,
            actor="test-analyst",
            change_reason="Stale update must not overwrite newer configuration",
        )


def test_storage_rejects_sqlite_runtime_urls(monkeypatch) -> None:
    monkeypatch.setattr(settings, "database_url", "sqlite:///./data/aptt.db")
    from vre.storage import _connect

    with pytest.raises(ValueError, match="requires PostgreSQL"):
        with _connect():
            pass


def test_report_history_round_trip() -> None:
    report = ResearchReport(
        parser="nmap",
        source_name="nmap.xml",
        source_sha256="a" * 64,
        services=[],
        findings=[],
        vulnerabilities=[],
        generated_at=datetime(2026, 12, 4, tzinfo=UTC),
    )

    report_id = save_report(report)
    restored = get_report(report_id)

    assert restored is not None
    assert restored.parser == "nmap"
    assert restored.report_id == report_id
    assert restored.source_name == "nmap.xml"
    assert restored.source_sha256 == "a" * 64
    assert restored.generated_at == report.generated_at

    summaries = list_reports()
    assert len(summaries) == 1
    assert summaries[0]["id"] == report_id
    assert summaries[0]["parser"] == "nmap"


def test_recommendation_status_persists_across_transactions() -> None:
    recommendation_id = "stable-test-id"

    assert get_recommendation_statuses([recommendation_id]) == {}
    update_recommendation_status(recommendation_id, "executed")
    assert get_recommendation_statuses([recommendation_id]) == {
        recommendation_id: "executed"
    }
    update_recommendation_status(recommendation_id, "completed")
    assert get_recommendation_statuses([recommendation_id]) == {
        recommendation_id: "completed"
    }


def test_recommendation_status_rejects_unknown_values() -> None:
    with pytest.raises(ValueError):
        update_recommendation_status("stable-test-id", "invalid")


def test_projects_engagements_and_recommendations_are_isolated() -> None:
    project = create_project("Acme assessment", "Production environment")
    first = create_engagement(
        project.project_id,
        "External assessment",
        assessment_profile="black_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        stealth_strategy={
            "profile": "low_observability",
            "execution_mode": "analysis",
            "request_rate_per_second": 3,
            "max_concurrency": 2,
            "collection_depth": "minimal",
        },
        scope={"include": ["example.test"], "exclude": ["admin.example.test"]},
    )
    second = create_engagement(project.project_id, "Retest")
    recommendation = FollowUpRecommendation(
        recommendation_id="same-recommendation-id",
        reason="Missing service version",
        target="192.0.2.10:443/tcp",
        objective="Identify service version",
        tool="nmap",
        command="nmap -sV -p 443 192.0.2.10",
        expected_evidence="Service version",
        next_action="Import scan output",
    )
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=first.engagement_id,
            services=[],
            recommendations=[recommendation],
        )
    )
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=second.engagement_id,
            services=[],
            recommendations=[recommendation],
        )
    )

    update_recommendation_status(
        recommendation.recommendation_id, "executed", first.engagement_id
    )
    third_report_id = save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=first.engagement_id,
            services=[],
            recommendations=[recommendation, recommendation],
        )
    )

    first_records = get_engagement_recommendations(first.engagement_id)
    second_records = get_engagement_recommendations(second.engagement_id)
    assert len(first_records) == 1
    assert first_records[0].occurrence_count == 2
    assert first_records[0].last_report_id == third_report_id
    assert first_records[0].recommendation.status == "executed"
    assert len(second_records) == 1
    assert second_records[0].occurrence_count == 1
    assert get_engagement(first.engagement_id) == first
    assert get_engagement(first.engagement_id).stealth_strategy == first.stealth_strategy
    task = create_task(
        engagement_id=first.engagement_id,
        task_type="evidence_capture",
        target="https://example.test",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="test-fixture",
        idempotency_key="stealth-strategy-snapshot",
        created_by="test-analyst",
    )
    restored_task = get_task(task.task_id)
    assert restored_task is not None
    assert restored_task.stealth_strategy == first.stealth_strategy
    assert get_project(project.project_id) == project
    assert {item.engagement_id for item in list_engagements(project.project_id)} == {
        first.engagement_id,
        second.engagement_id,
    }
    assert get_recommendation_statuses(
        [recommendation.recommendation_id], first.engagement_id
    ) == {recommendation.recommendation_id: "executed"}
    assert get_recommendation_statuses(
        [recommendation.recommendation_id], second.engagement_id
    ) == {recommendation.recommendation_id: "suggested"}
    assert recommendation_exists(recommendation.recommendation_id, first.engagement_id)
    assert recommendation_exists(recommendation.recommendation_id, second.engagement_id)
    assert not recommendation_exists(recommendation.recommendation_id)


def test_asset_identity_is_project_shared_but_observations_are_engagement_scoped() -> None:
    project = create_project("Asset inventory isolation")
    first = create_engagement(project.project_id, "External assessment")
    second = create_engagement(project.project_id, "Retest")
    other_project = create_project("Separate asset boundary")
    other_engagement = create_engagement(other_project.project_id, "Independent assessment")

    asset, first_observation = add_asset_observation(
        first.engagement_id,
        "hostname",
        "WWW.Example.Test.",
        source="nmap",
        source_ref="report:101",
        confidence="high",
        details={"resolved_addresses": ["192.0.2.10"]},
    )
    repeated_asset, second_observation = add_asset_observation(
        first.engagement_id,
        "hostname",
        "www.example.test",
        source="manual",
        source_ref="analyst-note:1",
    )
    linked_asset, other_observation = add_asset_observation(
        second.engagement_id,
        "hostname",
        "www.example.test",
        source="nmap",
        source_ref="report:202",
    )

    assert repeated_asset.asset_id == asset.asset_id
    assert linked_asset.asset_id == asset.asset_id
    assert first_observation.observation_id != second_observation.observation_id
    assert other_observation.engagement_id == second.engagement_id

    first_assets = list_assets(first.engagement_id)
    second_assets = list_assets(second.engagement_id)
    assert len(first_assets) == 1
    assert first_assets[0]["asset"].asset_id == asset.asset_id
    assert first_assets[0]["asset"].canonical_value == "www.example.test"
    assert first_assets[0]["observation_count"] == 2
    observations = list_asset_observations(asset.asset_id, first.engagement_id)
    assert len(observations) == 2
    assert {item.source for item in observations} == {"nmap", "manual"}
    assert {
        item.observation_id
        for item in list_engagement_asset_observations(first.engagement_id)
    } == {first_observation.observation_id, second_observation.observation_id}
    assert len(list_engagement_asset_observations(second.engagement_id)) == 1
    assert list_engagement_asset_observations(other_engagement.engagement_id) == []
    assert len(list_asset_observations(asset.asset_id, second.engagement_id)) == 1
    assert len(second_assets) == 1
    assert second_assets[0]["observation_count"] == 1

    assert get_asset(asset.asset_id, first.engagement_id) is not None
    assert get_asset(asset.asset_id, other_engagement.engagement_id) is None

    from sqlalchemy.exc import IntegrityError

    from vre.storage import _connect

    with pytest.raises(IntegrityError):
        with _connect() as connection:
            connection.execute(
                """
                INSERT INTO engagement_assets (
                    engagement_id, asset_id, project_id, first_seen, last_seen, linked_by
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    other_engagement.engagement_id,
                    asset.asset_id,
                    other_project.project_id,
                    datetime.now(UTC),
                    datetime.now(UTC),
                    "test",
                ),
            )



def test_docker_inventory_import_persists_content_addressed_evidence_and_explicit_edges() -> None:
    from vre.input.docker import parse_docker_inspect_json
    from vre.storage import import_docker_inventory

    raw = json.dumps([{
        "Id": "a" * 64,
        "Name": "/api",
        "Image": "sha256:" + "b" * 64,
        "Config": {
            "Image": "registry.example.test/api:latest",
            "Env": ["DB_PASSWORD=container-secret-value"],
            "Labels": {
                "aptt.host.id": "docker-host-01",
                "service.api.token": "label-secret-value",
            },
        },
        "Mounts": [{
            "Type": "bind", "Source": "/srv/private/data",
            "Destination": "/data", "RW": True,
        }],
        "State": {"Status": "running"},
        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.18.0.5"}}},
    }])
    project = create_project("Docker inventory")
    engagement = create_engagement(project.project_id, "Container assessment")
    inventory = parse_docker_inspect_json(raw)

    imported = import_docker_inventory(
        engagement.engagement_id, inventory, source_name="docker-inspect.json"
    )

    assert imported["container_count"] == 1
    assert imported["asset_observations"] == 3
    assert imported["relationships_created"] == 2
    assert imported["source_sha256"] == inventory.source_sha256
    assert imported["artifact_sha256"] != imported["source_sha256"]
    from vre.storage import _connect

    with _connect() as connection:
        artifact = connection.execute(
            "SELECT content FROM container_inventory_artifacts WHERE sha256 = ?",
            (imported["artifact_sha256"],),
        ).fetchone()
    sanitized = bytes(artifact["content"])
    assert b"container-secret-value" not in sanitized
    assert b"label-secret-value" not in sanitized
    assert b"/srv/private/data" not in sanitized
    assets = list_assets(engagement.engagement_id)
    by_type = {item["asset"].asset_type: item["asset"] for item in assets}
    assert by_type["container_instance"].canonical_value == "a" * 64
    assert by_type["container_image"].canonical_value == (
        "docker-image-config:sha256:" + "b" * 64
    )
    assert by_type["host"].canonical_value == "docker-host:docker-host-01"
    relationships = list_asset_relationships(engagement.engagement_id)
    assert {item.relationship_type for item in relationships} == {
        "runs_image", "runs_on_host"
    }
    image_edge = next(item for item in relationships if item.relationship_type == "runs_image")
    assert image_edge.evidence["image_id_kind"] == "docker_image_config_id"
    assert image_edge.evidence["inference"] is False



def test_docker_image_inventory_import_links_config_id_to_exact_manifest_digest() -> None:
    from vre.input.docker_image import parse_docker_image_inspect_json
    from vre.storage import import_docker_image_inventory

    raw = json.dumps([{
        "Id": "sha256:" + "a" * 64,
        "RepoTags": ["registry.example.test/api:latest"],
        "RepoDigests": ["registry.example.test/api@sha256:" + "b" * 64],
        "Os": "linux",
        "Architecture": "amd64",
        "RootFS": {"Layers": ["sha256:" + "c" * 64]},
        "Config": {"Labels": {"org.opencontainers.image.version": "1.4"}},
    }])
    project = create_project("Docker image inventory")
    engagement = create_engagement(project.project_id, "Image assessment")
    imported = import_docker_image_inventory(
        engagement.engagement_id,
        parse_docker_image_inspect_json(raw),
        source_name="docker-image-inspect.json",
    )
    assert imported["image_count"] == 1
    assert imported["asset_observations"] == 2
    assert imported["relationships_created"] == 1
    assets = {
        item["asset"].asset_type: item["asset"]
        for item in list_assets(engagement.engagement_id)
    }
    assert assets["container_image"].canonical_value == (
        "docker-image-config:sha256:" + "a" * 64
    )
    assert assets["oci_image"].canonical_value == (
        "oci:registry.example.test/api@sha256:" + "b" * 64
    )
    edge = list_asset_relationships(engagement.engagement_id)[0]
    assert edge.relationship_type == "has_manifest"
    assert edge.evidence["inference"] is False
    assert edge.evidence["identity_mapping"] == "explicit_same_image_inspect_record"



def test_sbom_subject_links_to_oci_image_only_by_exact_digest() -> None:
    import hashlib

    from vre.core.models import SBOMDocumentMetadata
    from vre.input.docker_image import parse_docker_image_inspect_json
    from vre.storage import import_docker_image_inventory

    project = create_project("SBOM image digest correlation")
    engagement = create_engagement(project.project_id, "Image evidence")
    image_raw = json.dumps([{
        "Id": "sha256:" + "a" * 64,
        "RepoTags": ["registry.example.test/api:latest"],
        "RepoDigests": ["registry.example.test/api@sha256:" + "b" * 64],
        "Config": {"Labels": {}},
    }])
    import_docker_image_inventory(
        engagement.engagement_id,
        parse_docker_image_inspect_json(image_raw),
        source_name="images.json",
    )

    sbom_raw = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "api"}},
        "components": [],
    })
    report = ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        services=[],
        sbom_document=SBOMDocumentMetadata(
            format="cyclonedx",
            name="api",
            image_digests=[
                "registry.example.test/api@sha256:" + "b" * 64,
                "registry.example.test/api@sha256:" + "c" * 64,
                "sha256:" + "b" * 64,
            ],
        ),
        source_content=sbom_raw,
        source_sha256=hashlib.sha256(sbom_raw.encode()).hexdigest(),
        source_name="api.cdx.json",
    )
    save_report(report)

    relationships = list_asset_relationships(engagement.engagement_id)
    sbom_links = [item for item in relationships if item.relationship_type == "describes_image"]
    assert len(sbom_links) == 2
    assert all(item.evidence["inference"] is False for item in sbom_links)
    assert {item.evidence["match_method"] for item in sbom_links} == {
        "exact_manifest_reference", "exact_manifest_digest"
    }
    assets = list_assets(engagement.engagement_id)
    assert any(item["asset"].asset_type == "sbom_document" for item in assets)



def test_runtime_attribution_persists_after_imports_in_any_order_and_is_idempotent() -> None:
    import hashlib

    from vre.core.models import SBOMDocumentMetadata
    from vre.input.docker import parse_docker_inspect_json
    from vre.input.docker_image import parse_docker_image_inspect_json
    from vre.storage import (
        import_docker_image_inventory,
        import_docker_inventory,
        recompute_runtime_component_attributions,
    )

    project = create_project("Runtime attribution persistence")
    engagement = create_engagement(project.project_id, "Runtime attribution")
    manifest = "sha256:" + "b" * 64
    config = "sha256:" + "a" * 64
    container_id = "c" * 64
    component = ComponentFingerprint(
        bom_ref="pkg-ref-1",
        name="openssl",
        version="3.0.2",
        purl="pkg:deb/debian/openssl@3.0.2",
        ecosystem="Debian",
        source_format="cyclonedx",
    )
    sbom_source = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"name": "payments-api"}},
        "components": [{
            "type": "library",
            "bom-ref": "pkg-ref-1",
            "name": "openssl",
            "version": "3.0.2",
            "purl": "pkg:deb/debian/openssl@3.0.2",
        }],
    })
    report_id = save_report(ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        services=[],
        components=[component],
        sbom_document=SBOMDocumentMetadata(
            format="cyclonedx",
            name="payments-api",
            image_digests=[f"registry.example.test/api@{manifest}"],
        ),
        source_content=sbom_source,
        source_sha256=hashlib.sha256(sbom_source.encode("utf-8")).hexdigest(),
        source_name="payments.cdx.json",
    ))

    container_source = json.dumps([{
        "Id": container_id,
        "Image": config,
        "Config": {"Image": "registry.example.test/api:latest"},
        "State": {"Status": "running"},
    }])
    container_import = import_docker_inventory(
        engagement.engagement_id,
        parse_docker_inspect_json(container_source),
        source_name="docker-containers.json",
    )
    assert container_import["runtime_attributions_created"] == 0

    image_source = json.dumps([{
        "Id": config,
        "RepoTags": ["registry.example.test/api:latest"],
        "RepoDigests": [f"registry.example.test/api@{manifest}"],
    }])
    image_import = import_docker_image_inventory(
        engagement.engagement_id,
        parse_docker_image_inspect_json(image_source),
        source_name="docker-images.json",
    )
    assert image_import["runtime_attributions_created"] == 1

    links = [
        item for item in list_asset_relationships(engagement.engagement_id)
        if item.relationship_type == "runs_component"
    ]
    assert len(links) == 1
    link = links[0]
    assert link.source == "runtime_attribution"
    assert link.evidence["sbom_report_id"] == report_id
    assert link.evidence["sbom_source_sha256"] == hashlib.sha256(
        sbom_source.encode("utf-8")
    ).hexdigest()
    assert link.evidence["docker_image_import_id"] == image_import["import_id"]
    assert link.evidence["docker_container_import_id"] == container_import["import_id"]
    assert link.evidence["manifest_digest"] == manifest
    assert link.evidence["image_config_digest"] == config
    assert link.evidence["container_id"] == container_id
    assert link.evidence["inference"] is False
    assert link.evidence["exploitability_confirmed"] is False

    # Re-importing the same SBOM source/document/component inventory is also idempotent.
    duplicate_report_id = save_report(ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        services=[],
        components=[component],
        sbom_document=SBOMDocumentMetadata(
            format="cyclonedx",
            name="payments-api",
            image_digests=[f"registry.example.test/api@{manifest}"],
        ),
        source_content=sbom_source,
        source_sha256=hashlib.sha256(sbom_source.encode("utf-8")).hexdigest(),
        source_name="payments-repeat.cdx.json",
    ))
    assert duplicate_report_id != report_id
    assert len([
        item for item in list_asset_relationships(engagement.engagement_id)
        if item.relationship_type == "runs_component"
    ]) == 1

    # Identical re-imports create new import records, but the same source evidence
    # remains one derived relationship with its original provenance references.
    import_docker_inventory(
        engagement.engagement_id,
        parse_docker_inspect_json(container_source),
        source_name="docker-containers-repeat.json",
    )
    repeated = import_docker_image_inventory(
        engagement.engagement_id,
        parse_docker_image_inspect_json(image_source),
        source_name="docker-images-repeat.json",
    )
    assert repeated["runtime_attributions_created"] == 0
    recomputed = recompute_runtime_component_attributions(engagement.engagement_id)
    assert recomputed["relationships_created"] == 0
    links_after_repeat = [
        item for item in list_asset_relationships(engagement.engagement_id)
        if item.relationship_type == "runs_component"
    ]
    assert len(links_after_repeat) == 1

    # The reverse arrival order (Docker inventories first, SBOM last) must converge.
    reverse_engagement = create_engagement(project.project_id, "SBOM arrives last")
    reverse_container = import_docker_inventory(
        reverse_engagement.engagement_id,
        parse_docker_inspect_json(container_source),
        source_name="reverse-containers.json",
    )
    reverse_image = import_docker_image_inventory(
        reverse_engagement.engagement_id,
        parse_docker_image_inspect_json(image_source),
        source_name="reverse-images.json",
    )
    assert reverse_image["runtime_attributions_created"] == 0
    reverse_report_id = save_report(ResearchReport(
        parser="cyclonedx_json",
        engagement_id=reverse_engagement.engagement_id,
        services=[],
        components=[component],
        sbom_document=SBOMDocumentMetadata(
            format="cyclonedx",
            name="payments-api",
            image_digests=[f"registry.example.test/api@{manifest}"],
        ),
        source_content=sbom_source,
        source_sha256=hashlib.sha256(sbom_source.encode("utf-8")).hexdigest(),
        source_name="payments-late.cdx.json",
    ))
    reverse_links = [
        item for item in list_asset_relationships(reverse_engagement.engagement_id)
        if item.relationship_type == "runs_component"
    ]
    assert len(reverse_links) == 1
    assert reverse_links[0].evidence["sbom_report_id"] == reverse_report_id
    assert reverse_links[0].evidence["docker_image_import_id"] == reverse_image["import_id"]
    assert reverse_links[0].evidence["docker_container_import_id"] == reverse_container["import_id"]


@pytest.mark.parametrize(
    ("container_state", "repo_digests"),
    [
        ("running", []),
        ("exited", ["registry.example.test/api@sha256:" + "b" * 64]),
    ],
)
def test_runtime_attribution_does_not_link_tags_or_stopped_containers(
    container_state: str, repo_digests: list[str]
) -> None:
    import hashlib

    from vre.core.models import SBOMDocumentMetadata
    from vre.input.docker import parse_docker_inspect_json
    from vre.input.docker_image import parse_docker_image_inspect_json
    from vre.storage import import_docker_image_inventory, import_docker_inventory

    project = create_project("Runtime attribution negative cases")
    engagement = create_engagement(project.project_id, "No false runtime link")
    manifest = "sha256:" + "b" * 64
    config = "sha256:" + "a" * 64
    sbom_source = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
    save_report(ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        services=[],
        components=[ComponentFingerprint(
            bom_ref="pkg-ref",
            name="openssl",
            version="3.0.2",
            purl="pkg:deb/debian/openssl@3.0.2",
            ecosystem="Debian",
            source_format="cyclonedx",
        )],
        sbom_document=SBOMDocumentMetadata(
            format="cyclonedx",
            image_digests=[f"registry.example.test/api@{manifest}"],
        ),
        source_content=sbom_source,
        source_sha256=hashlib.sha256(sbom_source.encode("utf-8")).hexdigest(),
    ))
    import_docker_image_inventory(
        engagement.engagement_id,
        parse_docker_image_inspect_json(json.dumps([{
            "Id": config,
            "RepoTags": ["registry.example.test/api:latest"],
            "RepoDigests": repo_digests,
        }])),
    )
    import_docker_inventory(
        engagement.engagement_id,
        parse_docker_inspect_json(json.dumps([{
            "Id": "d" * 64,
            "Image": config,
            "Config": {"Image": "registry.example.test/api:latest"},
            "State": {"Status": container_state},
        }])),
    )
    assert not [
        item for item in list_asset_relationships(engagement.engagement_id)
        if item.relationship_type == "runs_component"
    ]



def test_runtime_attribution_rejects_tampered_persisted_docker_artifact() -> None:
    import hashlib

    from vre.core.models import SBOMDocumentMetadata
    from vre.input.docker import parse_docker_inspect_json
    from vre.input.docker_image import parse_docker_image_inspect_json
    from vre.storage import (
        _connect,
        import_docker_image_inventory,
        import_docker_inventory,
        recompute_runtime_component_attributions,
    )

    project = create_project("Runtime artifact integrity")
    engagement = create_engagement(project.project_id, "Reject altered inventory")
    manifest = "sha256:" + "b" * 64
    config = "sha256:" + "a" * 64
    sbom_source = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
    save_report(ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        services=[],
        components=[ComponentFingerprint(
            bom_ref="pkg-ref",
            name="openssl",
            version="3.0.2",
            purl="pkg:deb/debian/openssl@3.0.2",
            ecosystem="Debian",
            source_format="cyclonedx",
        )],
        sbom_document=SBOMDocumentMetadata(
            format="cyclonedx",
            image_digests=[f"registry.example.test/api@{manifest}"],
        ),
        source_content=sbom_source,
        source_sha256=hashlib.sha256(sbom_source.encode("utf-8")).hexdigest(),
    ))
    image_import = import_docker_image_inventory(
        engagement.engagement_id,
        parse_docker_image_inspect_json(json.dumps([{
            "Id": config,
            "RepoTags": ["registry.example.test/api:latest"],
            "RepoDigests": [f"registry.example.test/api@{manifest}"],
        }])),
    )
    import_docker_inventory(
        engagement.engagement_id,
        parse_docker_inspect_json(json.dumps([{
            "Id": "e" * 64,
            "Image": config,
            "State": {"Status": "running"},
        }])),
    )
    with _connect() as connection:
        artifact = connection.execute(
            "SELECT content FROM container_inventory_artifacts WHERE sha256 = ?",
            (image_import["artifact_sha256"],),
        ).fetchone()
        damaged = bytearray(bytes(artifact["content"]))
        damaged[-1] = damaged[-1] ^ 1
        connection.execute(
            "UPDATE container_inventory_artifacts SET content = ? WHERE sha256 = ?",
            (bytes(damaged), image_import["artifact_sha256"]),
        )

    with pytest.raises(
        RuntimeError, match="Stored Docker inventory artifact failed integrity checks"
    ):
        recompute_runtime_component_attributions(engagement.engagement_id)


def test_finding_events_are_append_only() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.storage import _connect

    project = create_project("Immutable finding events")
    engagement = create_engagement(project.project_id, "Finding campaign")
    finding = Finding(
        source="nuclei_json",
        title="Test finding",
        host="192.0.2.88",
    )
    save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[finding],
        )
    )
    record = get_engagement_findings(engagement.engagement_id)[0]
    event = list_finding_events(engagement.engagement_id, record.finding_id)[0]

    with pytest.raises(DBAPIError, match="Finding events are append-only"):
        with _connect() as connection:
            connection.execute(
                "UPDATE finding_events SET note = ? WHERE event_id = ?",
                ("tampered", event.event_id),
            )


def test_asset_observation_rows_are_append_only() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.storage import _connect

    project = create_project("Immutable asset evidence")
    engagement = create_engagement(project.project_id, "Asset evidence campaign")
    _asset, observation = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.77",
        source="manual",
    )

    with pytest.raises(DBAPIError, match="Asset observations are append-only"):
        with _connect() as connection:
            connection.execute(
                "UPDATE asset_observations SET source = ? WHERE observation_id = ?",
                ("changed", observation.observation_id),
            )


def test_engagement_finding_registry_deduplicates_and_isolates_lifecycle() -> None:
    project = create_project("Finding lifecycle workspace")
    first = create_engagement(project.project_id, "Primary assessment")
    second = create_engagement(project.project_id, "Independent retest")
    finding = Finding(
        source="nuclei_json",
        finding_id="exposed-admin-template",
        title="Exposed administration panel",
        severity="high",
        host="192.0.2.44",
        port=443,
        matched_at="https://192.0.2.44/admin",
        template_id="exposed-admin",
    )

    first_report_id = save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=first.engagement_id,
            services=[],
            findings=[finding, finding],
        )
    )
    first_records = get_engagement_findings(first.engagement_id)
    assert len(first_records) == 1
    finding_id = first_records[0].finding_id
    assert first_records[0].status == "new"
    assert first_records[0].occurrence_count == 1
    assert first_records[0].last_report_id == first_report_id
    initial_events = list_finding_events(first.engagement_id, finding_id)
    assert len(initial_events) == 1
    assert initial_events[0].from_status is None
    assert initial_events[0].to_status == "new"

    update_finding_status(
        first.engagement_id,
        finding_id,
        "confirmed",
        actor="analyst",
        note="Verified manually",
    )
    second_report_id = save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=first.engagement_id,
            services=[],
            findings=[finding],
        )
    )
    second_records = get_engagement_findings(first.engagement_id)
    assert len(second_records) == 1
    assert second_records[0].status == "confirmed"
    assert second_records[0].occurrence_count == 2
    assert second_records[0].last_report_id == second_report_id
    events = list_finding_events(first.engagement_id, finding_id)
    assert len(events) == 2
    assert events[1].from_status == "new"
    assert events[1].to_status == "confirmed"
    assert events[1].actor == "analyst"
    assert events[1].note == "Verified manually"

    save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=second.engagement_id,
            services=[],
            findings=[finding],
        )
    )
    other_records = get_engagement_findings(second.engagement_id)
    assert len(other_records) == 1
    assert other_records[0].finding_id == finding_id
    assert other_records[0].status == "new"
    assert other_records[0].occurrence_count == 1


def test_saved_reports_populate_engagement_asset_inventory() -> None:
    project = create_project("Report-driven asset inventory")
    engagement = create_engagement(project.project_id, "Recon campaign")
    host = HostFingerprint(
        address="192.0.2.44",
        hostname="web.example.test",
        status="up",
    )
    service = ServiceResearch(
        fingerprint=ServiceFingerprint(
            host="192.0.2.44",
            port=443,
            service="https",
            source="nmap",
        )
    )

    first_report_id = save_report(
        ResearchReport(
            parser="nmap_xml",
            engagement_id=engagement.engagement_id,
            hosts=[host],
            services=[service],
        )
    )
    second_report_id = save_report(
        ResearchReport(
            parser="nmap_xml",
            engagement_id=engagement.engagement_id,
            hosts=[host],
            services=[service],
        )
    )

    inventory = list_assets(engagement.engagement_id)
    assert len(inventory) == 1
    assert inventory[0]["asset"].canonical_value == "192.0.2.44"
    assert inventory[0]["asset"].display_name == "web.example.test"
    assert inventory[0]["observation_count"] == 2

    observations = list_asset_observations(
        inventory[0]["asset"].asset_id, engagement.engagement_id
    )
    assert {item.source_ref for item in observations} == {
        f"report:{first_report_id}",
        f"report:{second_report_id}",
    }
    assert observations[0].details["services"][0]["port"] == 443
    timeline = get_engagement_timeline(engagement.engagement_id)
    event_types = [item.event_type for item in timeline]
    assert event_types.count("report_saved") == 2
    assert event_types.count("asset_observed") == 2


def test_asset_observations_reject_closed_engagements() -> None:
    project = create_project("Closed asset campaign")
    engagement = create_engagement(project.project_id, "Closed campaign")
    set_engagement_status(engagement.engagement_id, "closed")

    with pytest.raises(ValueError, match="non-active"):
        add_asset_observation(
            engagement.engagement_id,
            "ip_address",
            "192.0.2.10",
        )


def test_closed_engagements_and_archived_projects_are_read_only() -> None:
    project = create_project("Archive lifecycle")
    engagement = create_engagement(project.project_id, "Active campaign")
    report = ResearchReport(
        parser="nmap", engagement_id=engagement.engagement_id, services=[]
    )
    first_report_id = save_report(report)
    assert list_reports(engagement_id=engagement.engagement_id)[0]["id"] == first_report_id

    with pytest.raises(ValueError, match="Close or archive"):
        set_project_status(project.project_id, "archived")

    set_engagement_status(engagement.engagement_id, "closed")
    with pytest.raises(ValueError, match="non-active"):
        save_report(report)

    set_project_status(project.project_id, "archived")
    with pytest.raises(ValueError, match="cannot be reopened"):
        set_project_status(project.project_id, "active")



def test_scope_policy_versions_and_decisions_persist_immutably() -> None:
    project = create_project("Scope policy persistence")
    engagement = create_engagement(
        project.project_id, "Authorized assessment", execution_impact_profile="active"
    )
    now = datetime.now(UTC)
    policy = ScopePolicy(
        engagement_id=engagement.engagement_id,
        version=1,
        inclusions=(ScopeRule(kind="cidr", value="192.0.2.0/24"),),
        permitted_actions=(ScopeAction.ACTIVE_SCANNING,),
        valid_from=now - timedelta(minutes=5),
        valid_until=now + timedelta(minutes=30),
        authorization_reference="ROE-2026-002",
        authorizing_party="Assessment Owner",
        responsible_operator="APTT Operator",
        confirmed_at=now,
    )

    save_scope_policy(
        policy,
        created_by="operator@example.test",
        change_reason="Initial signed rules of engagement",
    )
    assert get_scope_policy(engagement.engagement_id) == policy

    request = ScopeRequest(
        engagement_id=engagement.engagement_id,
        target="192.0.2.10",
        action=ScopeAction.ACTIVE_SCANNING,
        requested_at=now,
        third_party=False,
    )
    decision = record_scope_decision(
        request,
        created_by="operator@example.test",
        task_id="task-0001",
    )
    assert decision.allowed is True
    decision_id = decision.decision_id
    records = list_scope_decisions(engagement.engagement_id, task_id="task-0001")
    assert len(records) == 1
    assert records[0]["decision"].decision_id == decision_id
    assert records[0]["request"] == request

    updated_policy = policy.model_copy(update={"version": 2})
    save_scope_policy(
        updated_policy,
        created_by="operator@example.test",
        change_reason="Added a separately authorized policy revision",
    )
    history = list_scope_policy_history(engagement.engagement_id)
    assert [item["version"] for item in history] == [1, 2]
    assert get_scope_policy(engagement.engagement_id) == updated_policy

    refreshed_decision = record_scope_decision(
        request,
        created_by="operator@example.test",
    )
    assert refreshed_decision.policy_version == 2


def test_scope_policy_history_rejects_mutation() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.storage import _connect

    project = create_project("Immutable scope history")
    engagement = create_engagement(project.project_id, "Assessment")
    now = datetime.now(UTC)
    policy = ScopePolicy(
        engagement_id=engagement.engagement_id,
        version=1,
        inclusions=(ScopeRule(kind="ip", value="192.0.2.10"),),
        permitted_actions=(ScopeAction.PASSIVE_COLLECTION,),
        valid_from=now - timedelta(minutes=1),
        valid_until=now + timedelta(minutes=10),
        authorization_reference="ROE-IMMUTABLE",
        authorizing_party="Owner",
        responsible_operator="Operator",
        confirmed_at=now,
    )
    save_scope_policy(
        policy,
        created_by="operator",
        change_reason="Initial policy",
    )

    with pytest.raises(DBAPIError):
        with _connect() as connection:
            connection.execute(
                "UPDATE scope_policies SET change_reason = ? "
                "WHERE engagement_id = ? AND version = ?",
                ("tampered", engagement.engagement_id, 1),
            )


def test_unscoped_engagement_records_scope_decision_without_policy() -> None:
    project = create_project("Unscoped engagement")
    engagement = create_engagement(
        project.project_id,
        "Unscoped assessment",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    request = ScopeRequest(
        engagement_id=engagement.engagement_id,
        target="198.51.100.55",
        action=ScopeAction.ACTIVE_SCANNING,
        third_party=None,
    )

    decision = record_scope_decision(request, created_by="operator")

    assert decision.allowed is True
    assert decision.scope_mode == "unscoped"
    assert decision.policy_version is None
    persisted = list_scope_decisions(engagement.engagement_id)
    assert len(persisted) == 1
    assert persisted[0]["decision"].scope_mode == "unscoped"


def test_scoped_engagement_without_policy_records_advisory_decision() -> None:
    project = create_project("Missing Scope policy")
    engagement = create_engagement(project.project_id, "Still scoped")
    request = ScopeRequest(
        engagement_id=engagement.engagement_id,
        target="198.51.100.55",
        action=ScopeAction.ACTIVE_SCANNING,
        third_party=False,
    )

    decision = record_scope_decision(request, created_by="operator")

    assert decision.allowed is False
    assert decision.scope_mode == "scoped"
    assert decision.policy_version is None
    assert "does not block operator-selected execution" in decision.reason
    persisted = list_scope_decisions(engagement.engagement_id)
    assert len(persisted) == 1
    assert persisted[0]["decision"].decision_id == decision.decision_id



def test_task_creation_persists_stage_attribution_and_replays_across_stage_changes() -> None:
    project = create_project("Stage-attributed Task")
    engagement = create_engagement(project.project_id, "Stage-attributed Task")
    set_engagement_active_stage(engagement.engagement_id, "external_reconnaissance")
    first = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.66",
        action=ScopeAction.ACTIVE_SCANNING,
        tool_id="nmap",
        idempotency_key="stage-attribution-idempotency",
        created_by="stage-hub-test",
    )
    assert first.input["aptt_stage"] == {"stage_id": "external_reconnaissance"}

    set_engagement_active_stage(engagement.engagement_id, "vulnerability_research")
    replay = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.66",
        action=ScopeAction.ACTIVE_SCANNING,
        tool_id="nmap",
        idempotency_key="stage-attribution-idempotency",
        created_by="stage-hub-test",
    )
    assert replay.task_id == first.task_id
    assert replay.input["aptt_stage"] == {"stage_id": "external_reconnaissance"}


def test_task_input_cannot_spoof_server_stage_attribution() -> None:
    project = create_project("Reserved stage metadata")
    engagement = create_engagement(project.project_id, "Reserved stage metadata")
    with pytest.raises(ValueError, match="reserved for server attribution"):
        create_task(
            engagement_id=engagement.engagement_id,
            task_type="network_discovery",
            target="198.51.100.67",
            action=ScopeAction.ACTIVE_SCANNING,
            tool_id="nmap",
            idempotency_key="spoof-stage-attribution",
            created_by="stage-hub-test",
            input_data={"aptt_stage": {"stage_id": "reporting"}},
        )


def test_task_creation_does_not_block_on_out_of_scope_advisory_decision() -> None:
    project = create_project("Advisory Scope task creation")
    engagement = create_engagement(project.project_id, "Operator-selected scan")
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="nmap_scan",
        target="198.51.100.55",
        action=ScopeAction.ACTIVE_SCANNING,
        tool_id="nmap",
        idempotency_key="advisory-scope-task",
        created_by="operator",
    )

    decisions = list_scope_decisions(
        engagement.engagement_id, task_id=task.task_id
    )
    assert len(decisions) == 1
    assert decisions[0]["decision"].allowed is False
    assert task.status.value == "awaiting_operator"


def test_scope_decision_does_not_turn_impact_profile_into_action_gate() -> None:
    project = create_project("Impact profile enforcement")
    engagement = create_engagement(project.project_id, "Passive-only assessment")
    now = datetime.now(UTC)
    policy = ScopePolicy(
        engagement_id=engagement.engagement_id,
        version=1,
        inclusions=(ScopeRule(kind="cidr", value="192.0.2.0/24"),),
        permitted_actions=(ScopeAction.ACTIVE_SCANNING,),
        valid_from=now - timedelta(minutes=5),
        valid_until=now + timedelta(minutes=30),
        authorization_reference="ROE-IMPACT-001",
        authorizing_party="Assessment Owner",
        responsible_operator="APTT Operator",
        confirmed_at=now,
    )
    save_scope_policy(
        policy,
        created_by="operator",
        change_reason="Test passive impact ceiling",
    )

    decision = record_scope_decision(
        ScopeRequest(
            engagement_id=engagement.engagement_id,
            target="192.0.2.15",
            action=ScopeAction.ACTIVE_SCANNING,
            requested_at=now,
            third_party=False,
        ),
        created_by="operator",
    )

    assert decision.allowed is True
    assert decision.action is ScopeAction.ACTIVE_SCANNING



def test_cwe_task_target_matches_explicit_finding_assets() -> None:
    from vre.storage import _cwe_task_target_matches_assets

    assets = [
        "host:192.0.2.10",
        "port:443/192.0.2.10",
        "location:https://192.0.2.10/api/private",
    ]
    assert _cwe_task_target_matches_assets(
        "https://192.0.2.10/api/private", assets
    )
    assert _cwe_task_target_matches_assets("192.0.2.0/24", assets)
    assert _cwe_task_target_matches_assets(
        "2001:db8::/32", ["host:2001:db8::10"]
    )
    assert _cwe_task_target_matches_assets(
        "2001:db8::10", ["host:2001:db8::10"]
    )
    assert not _cwe_task_target_matches_assets(
        "192.0.2.0/24", ["host:2001:db8::10"]
    )
    assert not _cwe_task_target_matches_assets(
        "https://192.0.2.99/api/private", assets
    )
    assert not _cwe_task_target_matches_assets(
        "https://192.0.2.10:8443/api/private", assets
    )
    assert not _cwe_task_target_matches_assets(
        "https://192.0.2.10/api/private", []
    )
    assert _cwe_task_target_matches_assets(
        "HTTPS://EXAMPLE.TEST/api", ["host:example.test"]
    )


def test_cwe_hypothesis_persists_evidence_and_independent_lifecycle() -> None:
    from vre.core.cwe_records import CweHypothesisRecord
    from vre.core.tasks import TaskAction
    from vre.storage import (
        create_cwe_hypothesis,
        create_task,
        get_engagement_cwe_hypotheses,
        list_cwe_hypothesis_events,
        save_task_artifact,
        transition_task_record,
        update_cwe_hypothesis,
    )

    project = create_project("CWE hypothesis workspace")
    engagement = create_engagement(
        project.project_id, "CWE mapping assessment", scope_mode="unscoped"
    )
    finding = Finding(
        source="burp", title="Potential authorization weakness",
        host="192.0.2.10", matched_at="https://192.0.2.10/api/private",
    )
    unrelated_finding = Finding(
        source="burp", title="Different endpoint observation",
        host="192.0.2.10", matched_at="https://192.0.2.10/api/other",
    )
    save_report(
        ResearchReport(
            parser="burp_xml", engagement_id=engagement.engagement_id,
            services=[], findings=[finding, unrelated_finding],
        )
    )
    finding_records = get_engagement_findings(engagement.engagement_id)
    finding_record = next(
        item for item in finding_records
        if item.finding.title == "Potential authorization weakness"
    )
    unrelated_finding_record = next(
        item for item in finding_records
        if item.finding.title == "Different endpoint observation"
    )
    hypothesis = create_cwe_hypothesis(
        CweHypothesisRecord(
            engagement_id=engagement.engagement_id,
            finding_id=finding_record.finding_id,
            cwe_id="CWE-862",
            cwe_name="Missing Authorization",
            mapping_source="manual",
            rationale="The scanner suggests a missing authorization check.",
            confidence="low",
            affected_assets=[
                "host:192.0.2.10",
                "location:https://192.0.2.10/api/private",
            ],
            missing_evidence=["Expected principal policy", "Observed server-side decision"],
            validation_guidance=["Compare authorized and denied principals"],
            created_by="test-analyst",
        )
    )

    assert hypothesis.status == "proposed"
    assert hypothesis.confidence == "low"
    with pytest.raises(ValueError):
        CweHypothesisRecord(
            engagement_id=engagement.engagement_id,
            finding_id=finding_record.finding_id,
            cwe_id="CWE-862",
            cwe_name="Missing Authorization",
            cwe_list_version="latest",
            mapping_source="manual",
            rationale="Invalid unversioned taxonomy metadata.",
            created_by="test-analyst",
        )
    assert get_engagement_cwe_hypotheses(engagement.engagement_id)[0].cwe_id == "CWE-862"

    with pytest.raises(ValueError, match="high confidence"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="medium",
            rationale="Not enough evidence to validate this weakness.",
            evidence_refs=["finding:" + finding_record.finding_id],
            missing_evidence=[], validation_guidance=[],
        )

    with pytest.raises(ValueError, match="task-artifact:<task_id>:<artifact_id>"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="A report provenance pointer is not validation evidence.",
            evidence_refs=["report:unverified/finding:unverified"],
            missing_evidence=[], validation_guidance=[],
        )

    with pytest.raises(ValueError, match="canonical Finding IDs"):
        create_task(
            engagement_id=engagement.engagement_id, task_type="evidence_capture",
            target="https://192.0.2.10/api/private",
            action=ScopeAction.PASSIVE_COLLECTION, tool_id="test-fixture",
            idempotency_key="malformed-finding-link",
            input_data={"finding_ids": ["not-a-canonical-id"]},
            created_by="test-analyst",
        )
    with pytest.raises(ValueError, match="same engagement"):
        create_task(
            engagement_id=engagement.engagement_id, task_type="evidence_capture",
            target="https://192.0.2.10/api/private",
            action=ScopeAction.PASSIVE_COLLECTION, tool_id="test-fixture",
            idempotency_key="unknown-finding-link",
            input_data={"finding_ids": ["f" * 24]},
            created_by="test-analyst",
        )

    other_project = create_project("Separate CWE evidence workspace")
    other_engagement = create_engagement(
        other_project.project_id, "Separate evidence assessment", scope_mode="unscoped"
    )
    other_task = create_task(
        engagement_id=other_engagement.engagement_id, task_type="evidence_capture",
        target="https://example.invalid", action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="test-fixture", idempotency_key="foreign-cwe-evidence",
        created_by="test-analyst",
    )
    foreign_artifact = save_task_artifact(
        other_task.task_id, name="foreign-evidence.txt", media_type="text/plain",
        content=b"foreign engagement evidence", actor="test-analyst",
    )
    with pytest.raises(ValueError, match="same engagement"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="Cross-engagement evidence must not validate this hypothesis.",
            evidence_refs=[
                f"task-artifact:{other_task.task_id}:{foreign_artifact['artifact_id']}"
            ],
            missing_evidence=[], validation_guidance=[],
        )

    unlinked_task = create_task(
        engagement_id=engagement.engagement_id, task_type="evidence_capture",
        target="https://192.0.2.10/api/private",
        action=ScopeAction.PASSIVE_COLLECTION, tool_id="test-fixture",
        idempotency_key="unlinked-cwe-evidence", created_by="test-analyst",
    )
    transition_task_record(
        unlinked_task.task_id, TaskAction.OPERATOR_START, actor="test-analyst"
    )
    transition_task_record(
        unlinked_task.task_id, TaskAction.DISPATCH, actor="test-worker"
    )
    unlinked_artifact = save_task_artifact(
        unlinked_task.task_id, name="unlinked.txt", media_type="text/plain",
        content=b"same-host but no Finding association", actor="test-analyst",
    )
    transition_task_record(
        unlinked_task.task_id, TaskAction.COMPLETE, actor="test-worker",
        result={"evidence_capture": "completed"},
    )
    with pytest.raises(ValueError, match="explicitly linked to this Finding"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="Matching host alone does not bind evidence to a Finding.",
            evidence_refs=[
                f"task-artifact:{unlinked_task.task_id}:"
                f"{unlinked_artifact['artifact_id']}"
            ],
            missing_evidence=[], validation_guidance=[],
        )

    wrong_finding_task = create_task(
        engagement_id=engagement.engagement_id, task_type="evidence_capture",
        target="https://192.0.2.10/api/private",
        action=ScopeAction.PASSIVE_COLLECTION, tool_id="test-fixture",
        idempotency_key="wrong-finding-cwe-evidence",
        input_data={"finding_ids": [unrelated_finding_record.finding_id]},
        created_by="test-analyst",
    )
    transition_task_record(
        wrong_finding_task.task_id, TaskAction.OPERATOR_START, actor="test-analyst"
    )
    transition_task_record(
        wrong_finding_task.task_id, TaskAction.DISPATCH, actor="test-worker"
    )
    wrong_finding_artifact = save_task_artifact(
        wrong_finding_task.task_id, name="other-finding.txt", media_type="text/plain",
        content=b"same host but different Finding association", actor="test-analyst",
    )
    transition_task_record(
        wrong_finding_task.task_id, TaskAction.COMPLETE, actor="test-worker",
        result={"evidence_capture": "completed"},
    )
    with pytest.raises(ValueError, match="explicitly linked to this Finding"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="Evidence for another Finding cannot validate this hypothesis.",
            evidence_refs=[
                f"task-artifact:{wrong_finding_task.task_id}:"
                f"{wrong_finding_artifact['artifact_id']}"
            ],
            missing_evidence=[], validation_guidance=[],
        )

    wrong_asset_task = create_task(
        engagement_id=engagement.engagement_id, task_type="evidence_capture",
        target="https://192.0.2.99/api/private",
        action=ScopeAction.PASSIVE_COLLECTION, tool_id="test-fixture",
        idempotency_key="wrong-asset-cwe-evidence",
        input_data={"finding_ids": [finding_record.finding_id]},
        created_by="test-analyst",
    )
    transition_task_record(
        wrong_asset_task.task_id, TaskAction.OPERATOR_START, actor="test-analyst"
    )
    transition_task_record(
        wrong_asset_task.task_id, TaskAction.DISPATCH, actor="test-worker"
    )
    wrong_asset_artifact = save_task_artifact(
        wrong_asset_task.task_id, name="other-host.txt", media_type="text/plain",
        content=b"evidence from a different host", actor="test-analyst",
    )
    transition_task_record(
        wrong_asset_task.task_id, TaskAction.COMPLETE, actor="test-worker",
        result={"evidence_capture": "completed"},
    )
    with pytest.raises(ValueError, match="does not match the Finding"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="A successful task against another host cannot validate this finding.",
            evidence_refs=[
                f"task-artifact:{wrong_asset_task.task_id}:"
                f"{wrong_asset_artifact['artifact_id']}"
            ],
            affected_assets=["host:192.0.2.99"],
            missing_evidence=[], validation_guidance=[],
        )

    task = create_task(
        engagement_id=engagement.engagement_id, task_type="evidence_capture",
        target="https://192.0.2.10/api/private", action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="test-fixture", idempotency_key="local-cwe-evidence",
        input_data={
            "finding_ids": [
                unrelated_finding_record.finding_id, finding_record.finding_id
            ]
        },
        created_by="test-analyst",
    )
    assert task.input["finding_ids"] == sorted(
        [finding_record.finding_id, unrelated_finding_record.finding_id]
    )
    with pytest.raises(ValueError, match="different parameters"):
        create_task(
            engagement_id=engagement.engagement_id, task_type="evidence_capture",
            target="https://192.0.2.10/api/private",
            action=ScopeAction.PASSIVE_COLLECTION, tool_id="test-fixture",
            idempotency_key="local-cwe-evidence",
            input_data={"finding_ids": [unrelated_finding_record.finding_id]},
            created_by="test-analyst",
        )
    artifact = save_task_artifact(
        task.task_id, name="controlled-auth-comparison.txt", media_type="text/plain",
        content=b"principal A denied; principal B allowed", actor="test-analyst",
    )
    evidence_ref = f"task-artifact:{task.task_id}:{artifact['artifact_id']}"
    with pytest.raises(ValueError, match="succeeded Task"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="An artifact from a task that has not completed is not validation evidence.",
            evidence_refs=[evidence_ref],
            missing_evidence=[], validation_guidance=[],
        )
    transition_task_record(task.task_id, TaskAction.OPERATOR_START, actor="test-analyst")
    transition_task_record(task.task_id, TaskAction.DISPATCH, actor="test-worker")
    attempt_one_artifact = save_task_artifact(
        task.task_id,
        name="controlled-auth-attempt-1.txt",
        media_type="text/plain",
        content=b"partial first attempt",
        actor="test-worker",
    )
    transition_task_record(
        task.task_id, TaskAction.FAIL, actor="test-worker",
        error="first evidence attempt failed",
    )
    transition_task_record(
        task.task_id, TaskAction.RETRY, actor="test-analyst",
        retry_acknowledged=True, retry_reason="Operator reviewed the failed attempt.",
    )
    transition_task_record(task.task_id, TaskAction.DISPATCH, actor="test-worker")
    current_artifact = save_task_artifact(
        task.task_id,
        name="controlled-auth-attempt-2.txt",
        media_type="text/plain",
        content=b"principal A denied; principal B allowed",
        actor="test-worker",
    )
    transition_task_record(
        task.task_id, TaskAction.COMPLETE, actor="test-worker",
        result={"evidence_capture": "completed"},
    )
    for stale_artifact in (artifact, attempt_one_artifact):
        stale_ref = (
            f"task-artifact:{task.task_id}:{stale_artifact['artifact_id']}"
        )
        with pytest.raises(ValueError, match="successful current attempt"):
            update_cwe_hypothesis(
                engagement.engagement_id, hypothesis.hypothesis_id,
                status="validated", confidence="high",
                rationale="An artifact from an earlier Task attempt is stale.",
                evidence_refs=[stale_ref],
                missing_evidence=[], validation_guidance=[],
            )
    evidence_ref = f"task-artifact:{task.task_id}:{current_artifact['artifact_id']}"

    failed_task = create_task(
        engagement_id=engagement.engagement_id, task_type="evidence_capture",
        target="https://192.0.2.10/api/private", action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="test-fixture", idempotency_key="failed-cwe-evidence",
        input_data={"finding_ids": [finding_record.finding_id]},
        created_by="test-analyst",
    )
    failed_artifact = save_task_artifact(
        failed_task.task_id, name="failed-evidence.txt", media_type="text/plain",
        content=b"capture did not complete", actor="test-analyst",
    )
    transition_task_record(
        failed_task.task_id, TaskAction.OPERATOR_START, actor="test-analyst"
    )
    transition_task_record(
        failed_task.task_id, TaskAction.DISPATCH, actor="test-worker"
    )
    transition_task_record(
        failed_task.task_id, TaskAction.FAIL, actor="test-worker",
        error="controlled test failure",
    )
    with pytest.raises(ValueError, match="succeeded Task"):
        update_cwe_hypothesis(
            engagement.engagement_id, hypothesis.hypothesis_id,
            status="validated", confidence="high",
            rationale="An artifact from a failed task cannot validate the hypothesis.",
            evidence_refs=[
                f"task-artifact:{failed_task.task_id}:{failed_artifact['artifact_id']}"
            ],
            missing_evidence=[], validation_guidance=[],
        )

    validated = update_cwe_hypothesis(
        engagement.engagement_id, hypothesis.hypothesis_id,
        status="validated", confidence="high",
        rationale="Controlled principal comparison confirms the missing authorization check.",
        evidence_refs=[evidence_ref],
        missing_evidence=[], validation_guidance=[],
        actor="test-analyst", note="Validated using controlled principals",
    )
    assert validated.status == "validated"
    assert validated.evidence_refs == [evidence_ref]
    assert get_engagement_findings(engagement.engagement_id)[0].status == "new"
    events = list_cwe_hypothesis_events(engagement.engagement_id, hypothesis.hypothesis_id)
    assert [event.to_status for event in events] == ["proposed", "validated"]


def test_report_import_materializes_deduplicated_cwe_hypotheses() -> None:
    from vre.storage import get_engagement_cwe_hypotheses

    project = create_project("Automatic CWE materialization")
    engagement = create_engagement(project.project_id, "Scanner CWE assessment")
    findings = [
        Finding(
            source="nuclei_json",
            finding_id="xss-template-001",
            title="Reflected XSS candidate",
            description="Potential cross-site scripting in the search parameter.",
            host="192.0.2.81",
            port=443,
            matched_at="https://192.0.2.81/search?q=test",
            cwe_ids=["CWE-79"],
            raw={
                "cwe_list_version": "4.21",
                "package": "django",
                "installed_version": "5.1.4",
                "ecosystem": "python",
                "purl": "pkg:pypi/django@5.1.4",
            },
        ),
        Finding(
            source="burp_xml",
            finding_id="auth-check-001",
            title="Authorization check is missing",
            host="192.0.2.82",
            port=8443,
            matched_at="https://192.0.2.82/api/private",
        ),
    ]

    first_report_id = save_report(
        ResearchReport(
            parser="mixed_scanner",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=findings,
        )
    )
    hypotheses = get_engagement_cwe_hypotheses(engagement.engagement_id)
    assert {(item.cwe_id, item.mapping_source) for item in hypotheses} == {
        ("CWE-79", "scanner"),
        ("CWE-862", "deterministic"),
    }
    assert all(item.status == "proposed" for item in hypotheses)
    assert all(item.confidence == "low" for item in hypotheses)
    assert {
        item.cwe_id: item.cwe_list_version for item in hypotheses
    } == {"CWE-79": "4.21", "CWE-862": "5.0"}
    assert all(
        item.evidence_refs == [
            f"report:{first_report_id}/finding:{item.finding_id}"
        ]
        for item in hypotheses
    )
    assert all("not proof" in item.rationale for item in hypotheses)
    xss_hypothesis = next(item for item in hypotheses if item.cwe_id == "CWE-79")
    assert len(xss_hypothesis.component_context) == 1
    component = xss_hypothesis.component_context[0]
    assert (component.name, component.version, component.ecosystem) == (
        "django", "5.1.4", "python"
    )
    assert component.package_url == "pkg:pypi/django@5.1.4"

    save_report(
        ResearchReport(
            parser="mixed_scanner",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=findings,
        )
    )
    repeated = get_engagement_cwe_hypotheses(engagement.engagement_id)
    assert len(repeated) == 2
    assert {item.finding_id for item in repeated} == {
        item.finding_id for item in hypotheses
    }
    assert all(item.status == "new" for item in get_engagement_findings(
        engagement.engagement_id
    ))



def test_cve_and_cwe_intelligence_remain_independent_and_interoperable() -> None:
    from vre.storage import get_engagement_cwe_hypotheses

    project = create_project("Dual-track vulnerability intelligence")
    engagement = create_engagement(project.project_id, "CVE and CWE separation")
    findings = [
        Finding(
            source="manual_import",
            finding_id="cve-only-001",
            title="Observed product vulnerability",
            description="A vendor advisory identifies a product vulnerability.",
            host="192.0.2.91",
            port=443,
            cve_ids=["CVE-2024-11111"],
        ),
        Finding(
            source="manual_import",
            finding_id="cwe-only-001",
            title="Cross-site scripting weakness",
            description="A controlled input is reflected in an HTML response.",
            host="192.0.2.92",
            port=443,
            cwe_ids=["CWE-79"],
        ),
        Finding(
            source="manual_import",
            finding_id="cve-and-cwe-001",
            title="SQL injection in a product endpoint",
            description="Scanner evidence identifies SQL injection.",
            host="192.0.2.93",
            port=8443,
            cve_ids=["CVE-2024-22222"],
            cwe_ids=["CWE-89"],
        ),
    ]
    save_report(
        ResearchReport(
            parser="manual",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=findings,
        )
    )

    persisted = get_engagement_findings(engagement.engagement_id)
    by_source_id = {item.finding.finding_id: item.finding for item in persisted}
    assert by_source_id["cve-only-001"].cve_ids == ["CVE-2024-11111"]
    assert by_source_id["cve-only-001"].cwe_ids == []
    assert by_source_id["cwe-only-001"].cve_ids == []
    assert by_source_id["cwe-only-001"].cwe_ids == ["CWE-79"]
    assert by_source_id["cve-and-cwe-001"].cve_ids == ["CVE-2024-22222"]
    assert by_source_id["cve-and-cwe-001"].cwe_ids == ["CWE-89"]

    hypotheses = get_engagement_cwe_hypotheses(engagement.engagement_id)
    assert {(item.finding_id, item.cwe_id) for item in hypotheses} == {
        (item.finding_id, "CWE-79")
        for item in persisted if item.finding.finding_id == "cwe-only-001"
    } | {
        (item.finding_id, "CWE-89")
        for item in persisted if item.finding.finding_id == "cve-and-cwe-001"
    }
    assert all(item.status == "proposed" for item in hypotheses)


def test_sbom_declared_dependencies_persist_as_asset_relationships() -> None:
    project = create_project("SBOM dependency graph")
    engagement = create_engagement(project.project_id, "Dependency graph assessment")
    application = ComponentFingerprint(
        bom_ref="app-root",
        name="payments-api",
        version="2.4.0",
        source_format="cyclonedx",
        dependencies=["pkg-requests", "missing-ref"],
    )
    requests = ComponentFingerprint(
        bom_ref="pkg-requests",
        name="requests",
        version="2.31.0",
        purl="pkg:pypi/requests@2.31.0",
        source_format="cyclonedx",
        dependencies=["pkg-urllib3"],
    )
    urllib3 = ComponentFingerprint(
        bom_ref="pkg-urllib3",
        name="urllib3",
        version="2.2.0",
        purl="pkg:pypi/urllib3@2.2.0",
        source_format="cyclonedx",
    )

    report_id = save_report(
        ResearchReport(
            parser="cyclonedx_json",
            engagement_id=engagement.engagement_id,
            services=[],
            components=[application, requests, urllib3],
        )
    )

    assets = [
        item["asset"] for item in list_assets(engagement.engagement_id)
        if item["asset"].asset_type == "software_component"
    ]
    by_name = {asset.display_name: asset for asset in assets}
    relationships = list_asset_relationships(engagement.engagement_id)

    assert len(relationships) == 2
    edges = {
        (edge.source_asset_id, edge.target_asset_id): edge
        for edge in relationships
    }
    app_to_requests = edges[(by_name["payments-api"].asset_id, by_name["requests"].asset_id)]
    requests_to_urllib3 = edges[(by_name["requests"].asset_id, by_name["urllib3"].asset_id)]
    assert app_to_requests.relationship_type == "depends_on"
    assert requests_to_urllib3.relationship_type == "depends_on"
    assert app_to_requests.source_ref == f"report:{report_id}"
    assert app_to_requests.evidence == {
        "sbom_format": "cyclonedx",
        "source_component_ref": "app-root",
        "target_component_ref": "pkg-requests",
        "relationship_semantics": "declared_dependency",
        "inference": False,
    }
    assert all(edge.confidence == "medium" for edge in relationships)
    assert all(edge.relationship_type != "contains_component" for edge in relationships)


def test_spdx_declared_dependencies_persist_as_asset_relationships() -> None:
    project = create_project("SPDX dependency graph")
    engagement = create_engagement(project.project_id, "SPDX dependency assessment")
    library = ComponentFingerprint(
        spdx_id="SPDXRef-library",
        name="libalpha",
        version="1.0",
        source_format="spdx",
        dependencies=["SPDXRef-runtime"],
    )
    runtime = ComponentFingerprint(
        spdx_id="SPDXRef-runtime",
        name="runtime",
        version="2.0",
        source_format="spdx",
    )

    save_report(
        ResearchReport(
            parser="spdx_json",
            engagement_id=engagement.engagement_id,
            services=[],
            components=[library, runtime],
        )
    )

    assets = [
        item["asset"] for item in list_assets(engagement.engagement_id)
        if item["asset"].asset_type == "software_component"
    ]
    by_name = {asset.display_name: asset for asset in assets}
    relationships = list_asset_relationships(engagement.engagement_id)

    assert len(relationships) == 1
    edge = relationships[0]
    assert edge.source_asset_id == by_name["libalpha"].asset_id
    assert edge.target_asset_id == by_name["runtime"].asset_id
    assert edge.relationship_type == "depends_on"
    assert edge.evidence["sbom_format"] == "spdx"
    assert edge.evidence["source_component_ref"] == "SPDXRef-library"
    assert edge.evidence["target_component_ref"] == "SPDXRef-runtime"


def test_sbom_components_and_advisories_persist_as_engagement_assets() -> None:
    project = create_project("SBOM component inventory")
    engagement = create_engagement(project.project_id, "Dependency assessment")
    component = ComponentFingerprint(
        name="requests",
        version="2.31.0",
        purl="pkg:pypi/requests",
        ecosystem="PyPI",
        supplier="Python Software Foundation",
        hashes={"SHA-256": "a" * 64},
        dependencies=["pkg:pypi/urllib3"],
        source_format="cyclonedx",
    )
    advisory = ComponentAdvisory(
        advisory_id="GHSA-test-1234",
        aliases=["CVE-2099-12345"],
        summary="Test advisory",
        queried_version="2.31.0",
        references=["https://osv.dev/vulnerability/GHSA-test-1234"],
    )
    report = ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        services=[],
        components=[component],
        component_research=[
            ComponentResearch(
                component=component,
                advisories=[advisory],
                osv_lookup_status="completed",
            )
        ],
    )

    first_report_id = save_report(report)
    assets = list_assets(engagement.engagement_id)
    component_assets = [
        item for item in assets if item["asset"].asset_type == "software_component"
    ]
    assert len(component_assets) == 1
    asset_id = component_assets[0]["asset"].asset_id
    assert component_assets[0]["asset"].canonical_value == (
        "pkg:pypi/requests|sbom-version=2.31.0"
    )
    observations = list_asset_observations(asset_id, engagement.engagement_id)
    assert len(observations) == 1
    assert observations[0].source == "cyclonedx_json"
    assert observations[0].source_ref == f"report:{first_report_id}"
    assert observations[0].details["component"]["version"] == "2.31.0"
    persisted_research = observations[0].details["component_research"]
    assert persisted_research[0]["osv_lookup_status"] == "completed"
    assert persisted_research[0]["advisories"][0]["advisory_id"] == (
        "GHSA-test-1234"
    )
    assert persisted_research[0]["advisories"][0]["aliases"] == [
        "CVE-2099-12345"
    ]

    second_report_id = save_report(report.model_copy(deep=True))
    refreshed = list_assets(engagement.engagement_id)
    same_asset = [
        item for item in refreshed if item["asset"].asset_id == asset_id
    ][0]
    assert same_asset["observation_count"] == 2
    assert len(list_asset_observations(asset_id, engagement.engagement_id)) == 2
    assert second_report_id > first_report_id

    upgraded = component.model_copy(update={"version": "2.32.0"})
    save_report(
        ResearchReport(
            parser="cyclonedx_json",
            engagement_id=engagement.engagement_id,
            services=[],
            components=[upgraded],
        )
    )
    component_assets = [
        item for item in list_assets(engagement.engagement_id)
        if item["asset"].asset_type == "software_component"
    ]
    assert len(component_assets) == 2
    assert {item["asset"].canonical_value for item in component_assets} == {
        "pkg:pypi/requests|sbom-version=2.31.0",
        "pkg:pypi/requests|sbom-version=2.32.0",
    }


def test_sbom_component_assets_are_engagement_isolated() -> None:
    project = create_project("SBOM isolation")
    first = create_engagement(project.project_id, "First SBOM")
    second = create_engagement(project.project_id, "Second SBOM")
    component = ComponentFingerprint(
        name="django",
        version="5.1.0",
        purl="pkg:pypi/django@5.1.0",
        ecosystem="PyPI",
        source_format="spdx",
    )
    save_report(
        ResearchReport(
            parser="spdx_json",
            engagement_id=first.engagement_id,
            services=[],
            components=[component],
        )
    )
    assert len([
        item for item in list_assets(first.engagement_id)
        if item["asset"].asset_type == "software_component"
    ]) == 1
    assert not [
        item for item in list_assets(second.engagement_id)
        if item["asset"].asset_type == "software_component"
    ]


def test_sbom_component_identity_keeps_ecosystems_separate() -> None:
    project = create_project("SBOM ecosystem identity")
    engagement = create_engagement(project.project_id, "Mixed ecosystem inventory")
    python_package = ComponentFingerprint(
        name="common-lib",
        version="1.0",
        ecosystem="PyPI",
        source_format="cyclonedx",
    )
    npm_package = ComponentFingerprint(
        name="common-lib",
        version="1.0",
        ecosystem="npm",
        source_format="cyclonedx",
    )
    save_report(
        ResearchReport(
            parser="cyclonedx_json",
            engagement_id=engagement.engagement_id,
            services=[],
            components=[python_package, npm_package],
        )
    )
    identities = {
        item["asset"].canonical_value
        for item in list_assets(engagement.engagement_id)
        if item["asset"].asset_type == "software_component"
    }
    assert identities == {
        "sbom:PyPI:common-lib@1.0",
        "sbom:npm:common-lib@1.0",
    }


def test_sbom_component_identity_is_bounded_for_long_purls() -> None:
    project = create_project("Bounded SBOM identity")
    engagement = create_engagement(project.project_id, "Long PURL inventory")
    component = ComponentFingerprint(
        name="large-package",
        version="1.0",
        purl="pkg:generic/" + "x" * 3000,
        ecosystem="generic",
        source_format="spdx",
    )
    save_report(
        ResearchReport(
            parser="spdx_json",
            engagement_id=engagement.engagement_id,
            services=[],
            components=[component],
        )
    )
    assets = [
        item for item in list_assets(engagement.engagement_id)
        if item["asset"].asset_type == "software_component"
    ]
    assert len(assets) == 1
    assert len(assets[0]["asset"].canonical_value) <= 2048
    assert assets[0]["asset"].canonical_value.startswith("sbom:sha256:")


def test_asset_relationships_require_same_engagement_and_preserve_evidence() -> None:
    project = create_project("Runtime component attribution")
    engagement = create_engagement(project.project_id, "Container assessment")
    other_engagement = create_engagement(project.project_id, "Separate campaign")
    container, _ = add_asset_observation(
        engagement.engagement_id, "device", "container:sha256:abc123",
        source="container-inventory", source_ref="artifact:container-scan:1",
        confidence="high", details={"image_digest": "sha256:abc123"},
    )
    component, _ = add_asset_observation(
        engagement.engagement_id, "software_component", "pkg:pypi/django@5.1.4",
        source="cyclonedx_json", source_ref="report:77",
        confidence="high", details={"purl": "pkg:pypi/django@5.1.4"},
    )
    other_asset, _ = add_asset_observation(
        other_engagement.engagement_id, "software_component",
        "pkg:pypi/requests@2.32.0",
        source="cyclonedx_json", source_ref="report:88",
    )

    relationship = add_asset_relationship(
        engagement.engagement_id,
        container.asset_id,
        component.asset_id,
        "contains_component",
        source="container-sbom-correlation",
        source_ref="artifact:container-scan:1",
        confidence="high",
        evidence={
            "container_image_digest": "sha256:abc123",
            "sbom_component_purl": "pkg:pypi/django@5.1.4",
            "correlation_method": "image-digest-bound-sbom",
        },
    )
    assert relationship.source_asset_id == container.asset_id
    assert relationship.target_asset_id == component.asset_id
    assert relationship.confidence == "high"
    assert relationship.evidence["correlation_method"] == "image-digest-bound-sbom"
    assert list_asset_relationships(engagement.engagement_id) == [relationship]
    assert list_asset_relationships(engagement.engagement_id, asset_id=component.asset_id) == [
        relationship
    ]
    assert list_asset_relationships(other_engagement.engagement_id) == []

    with pytest.raises(ValueError, match="linked to this engagement"):
        add_asset_relationship(
            engagement.engagement_id,
            container.asset_id,
            other_asset.asset_id,
            "contains_component",
            source="test",
            source_ref="artifact:test:1",
        )


def test_asset_relationship_rejects_self_links_and_unknown_types() -> None:
    project = create_project("Relationship validation")
    engagement = create_engagement(project.project_id, "Validation")
    asset, _ = add_asset_observation(
        engagement.engagement_id, "hostname", "app.example.test",
        source="manual", source_ref="note:1",
    )
    with pytest.raises(ValueError, match="distinct assets"):
        add_asset_relationship(
            engagement.engagement_id, asset.asset_id, asset.asset_id,
            "hosts_service", source="manual", source_ref="note:2",
        )
    other, _ = add_asset_observation(
        engagement.engagement_id, "hostname", "api.example.test",
        source="manual", source_ref="note:3",
    )
    with pytest.raises(ValueError, match="Unsupported asset relationship type"):
        add_asset_relationship(
            engagement.engagement_id, asset.asset_id, other.asset_id,
            "remediates", source="manual", source_ref="note:4",
        )



def test_sbom_raw_artifact_is_content_addressed_and_retrievable() -> None:
    import hashlib

    project = create_project("SBOM raw artifact")
    engagement = create_engagement(project.project_id, "SBOM provenance")
    source = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:raw-artifact",
        "metadata": {"component": {"type": "application", "bom-ref": "app", "name": "demo"}},
        "components": [],
    })
    parsed = parse_scan(ScanInput(raw_text=source, format="cyclonedx_json"))
    report = ResearchReport(
        parser=parsed.parser,
        engagement_id=engagement.engagement_id,
        source_name="demo.cdx.json",
        source_sha256=parsed.source_sha256,
        source_content=parsed.source_content,
        services=[],
        components=parsed.components,
        sbom_document=parsed.sbom_document,
    )
    first_id = save_report(report)
    stored = get_sbom_document(first_id)
    assert stored is not None
    assert stored["content"] == source.encode("utf-8")
    assert stored["sha256"] == hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert stored["media_type"] == "application/vnd.cyclonedx+json"
    assert stored["document"]["serial_number"] == "urn:uuid:raw-artifact"
    second_id = save_report(report.model_copy(deep=True))
    second = get_sbom_document(second_id)
    assert second is not None
    assert second["sha256"] == stored["sha256"]


def test_sbom_artifact_rejects_mismatched_source_hash() -> None:
    from vre.core.models import SBOMDocumentMetadata

    project = create_project("SBOM hash mismatch")
    engagement = create_engagement(project.project_id, "Reject altered source")
    report = ResearchReport(
        parser="cyclonedx_json",
        engagement_id=engagement.engagement_id,
        source_sha256="0" * 64,
        source_content='{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}',
        services=[],
        sbom_document=SBOMDocumentMetadata(format="cyclonedx"),
    )
    with pytest.raises(ValueError, match="does not match the report SHA-256"):
        save_report(report)


def test_kubernetes_inventory_persists_cluster_graph_and_exact_runtime_image_links() -> None:
    from vre.input.kubernetes import parse_kubernetes_inventory_json
    from vre.storage import (
        add_asset_observation,
        create_engagement,
        create_project,
        import_kubernetes_inventory,
        list_asset_relationships,
    )

    project = create_project("Kubernetes inventory")
    engagement = create_engagement(project.project_id, "Cluster assessment")
    image_digest = "registry.example.test/payments@sha256:" + "a" * 64
    image_asset, _ = add_asset_observation(
        engagement.engagement_id,
        "oci_image",
        "oci:" + image_digest,
        source="oci_inventory",
        source_ref="test:oci-image",
        confidence="high",
    )
    del image_asset
    objects = [
        {"apiVersion": "v1", "kind": "Node", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000001", "name": "worker-1"
        }, "status": {"nodeInfo": {"kubeletVersion": "v1.31.0"}}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000002", "name": "payments"
        }},
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000003", "name": "api",
            "namespace": "payments"
        }, "spec": {
            "selector": {"matchLabels": {"app": "payments"}},
            "template": {"spec": {"containers": [
                {"name": "api", "image": "payments:latest"}
            ]}},
        }},
        {"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000004", "name": "api-123",
            "namespace": "payments", "ownerReferences": [{
                "apiVersion": "apps/v1", "kind": "Deployment", "name": "api",
                "uid": "00000000-0000-0000-0000-000000000003", "controller": True
            }]
        }},
        {"apiVersion": "v1", "kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000005", "name": "api-123-abc",
            "namespace": "payments", "labels": {"app": "payments"},
            "ownerReferences": [{
                "apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "api-123",
                "uid": "00000000-0000-0000-0000-000000000004", "controller": True
            }]
        }, "spec": {"nodeName": "worker-1", "containers": [{
            "name": "api", "image": "payments:latest",
            "env": [{"name": "TOKEN", "value": "must-not-be-retained"}]
        }]}, "status": {"containerStatuses": [{
            "name": "api", "imageID": "docker-pullable://" + image_digest,
            "ready": True, "restartCount": 0
        }]}},
        {"apiVersion": "v1", "kind": "Service", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000006", "name": "api",
            "namespace": "payments"
        }, "spec": {"selector": {"app": "payments"}, "ports": [{"port": 443}]}},
        {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000007", "name": "api-abc",
            "namespace": "payments", "labels": {"kubernetes.io/service-name": "api"}
        }, "endpoints": [{"targetRef": {
            "apiVersion": "v1", "kind": "Pod", "name": "api-123-abc",
            "uid": "00000000-0000-0000-0000-000000000005"
        }}]},
        {"apiVersion": "v1", "kind": "Secret", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000008", "name": "ignored",
            "namespace": "payments"
        }, "data": {"password": "do-not-store"}},
    ]
    raw = json.dumps({"apiVersion": "v1", "kind": "List", "items": objects})
    inventory = parse_kubernetes_inventory_json(
        raw, cluster_id="prod-eu-1", cluster_name="Production EU"
    )
    result = import_kubernetes_inventory(
        engagement.engagement_id, inventory, source_name="kubectl.json"
    )
    assert result["cluster_id"] == "prod-eu-1"
    assert result["object_count"] == 7
    relationships = list_asset_relationships(engagement.engagement_id)
    kinds = {item.relationship_type for item in relationships}
    assert {
        "contains_node", "contains_namespace", "contains_resource", "owns_workload",
        "manages_pod", "schedules_pod", "selects_pod", "routes_to_pod", "runs_image",
    } <= kinds
    runtime_link = next(item for item in relationships if item.relationship_type == "runs_image")
    assert runtime_link.evidence["match_method"] == "exact_manifest_digest_reference"
    assert runtime_link.evidence["inference"] is False
    assert "must-not-be-retained" not in json.dumps(inventory.model_dump(mode="json"))
    assert any("Unsupported Kubernetes object kind" in warning for warning in inventory.warnings)


def test_kubernetes_inventory_requires_explicit_cluster_and_valid_uids() -> None:
    from vre.core.exceptions import ScanParseError
    from vre.input.kubernetes import parse_kubernetes_inventory_json

    valid = json.dumps({"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "uid": "00000000-0000-0000-0000-000000000001", "name": "default"
    }})
    with pytest.raises(ScanParseError, match="cluster_id"):
        parse_kubernetes_inventory_json(valid, cluster_id="")
    invalid_uid = json.dumps({"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "uid": "not-a-uuid", "name": "default"
    }})
    with pytest.raises(ScanParseError, match="valid metadata.uid"):
        parse_kubernetes_inventory_json(invalid_uid, cluster_id="cluster-a")




def test_kubernetes_rbac_inventory_persists_role_bindings_and_pod_identity_edges() -> None:
    from vre.input.kubernetes import parse_kubernetes_inventory_json
    from vre.storage import (
        create_engagement,
        create_project,
        import_kubernetes_inventory,
        list_asset_relationships,
    )

    project = create_project("Kubernetes RBAC")
    engagement = create_engagement(project.project_id, "RBAC assessment")
    objects = [
        {"kind": "Role", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000051",
            "name": "secret-reader", "namespace": "payments",
        }, "rules": [{
            "apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"],
        }]},
        {"kind": "RoleBinding", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000052",
            "name": "secret-reader-binding", "namespace": "payments",
        }, "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
            "name": "secret-reader",
        }, "subjects": [
            {"kind": "ServiceAccount", "name": "payments-api", "namespace": "payments"},
            {"kind": "User", "name": "operator@example.test"},
        ]},
        {"kind": "ServiceAccount", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000053",
            "name": "payments-api", "namespace": "payments",
        }, "automountServiceAccountToken": True},
        {"kind": "Pod", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000054",
            "name": "payments-api-0", "namespace": "payments",
        }, "spec": {
            "serviceAccountName": "payments-api",
            "containers": [{"name": "api", "image": "payments:latest"}],
        }},
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="rbac-test-cluster"
    )
    result = import_kubernetes_inventory(engagement.engagement_id, inventory)
    assert result["object_count"] == 4
    relationships = list_asset_relationships(engagement.engagement_id)
    kinds = {item.relationship_type for item in relationships}
    assert {"grants_role", "binds_subject", "uses_service_account"} <= kinds
    grant = next(item for item in relationships if item.relationship_type == "grants_role")
    assert grant.evidence["role_ref"]["name"] == "secret-reader"
    assert grant.evidence["inference"] is False
    principal_edge = next(
        item for item in relationships
        if item.relationship_type == "binds_subject"
        and item.evidence["subject"]["kind"] == "User"
    )
    assert principal_edge.evidence["subject"]["name"] == "operator@example.test"


def test_kubernetes_assessment_history_is_immutable_and_engagement_scoped() -> None:
    from datetime import UTC, datetime, timedelta

    from vre.storage import (
        create_engagement,
        create_project,
        get_kubernetes_assessment_analysis,
        list_kubernetes_assessment_analyses,
        save_kubernetes_assessment_analysis,
    )

    project = create_project("Kubernetes assessment history")
    engagement = create_engagement(project.project_id, "History retention")
    start = datetime(2026, 12, 6, 5, tzinfo=UTC)
    analysis = {
        "analysis_type": "kubernetes_inventory_rbac_temporal",
        "cluster_id": "history-cluster",
        "findings_created": False,
        "attack_graph_edges_created": False,
        "confirmation_status": "not_confirmed",
        "marker": "original-snapshot",
    }
    digest_a = "a" * 64
    digest_b = "b" * 64
    digest_c = "c" * 64
    saved = save_kubernetes_assessment_analysis(
        engagement.engagement_id,
        cluster_id="history-cluster",
        previous_source_sha256=digest_a,
        current_source_sha256=digest_b,
        audit_source_sha256=digest_c,
        previous_source_size_bytes=100,
        current_source_size_bytes=120,
        audit_source_size_bytes=80,
        previous_captured_at=start,
        current_captured_at=start + timedelta(hours=1),
        analyzer_version="1.0",
        analysis=analysis,
        created_by="analyst",
    )

    listed = list_kubernetes_assessment_analyses(engagement.engagement_id)
    assert len(listed) == 1
    assert listed[0]["analysis_id"] == saved["analysis_id"]
    assert "analysis" not in listed[0]
    assert listed[0]["previous_source_sha256"] == digest_a

    loaded = get_kubernetes_assessment_analysis(
        engagement.engagement_id, saved["analysis_id"]
    )
    assert loaded is not None
    assert loaded["analysis"] == analysis
    assert loaded["analysis_sha256"] == saved["analysis_sha256"]
    assert loaded["created_by"] == "analyst"
    assert get_kubernetes_assessment_analysis(
        str(uuid4()), saved["analysis_id"]
    ) is None




def test_project_and_engagement_metadata_updates_preserve_assessment_state() -> None:
    project = create_project("Original project", "Original description")
    engagement = create_engagement(
        project.project_id,
        "Original campaign",
        "Original objective",
        assessment_profile="gray_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        execution_impact_profile="low_impact",
        scope={"include": ["192.0.2.10"]},
    )

    updated_project = update_project(
        project.project_id,
        "  Updated project  ",
        "  Updated description  ",
    )
    persisted_project = get_project(project.project_id)
    assert persisted_project is not None
    assert updated_project.name == persisted_project.name == "Updated project"
    assert updated_project.description == "Updated description"
    assert updated_project.status == project.status
    assert updated_project.created_at == project.created_at
    assert updated_project.updated_at > project.updated_at

    updated_engagement = update_engagement(
        engagement.engagement_id,
        "  Updated campaign  ",
        "  Updated objective  ",
        assessment_profile="hybrid",
        operating_mode="automated",
        scope_mode="scoped",
        execution_impact_profile="active",
    )
    persisted_engagement = get_engagement(engagement.engagement_id)
    assert persisted_engagement is not None
    assert updated_engagement.name == persisted_engagement.name == "Updated campaign"
    assert updated_engagement.objective == "Updated objective"
    assert updated_engagement.assessment_profile == "hybrid"
    assert updated_engagement.operating_mode == "automated"
    assert updated_engagement.scope_mode == "scoped"
    assert updated_engagement.execution_impact_profile == "active"
    assert updated_engagement.status == engagement.status
    assert updated_engagement.scope == engagement.scope
    assert updated_engagement.stealth_strategy == engagement.stealth_strategy
    assert (
        updated_engagement.stealth_strategy_version
        == engagement.stealth_strategy_version
    )
    assert updated_engagement.lifecycle_entry_point == engagement.lifecycle_entry_point
    assert updated_engagement.created_at == engagement.created_at
    assert updated_engagement.updated_at > engagement.updated_at


def test_project_and_engagement_metadata_updates_validate_and_respect_lifecycle() -> None:
    project = create_project("Update validation project")
    engagement = create_engagement(project.project_id, "Update validation campaign")

    with pytest.raises(ValueError):
        update_project(project.project_id, "   ")
    with pytest.raises(ValueError):
        update_project(project.project_id, "P" * 121)
    with pytest.raises(ValueError, match="Unknown project"):
        update_project(str(uuid4()), "Unknown")

    with pytest.raises(ValueError):
        update_engagement(engagement.engagement_id, "   ")
    with pytest.raises(ValueError, match="Unknown engagement"):
        update_engagement(str(uuid4()), "Unknown")
    with pytest.raises(ValueError):
        update_engagement(
            engagement.engagement_id,
            "Invalid profile",
            assessment_profile="invalid",
        )
    with pytest.raises(ValueError):
        update_engagement(
            engagement.engagement_id,
            "Valid name",
            objective="O" * 2001,
        )

    set_engagement_status(engagement.engagement_id, "closed")
    with pytest.raises(ValueError, match="Only active engagements"):
        update_engagement(engagement.engagement_id, "Closed campaign")

    set_project_status(project.project_id, "archived")
    with pytest.raises(ValueError, match="Archived projects are read-only"):
        update_project(project.project_id, "Archived project")


def test_scanner_report_source_artifact_is_retained_and_engagement_scoped() -> None:
    import hashlib

    from vre.storage import get_engagement_report_source

    project = create_project("Scanner source retention")
    engagement = create_engagement(project.project_id, "Evidence provenance")
    other_project = create_project("Isolated scanner source")
    other_engagement = create_engagement(other_project.project_id, "Other campaign")
    raw_source = json.dumps({
        "services": [],
        "hosts": [],
        "findings": [],
    })
    parsed = parse_scan(ScanInput(
        raw_text=raw_source,
        format="json",
        source_name="scanner.json",
    ))
    report = ResearchReport(
        parser=parsed.parser,
        engagement_id=engagement.engagement_id,
        source_name=parsed.source_name,
        source_sha256=parsed.source_sha256,
        source_content=parsed.source_content,
        services=[],
        hosts=parsed.hosts,
        findings=parsed.findings,
        components=parsed.components,
    )

    report_id = save_report(report)
    stored = get_engagement_report_source(engagement.engagement_id, report_id)

    assert stored is not None
    assert stored["content"] == raw_source.encode("utf-8")
    assert stored["sha256"] == hashlib.sha256(raw_source.encode("utf-8")).hexdigest()
    assert stored["size_bytes"] == len(raw_source.encode("utf-8"))
    assert stored["media_type"] == "application/json"
    assert stored["source_name"] == "scanner.json"
    assert stored["report_id"] == report_id
    assert get_engagement_report_source(other_engagement.engagement_id, report_id) is None



def test_report_import_persists_network_and_mobile_cwe_hypotheses() -> None:
    from vre.core.findings import stable_finding_id
    from vre.storage import get_engagement_cwe_hypotheses

    project = create_project("Network and mobile CWE mapping")
    engagement = create_engagement(project.project_id, "Network and mobile findings")
    findings = [
        Finding(
            source="tls_audit_json",
            finding_id="tls-verify-0001",
            title="TLS certificate verification disabled",
            description="Hostname verification is disabled for the API client.",
            host="192.0.2.101",
            port=443,
        ),
        Finding(
            source="android_manifest",
            finding_id="android-export-0001",
            title="Exported Android activity without permission",
            description="The merged manifest declares android:exported=true.",
            host="mobile-app://sample",
        ),
    ]

    report_id = save_report(
        ResearchReport(
            parser="mixed_scanner",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=findings,
        )
    )
    hypotheses = get_engagement_cwe_hypotheses(engagement.engagement_id)
    by_finding = {item.finding_id: item for item in hypotheses}
    tls_finding_id = stable_finding_id(findings[0])
    android_finding_id = stable_finding_id(findings[1])

    assert set(by_finding) == {tls_finding_id, android_finding_id}
    assert by_finding[tls_finding_id].cwe_id == "CWE-295"
    assert by_finding[android_finding_id].cwe_id == "CWE-926"
    assert all(item.mapping_source == "deterministic" for item in hypotheses)
    assert all(item.status == "proposed" and item.confidence == "low" for item in hypotheses)
    assert all(item.evidence_refs == [
        f"report:{report_id}/finding:{item.finding_id}"
    ] for item in hypotheses)
    assert all(item.missing_evidence for item in hypotheses)
    assert all("not proof" in item.rationale for item in hypotheses)


def test_cwe_hypothesis_persists_domain_assets_preconditions_and_alternatives() -> None:
    from vre.storage import get_engagement_cwe_hypotheses

    project = create_project("Structured CWE hypothesis context")
    engagement = create_engagement(project.project_id, "Context enrichment")
    finding = Finding(
        source="tls_audit_json",
        finding_id="tls-context-0001",
        title="TLS certificate verification disabled",
        description="The API client skips hostname verification.",
        host="192.0.2.111",
        port=443,
        matched_at="https://192.0.2.111/api",
    )
    report_id = save_report(
        ResearchReport(
            parser="tls_audit_json", engagement_id=engagement.engagement_id,
            services=[], findings=[finding],
        )
    )

    hypothesis = get_engagement_cwe_hypotheses(engagement.engagement_id)[0]
    assert hypothesis.cwe_id == "CWE-295"
    assert hypothesis.domain == "network"
    assert "host:192.0.2.111" in hypothesis.affected_assets
    assert "port:443/192.0.2.111" in hypothesis.affected_assets
    assert "location:https://192.0.2.111/api" in hypothesis.affected_assets
    assert hypothesis.preconditions
    assert hypothesis.alternative_explanations
    assert hypothesis.evidence_refs == [
        f"report:{report_id}/finding:{hypothesis.finding_id}"
    ]


def test_manual_cwe_hypothesis_context_round_trips_through_postgres() -> None:
    from vre.core.cwe_records import CweHypothesisRecord
    from vre.storage import create_cwe_hypothesis, get_engagement_cwe_hypotheses

    project = create_project("Manual CWE context roundtrip")
    engagement = create_engagement(project.project_id, "Manual mapping")
    save_report(
        ResearchReport(
            parser="manual", engagement_id=engagement.engagement_id,
            services=[], findings=[
                Finding(
                    source="manual",
                    finding_id="manual-context-0001",
                    title="Potential weak cryptographic configuration",
                    host="192.0.2.112",
                )
            ],
        )
    )
    finding_record = get_engagement_findings(engagement.engagement_id)[0]
    created = create_cwe_hypothesis(
        CweHypothesisRecord(
            engagement_id=engagement.engagement_id,
            finding_id=finding_record.finding_id,
            cwe_id="CWE-327",
            cwe_name="Use of a Broken or Risky Cryptographic Algorithm",
            mapping_source="manual",
            rationale="Operator supplied a weak algorithm candidate for review.",
            domain="wireless",
            affected_assets=["host:192.0.2.112"],
            preconditions=["Confirm the active negotiated cipher."],
            alternative_explanations=["The weak cipher may not be negotiated."],
            created_by="test-operator",
        )
    )

    stored = get_engagement_cwe_hypotheses(
        engagement.engagement_id, finding_record.finding_id
    )[0]
    assert stored.hypothesis_id == created.hypothesis_id
    assert stored.domain == "wireless"
    assert stored.affected_assets == ["host:192.0.2.112"]
    assert stored.preconditions == ["Confirm the active negotiated cipher."]
    assert stored.alternative_explanations == [
        "The weak cipher may not be negotiated."
    ]



def test_evidence_records_validate_artifacts_and_preserve_append_only_history() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.core.tasks import TaskAction
    from vre.storage import (
        append_evidence_record,
        get_engagement_evidence_record,
        list_engagement_evidence_records,
        save_task_artifact,
        transition_task_record,
    )

    def complete_task(task_id: str) -> None:
        transition_task_record(task_id, TaskAction.OPERATOR_START, actor="test-analyst")
        transition_task_record(task_id, TaskAction.DISPATCH, actor="test-analyst")
        transition_task_record(
            task_id,
            TaskAction.COMPLETE,
            actor="test-analyst",
            result={"exit_code": 0},
        )

    project = create_project("Evidence record integrity")
    engagement = create_engagement(project.project_id, "Primary evidence assessment")
    other_engagement = create_engagement(
        project.project_id, "Separate evidence assessment", scope_mode="unscoped"
    )
    now = datetime.now(UTC)
    policy = ScopePolicy(
        engagement_id=engagement.engagement_id,
        version=1,
        inclusions=(ScopeRule(kind="cidr", value="192.0.2.0/24"),),
        permitted_actions=(ScopeAction.PASSIVE_COLLECTION,),
        valid_from=now - timedelta(minutes=5),
        valid_until=now + timedelta(minutes=30),
        authorization_reference="ROE-EVIDENCE-001",
        authorizing_party="Assessment Owner",
        responsible_operator="test-analyst",
        confirmed_at=now,
    )
    save_scope_policy(
        policy,
        created_by="test-analyst",
        change_reason="Authorize evidence validation fixture",
    )

    source_asset, _ = add_asset_observation(
        engagement.engagement_id,
        "hostname",
        "api.example.test",
        source="test-inventory",
        source_ref="inventory:api",
    )
    target_asset, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.40",
        source="test-inventory",
        source_ref="inventory:ip",
    )
    relationship = add_asset_relationship(
        engagement.engagement_id,
        source_asset.asset_id,
        target_asset.asset_id,
        "resolves_to",
        source="test-dns",
        source_ref="dns:api.example.test",
        confidence="unverified",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="evidence_capture",
        target="192.0.2.40",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="evidence-fixture",
        idempotency_key="evidence-record-integrity-task",
        created_by="test-analyst",
    )
    complete_task(task.task_id)
    artifact = save_task_artifact(
        task.task_id,
        name="validation.txt",
        media_type="text/plain",
        content=b"validated transition",
        actor="test-analyst",
    )

    second_relationship = add_asset_relationship(
        engagement.engagement_id,
        target_asset.asset_id,
        source_asset.asset_id,
        "depends_on",
        source="test-manual",
        source_ref="manual:reverse-link",
        confidence="low",
    )
    retry_task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="evidence_capture",
        target="192.0.2.40",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="evidence-fixture",
        idempotency_key="evidence-record-retry-attempt",
        created_by="test-analyst",
    )
    transition_task_record(
        retry_task.task_id, TaskAction.OPERATOR_START, actor="test-analyst"
    )
    transition_task_record(
        retry_task.task_id, TaskAction.DISPATCH, actor="test-worker"
    )
    stale_attempt_artifact = save_task_artifact(
        retry_task.task_id,
        name="attempt-1-partial.txt",
        media_type="text/plain",
        content=b"partial first attempt",
        actor="test-worker",
    )
    transition_task_record(
        retry_task.task_id, TaskAction.FAIL, actor="test-worker",
        error="first attempt failed",
    )
    transition_task_record(
        retry_task.task_id, TaskAction.RETRY, actor="test-analyst",
        retry_acknowledged=True, retry_reason="Operator reviewed retained artifacts.",
    )
    transition_task_record(
        retry_task.task_id, TaskAction.DISPATCH, actor="test-worker"
    )
    current_attempt_artifact = save_task_artifact(
        retry_task.task_id,
        name="attempt-2-validation.txt",
        media_type="text/plain",
        content=b"complete second attempt",
        actor="test-worker",
    )
    transition_task_record(
        retry_task.task_id, TaskAction.COMPLETE, actor="test-worker",
        result={"exit_code": 0},
    )
    stale_evidence_kwargs = {
        "subject_kind": "asset",
        "subject_id": target_asset.asset_id,
        "evidence_kind": "validation",
        "outcome": "validated",
        "source": "retry-evidence-test",
        "actor": "test-analyst",
        "task_id": retry_task.task_id,
    }
    with pytest.raises(ValueError, match="successful current attempt"):
        append_evidence_record(
            engagement.engagement_id,
            **stale_evidence_kwargs,
            artifact_id=stale_attempt_artifact["artifact_id"],
            artifact_sha256=stale_attempt_artifact["sha256"],
        )
    current_attempt_evidence = append_evidence_record(
        engagement.engagement_id,
        **stale_evidence_kwargs,
        artifact_id=current_attempt_artifact["artifact_id"],
        artifact_sha256=current_attempt_artifact["sha256"],
    )
    assert current_attempt_evidence.artifact_id == current_attempt_artifact["artifact_id"]
    mismatched_task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="evidence_capture",
        target="192.0.2.99",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="evidence-fixture",
        idempotency_key="evidence-record-wrong-target",
        created_by="test-analyst",
    )
    complete_task(mismatched_task.task_id)
    mismatched_artifact = save_task_artifact(
        mismatched_task.task_id,
        name="wrong-target.txt",
        media_type="text/plain",
        content=b"wrong target",
        actor="test-analyst",
    )
    with pytest.raises(ValueError, match="target does not match"):
        append_evidence_record(
            engagement.engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="test-tool",
            actor="test-analyst",
            task_id=mismatched_task.task_id,
            artifact_id=mismatched_artifact["artifact_id"],
            artifact_sha256=mismatched_artifact["sha256"],
        )

    with pytest.raises(ValueError, match="immutable Task Artifact"):
        append_evidence_record(
            engagement.engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="manual-validation",
            actor="test-analyst",
        )

    with pytest.raises(ValueError, match="SHA-256"):
        append_evidence_record(
            engagement.engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="test-tool",
            actor="test-analyst",
            task_id=task.task_id,
            artifact_id=artifact["artifact_id"],
            artifact_sha256="0" * 64,
        )

    with pytest.raises(ValueError, match="same engagement"):
        append_evidence_record(
            other_engagement.engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="test-tool",
            actor="test-analyst",
            artifact_id=artifact["artifact_id"],
            artifact_sha256=artifact["sha256"],
        )

    with pytest.raises(ValueError, match="same engagement"):
        append_evidence_record(
            other_engagement.engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="test-tool",
            actor="test-analyst",
            task_id=task.task_id,
        )

    with pytest.raises(ValueError, match="same engagement"):
        append_evidence_record(
            engagement.engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="test-tool",
            actor="test-analyst",
            artifact_id=str(uuid4()),
            artifact_sha256="a" * 64,
        )

    other_source, _ = add_asset_observation(
        other_engagement.engagement_id,
        "hostname",
        "api.example.test",
        source="test-inventory",
        source_ref="inventory:other-api",
    )
    other_target, _ = add_asset_observation(
        other_engagement.engagement_id,
        "ip_address",
        "192.0.2.40",
        source="test-inventory",
        source_ref="inventory:other-ip",
    )
    other_relationship = add_asset_relationship(
        other_engagement.engagement_id,
        other_source.asset_id,
        other_target.asset_id,
        "resolves_to",
        source="test-dns",
        source_ref="dns:other-api",
        confidence="unverified",
    )
    unscoped_task = create_task(
        engagement_id=other_engagement.engagement_id,
        task_type="evidence_capture",
        target="192.0.2.40",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="evidence-fixture",
        idempotency_key="evidence-record-unscoped-task",
        created_by="test-analyst",
    )
    complete_task(unscoped_task.task_id)
    unscoped_artifact = save_task_artifact(
        unscoped_task.task_id,
        name="unscoped-validation.txt",
        media_type="text/plain",
        content=b"unscoped validation",
        actor="test-analyst",
    )
    with pytest.raises(ValueError, match="allowed scoped Scope decision"):
        append_evidence_record(
            other_engagement.engagement_id,
            subject_kind="relationship",
            subject_id=other_relationship.relationship_id,
            evidence_kind="validation",
            outcome="validated",
            source="test-tool",
            actor="test-analyst",
            task_id=unscoped_task.task_id,
            artifact_id=unscoped_artifact["artifact_id"],
            artifact_sha256=unscoped_artifact["sha256"],
        )

    first = append_evidence_record(
        engagement.engagement_id,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
        evidence_kind="validation",
        outcome="validated",
        source="nmap",
        source_version="7.98",
        actor="test-analyst",
        task_id=task.task_id,
        source_ref="scan:relationship-1",
        artifact_id=artifact["artifact_id"],
        artifact_sha256=artifact["sha256"],
        context={"target": "192.0.2.40", "port": 443},
    )
    assert first.artifact_size_bytes == len(b"validated transition")
    assert first.artifact_sha256 == artifact["sha256"]
    assert first.task_id == task.task_id
    assert get_engagement_evidence_record(
        engagement.engagement_id, first.record_id
    ) == first
    assert get_engagement_evidence_record(
        other_engagement.engagement_id, first.record_id
    ) is None

    second = append_evidence_record(
        engagement.engagement_id,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
        evidence_kind="review",
        outcome="inconclusive",
        source="analyst-review",
        actor="reviewer",
        supersedes_id=first.record_id,
        context={"reason": "The check did not establish the transition."},
    )
    assert second.supersedes_id == first.record_id
    records = list_engagement_evidence_records(
        engagement.engagement_id,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
    )
    assert [item.record_id for item in records] == [first.record_id, second.record_id]
    assert [
        item.record_id
        for item in list_engagement_evidence_records(
            engagement.engagement_id, subject_kind="relationship"
        )
    ] == [first.record_id, second.record_id]
    assert records[0].context["port"] == 443
    assert records[1].outcome == "inconclusive"
    assert list_engagement_evidence_records(other_engagement.engagement_id) == []

    from vre.storage import _connect

    with pytest.raises(DBAPIError, match="Evidence Records are append-only"):
        with _connect() as connection:
            connection.execute(
                "UPDATE evidence_records SET outcome = ? WHERE record_id = ?",
                ("observed", first.record_id),
            )

    with pytest.raises(DBAPIError, match="Evidence Records are append-only"):
        with _connect() as connection:
            connection.execute(
                "DELETE FROM evidence_records WHERE record_id = ?",
                (first.record_id,),
            )

    with pytest.raises(ValueError, match="same subject"):
        append_evidence_record(
            engagement.engagement_id,
            subject_kind="relationship",
            subject_id=second_relationship.relationship_id,
            evidence_kind="review",
            outcome="inconclusive",
            source="analyst-review",
            actor="reviewer",
            supersedes_id=first.record_id,
        )



def test_attack_path_evidence_filter_rejects_unknown_and_stale_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import contextmanager
    from types import SimpleNamespace

    import vre.storage as storage

    rows = [
        {
            "record_id": "legacy",
            "artifact_sha256": "a" * 64,
            "artifact_size_bytes": 10,
            "artifact_attempt": None,
            "sha256": "a" * 64,
            "size_bytes": 10,
            "task_attempt": 1,
            "task_status": "succeeded",
        },
        {
            "record_id": "stale",
            "artifact_sha256": "b" * 64,
            "artifact_size_bytes": 10,
            "artifact_attempt": 1,
            "sha256": "b" * 64,
            "size_bytes": 10,
            "task_attempt": 2,
            "task_status": "succeeded",
        },
        {
            "record_id": "current",
            "artifact_sha256": "c" * 64,
            "artifact_size_bytes": 10,
            "artifact_attempt": 2,
            "sha256": "c" * 64,
            "size_bytes": 10,
            "task_attempt": 2,
            "task_status": "succeeded",
        },
    ]

    class _Result:
        def fetchall(self):
            return rows

    class _Connection:
        def execute(self, *_args):
            return _Result()

    @contextmanager
    def fake_connect():
        yield _Connection()

    monkeypatch.setattr(storage, "_connect", fake_connect)
    records = [
        SimpleNamespace(record_id="legacy", outcome="validated"),
        SimpleNamespace(record_id="stale", outcome="validated"),
        SimpleNamespace(record_id="current", outcome="validated"),
        SimpleNamespace(record_id="observation", outcome="observed"),
    ]

    filtered = storage._filter_current_attempt_validated_evidence_records(
        "engagement-1", records
    )

    assert [record.record_id for record in filtered] == ["current", "observation"]


def test_persisted_attack_path_claims_require_every_edge_and_terminal_impact() -> None:
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import DBAPIError

    from vre.core.tasks import TaskAction
    from vre.storage import (
        append_evidence_record,
        create_attack_path_claim,
        evaluate_engagement_attack_path,
        get_engagement_attack_path_claim,
        list_engagement_attack_path_claims,
        save_task_artifact,
        transition_task_record,
    )

    project = create_project("Attack path evidence evaluation")
    engagement = create_engagement(project.project_id, "Path validation engagement")
    other_engagement = create_engagement(
        project.project_id, "Foreign path validation engagement"
    )
    now = datetime.now(UTC)
    save_scope_policy(
        ScopePolicy(
            engagement_id=engagement.engagement_id,
            version=1,
            inclusions=(ScopeRule(kind="cidr", value="192.0.2.0/24"),),
            permitted_actions=(ScopeAction.PASSIVE_COLLECTION,),
            valid_from=now - timedelta(minutes=5),
            valid_until=now + timedelta(minutes=30),
            authorization_reference="ROE-PATH-001",
            authorizing_party="Assessment Owner",
            responsible_operator="test-analyst",
            confirmed_at=now,
        ),
        created_by="test-analyst",
        change_reason="Authorize path validation fixture",
    )

    assets = [
        add_asset_observation(
            engagement.engagement_id,
            "ip_address",
            address,
            source="test-inventory",
            source_ref=f"path-node:{index}",
        )[0]
        for index, address in enumerate(
            ("192.0.2.10", "192.0.2.11", "192.0.2.12"), start=1
        )
    ]
    first_relationship = add_asset_relationship(
        engagement.engagement_id,
        assets[0].asset_id,
        assets[1].asset_id,
        "depends_on",
        source="test-manual",
        source_ref="path-edge:first",
        confidence="unverified",
    )
    second_relationship = add_asset_relationship(
        engagement.engagement_id,
        assets[1].asset_id,
        assets[2].asset_id,
        "depends_on",
        source="test-manual",
        source_ref="path-edge:second",
        confidence="unverified",
    )
    claim = create_attack_path_claim(
        engagement.engagement_id,
        source_asset_id=assets[0].asset_id,
        terminal_asset_id=assets[2].asset_id,
        relationship_ids=[
            first_relationship.relationship_id,
            second_relationship.relationship_id,
        ],
        impact_objective="Demonstrate access to the protected application data.",
        created_by="test-analyst",
    )
    assert get_engagement_attack_path_claim(
        engagement.engagement_id, claim.claim_id
    ) == claim
    assert list_engagement_attack_path_claims(engagement.engagement_id) == [claim]
    assert evaluate_engagement_attack_path(
        engagement.engagement_id, claim.claim_id
    ).state == "hypothesized"

    with pytest.raises(ValueError, match="ordered and endpoint-contiguous"):
        create_attack_path_claim(
            engagement.engagement_id,
            source_asset_id=assets[0].asset_id,
            terminal_asset_id=assets[2].asset_id,
            relationship_ids=[
                second_relationship.relationship_id,
                first_relationship.relationship_id,
            ],
            impact_objective="Invalid reversed path.",
        )
    with pytest.raises(ValueError, match="same engagement"):
        create_attack_path_claim(
            other_engagement.engagement_id,
            source_asset_id=assets[0].asset_id,
            terminal_asset_id=assets[2].asset_id,
            relationship_ids=[
                first_relationship.relationship_id,
                second_relationship.relationship_id,
            ],
            impact_objective="Cross-engagement path.",
        )

    def add_validated_evidence(
        subject_kind: str,
        subject_id: str,
        target: str,
        idempotency_key: str,
        *,
        impact_objective: str | None = None,
        supersedes_id: str | None = None,
    ):
        task = create_task(
            engagement_id=engagement.engagement_id,
            task_type="evidence_capture",
            target=target,
            action=ScopeAction.PASSIVE_COLLECTION,
            tool_id="path-evidence-fixture",
            idempotency_key=idempotency_key,
            created_by="test-analyst",
        )
        transition_task_record(
            task.task_id, TaskAction.OPERATOR_START, actor="test-analyst"
        )
        transition_task_record(task.task_id, TaskAction.DISPATCH, actor="test-analyst")
        transition_task_record(
            task.task_id,
            TaskAction.COMPLETE,
            actor="test-analyst",
            result={"exit_code": 0},
        )
        artifact = save_task_artifact(
            task.task_id,
            name=f"{idempotency_key}.txt",
            media_type="text/plain",
            content=f"validated:{idempotency_key}".encode(),
            actor="test-analyst",
        )
        context: dict[str, object] = {}
        if subject_kind == "relationship":
            relationship = {
                first_relationship.relationship_id: first_relationship,
                second_relationship.relationship_id: second_relationship,
            }[subject_id]
            context.update(
                {
                    "relationship_id": relationship.relationship_id,
                    "source_asset_id": relationship.source_asset_id,
                    "target_asset_id": relationship.target_asset_id,
                }
            )
        if impact_objective is not None:
            context["impact_objective"] = impact_objective
        return append_evidence_record(
            engagement.engagement_id,
            subject_kind=subject_kind,
            subject_id=subject_id,
            evidence_kind="validation",
            outcome="validated",
            source="controlled-validation",
            actor="test-analyst",
            task_id=task.task_id,
            artifact_id=artifact["artifact_id"],
            artifact_sha256=artifact["sha256"],
            context=context,
            supersedes_id=supersedes_id,
        )

    first_evidence = add_validated_evidence(
        "relationship",
        first_relationship.relationship_id,
        "192.0.2.11",
        "path-first-edge",
    )
    partial = evaluate_engagement_attack_path(
        engagement.engagement_id, claim.claim_id
    )
    assert partial.state == "partially_confirmed"
    assert partial.edges[0].state == "validated"
    assert partial.edges[1].state == "missing"
    assert partial.impact_state == "missing"

    second_evidence = add_validated_evidence(
        "relationship",
        second_relationship.relationship_id,
        "192.0.2.12",
        "path-second-edge",
    )
    no_impact = evaluate_engagement_attack_path(
        engagement.engagement_id, claim.claim_id
    )
    assert no_impact.state == "partially_confirmed"
    assert all(edge.state == "validated" for edge in no_impact.edges)
    assert no_impact.impact_state == "missing"

    with pytest.raises(ValueError, match="impact objective"):
        add_validated_evidence(
            "path_claim",
            claim.claim_id,
            "192.0.2.12",
            "path-wrong-impact",
            impact_objective="A different impact objective.",
        )

    impact_evidence = add_validated_evidence(
        "path_claim",
        claim.claim_id,
        "192.0.2.12",
        "path-terminal-impact",
        impact_objective=claim.impact_objective,
    )
    confirmed = evaluate_engagement_attack_path(
        engagement.engagement_id, claim.claim_id
    )
    assert confirmed.state == "confirmed"
    assert confirmed.impact_state == "validated"
    assert impact_evidence.record_id in confirmed.impact_evidence_ids
    assert first_evidence.record_id in confirmed.edges[0].evidence_ids
    assert second_evidence.record_id in confirmed.edges[1].evidence_ids

    contradiction = append_evidence_record(
        engagement.engagement_id,
        subject_kind="relationship",
        subject_id=second_relationship.relationship_id,
        evidence_kind="contradiction",
        outcome="contradicted",
        source="operator-review",
        actor="test-analyst",
        supersedes_id=second_evidence.record_id,
    )
    rejected = evaluate_engagement_attack_path(
        engagement.engagement_id, claim.claim_id
    )
    assert rejected.state == "rejected"
    assert rejected.edges[1].state == "contradicted"
    assert contradiction.record_id in rejected.edges[1].evidence_ids

    replacement = add_validated_evidence(
        "relationship",
        second_relationship.relationship_id,
        "192.0.2.12",
        "path-second-edge-revalidated",
        supersedes_id=contradiction.record_id,
    )
    restored = evaluate_engagement_attack_path(
        engagement.engagement_id, claim.claim_id
    )
    assert restored.state == "confirmed"
    assert replacement.record_id in restored.edges[1].evidence_ids
    assert contradiction.record_id not in restored.edges[1].evidence_ids

    engine = create_engine(settings.database_url, pool_pre_ping=True)
    try:
        with pytest.raises(DBAPIError, match="Attack Path Claims are append-only"):
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE attack_path_claims SET impact_objective = 'tampered' "
                        "WHERE claim_id = :claim_id"
                    ),
                    {"claim_id": claim.claim_id},
                )
        with pytest.raises(DBAPIError, match="Attack Path Claims are append-only"):
            with engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM attack_path_claims WHERE claim_id = :claim_id"),
                    {"claim_id": claim.claim_id},
                )
    finally:
        engine.dispose()



def test_engagement_report_source_counts_are_unbounded_and_engagement_scoped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = create_project("Report completeness source counters")
    engagement = create_engagement(project.project_id, "Primary report counters")
    other_engagement = create_engagement(project.project_id, "Isolated report counters")
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            services=[],
        )
    )
    assets = [
        add_asset_observation(
            engagement.engagement_id,
            "ip_address",
            address,
            source="test-inventory",
            source_ref=f"counter-node:{index}",
        )[0]
        for index, address in enumerate(("192.0.2.31", "192.0.2.32"), start=1)
    ]
    relationship = add_asset_relationship(
        engagement.engagement_id,
        assets[0].asset_id,
        assets[1].asset_id,
        "depends_on",
        source="test-manual",
        source_ref="counter-edge:1",
        confidence="unverified",
    )
    for objective in (
        "Verify the report counter includes persisted path claims.",
        "Verify batch graph projection evaluates every persisted claim.",
    ):
        create_attack_path_claim(
            engagement.engagement_id,
            source_asset_id=assets[0].asset_id,
            terminal_asset_id=assets[1].asset_id,
            relationship_ids=[relationship.relationship_id],
            impact_objective=objective,
            created_by="test-analyst",
        )

    assert count_engagement_reports(engagement.engagement_id) == 1
    assert count_engagement_attack_path_claims(engagement.engagement_id) == 2
    assert count_engagement_reports(other_engagement.engagement_id) == 0
    assert count_engagement_attack_path_claims(other_engagement.engagement_id) == 0

    def unexpected_per_claim_lookup(*args: object, **kwargs: object) -> None:
        pytest.fail("Graph projection must not query PostgreSQL once per path claim.")

    monkeypatch.setattr(
        "vre.storage.evaluate_engagement_attack_path", unexpected_per_claim_lookup
    )
    from vre.storage import get_engagement_attack_graph_projection

    projection = get_engagement_attack_graph_projection(engagement.engagement_id)
    assert projection.counts["paths"] == 2
    assert [item.evaluation.state for item in projection.paths] == [
        "hypothesized", "hypothesized"
    ]

def test_attack_path_claim_creation_batches_endpoint_and_relationship_validation(
    monkeypatch,
) -> None:
    from vre.storage import _ConnectionAdapter

    project = create_project("Batched attack path validation")
    engagement = create_engagement(project.project_id, "Batched path validation")
    assets = [
        add_asset_observation(
            engagement.engagement_id,
            "ip_address",
            address,
            source="test-inventory",
            source_ref=f"batched-path-node:{index}",
        )[0]
        for index, address in enumerate(
            ("198.51.100.10", "198.51.100.11", "198.51.100.12"), start=1
        )
    ]
    relationships = [
        add_asset_relationship(
            engagement.engagement_id,
            assets[index].asset_id,
            assets[index + 1].asset_id,
            "depends_on",
            source="test-manual",
            source_ref=f"batched-path-edge:{index}",
            confidence="unverified",
        )
        for index in range(2)
    ]

    executed: list[str] = []
    original_execute = _ConnectionAdapter.execute

    def track_execute(self, statement, parameters=()):
        executed.append(statement)
        return original_execute(self, statement, parameters)

    monkeypatch.setattr(_ConnectionAdapter, "execute", track_execute)
    claim = create_attack_path_claim(
        engagement.engagement_id,
        source_asset_id=assets[0].asset_id,
        terminal_asset_id=assets[2].asset_id,
        relationship_ids=[item.relationship_id for item in relationships],
        impact_objective="Validate bounded database round trips.",
    )

    assert claim.relationship_ids == tuple(item.relationship_id for item in relationships)
    assert sum("FROM engagement_assets" in statement for statement in executed) == 1
    assert sum("FROM asset_relationships" in statement for statement in executed) == 1
    assert sum("INSERT INTO attack_path_claims" in statement for statement in executed) == 1


def test_engagement_timeline_includes_evidence_and_attack_path_claims() -> None:
    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        append_evidence_record,
        create_attack_path_claim,
        create_engagement,
        create_project,
        get_engagement_timeline,
    )

    project = create_project("Timeline evidence coverage")
    engagement = create_engagement(project.project_id, "Timeline lifecycle")
    source_asset = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.40",
        source="timeline-test",
        source_ref="timeline:source",
    )[0]
    terminal_asset = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.41",
        source="timeline-test",
        source_ref="timeline:terminal",
    )[0]
    relationship = add_asset_relationship(
        engagement.engagement_id,
        source_asset.asset_id,
        terminal_asset.asset_id,
        "depends_on",
        source="timeline-test",
        source_ref="timeline:edge",
        confidence="unverified",
    )
    claim = create_attack_path_claim(
        engagement.engagement_id,
        source_asset_id=source_asset.asset_id,
        terminal_asset_id=terminal_asset.asset_id,
        relationship_ids=[relationship.relationship_id],
        impact_objective="Reach the protected application data.",
        created_by="timeline-operator",
    )
    evidence = append_evidence_record(
        engagement.engagement_id,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
        evidence_kind="observation",
        outcome="observed",
        source="manual-review",
        actor="timeline-operator",
        context={"note": "Observed dependency; not validated reachability."},
    )

    events = get_engagement_timeline(engagement.engagement_id)
    evidence_event = next(
        item for item in events if item.event_id == f"evidence:{evidence.record_id}"
    )
    claim_event = next(
        item for item in events if item.event_id == f"attack-path-claim:{claim.claim_id}"
    )

    assert evidence_event.event_type == "evidence_recorded"
    assert evidence_event.entity_type == "relationship"
    assert evidence_event.details["outcome"] == "observed"
    assert evidence_event.details["context"]["note"].startswith("Observed dependency")
    assert claim_event.event_type == "attack_path_claimed"
    assert claim_event.details["relationship_ids"] == [relationship.relationship_id]
    assert claim_event.details["impact_objective"] == claim.impact_objective



def test_access_context_storage_is_engagement_scoped_and_audited() -> None:
    project = create_project("Access Context persistence")
    engagement = create_engagement(project.project_id, "Post-access audit")
    other_project = create_project("Access Context isolation")
    other_engagement = create_engagement(other_project.project_id, "Other engagement")
    record = AccessContextRecord(
        engagement_id=engagement.engagement_id,
        principal="DOMAIN\\analyst",
        method="winrm",
        privilege="administrator",
        source="operator_observation",
        actor="test-operator",
        context={"port": 5986},
    )

    saved = create_access_context(
        record, reason="Initial operator observation during authorized assessment"
    )

    assert saved.session_id == record.session_id
    assert saved.state == "observed"
    assert get_access_context(
        other_engagement.engagement_id, saved.session_id
    ) is None
    assert [item.session_id for item in list_access_contexts(
        engagement.engagement_id
    )] == [saved.session_id]

    validated = transition_access_context(
        engagement.engagement_id,
        saved.session_id,
        "validated",
        actor="reviewer",
        reason="Access was independently validated",
    )
    assert validated.state == "validated"
    assert validated.last_verified_at is not None

    revoked = transition_access_context(
        engagement.engagement_id,
        saved.session_id,
        "revoked",
        actor="reviewer",
        reason="Assessment access was revoked",
    )
    assert revoked.state == "revoked"
    with pytest.raises(ValueError, match="Invalid access context transition"):
        transition_access_context(
            engagement.engagement_id,
            saved.session_id,
            "validated",
            actor="reviewer",
            reason="This transition must be rejected",
        )

    events = list_access_context_events(engagement.engagement_id, saved.session_id)
    assert [event["to_state"] for event in events] == [
        "observed", "validated", "revoked"
    ]
    assert [event["from_state"] for event in events] == [
        None, "observed", "validated"
    ]
    assert list_access_context_events(
        other_engagement.engagement_id, saved.session_id
    ) == []


def test_kubernetes_inventory_persists_only_unambiguous_controller_edges() -> None:
    from vre.input.kubernetes import parse_kubernetes_inventory_json
    from vre.storage import (
        create_engagement,
        create_project,
        import_kubernetes_inventory,
        list_asset_relationships,
    )

    project = create_project("Kubernetes controller ownership")
    engagement = create_engagement(project.project_id, "Ambiguous owner references")
    def uid(value: int) -> str:
        return f"00000000-0000-0000-0000-{value:012d}"
    objects = [
        {"kind": "DaemonSet", "metadata": {
            "uid": uid(9101), "name": "agent-a", "namespace": "system",
        }},
        {"kind": "DaemonSet", "metadata": {
            "uid": uid(9102), "name": "agent-b", "namespace": "system",
        }},
        {"kind": "Deployment", "metadata": {
            "uid": uid(9103), "name": "observer", "namespace": "system",
        }},
        {"kind": "Pod", "metadata": {
            "uid": uid(9104), "name": "agent-a-1", "namespace": "system",
            "ownerReferences": [
                {"uid": uid(9103), "kind": "Deployment", "name": "observer", "controller": False},
                {"uid": uid(9101), "kind": "DaemonSet", "name": "agent-a", "controller": True},
            ],
        }},
        {"kind": "Pod", "metadata": {
            "uid": uid(9105), "name": "agent-a-2", "namespace": "system",
            "ownerReferences": [
                {"uid": uid(9101), "kind": "DaemonSet", "name": "agent-a", "controller": True},
            ],
        }},
        {"kind": "Pod", "metadata": {
            "uid": uid(9106), "name": "ambiguous", "namespace": "system",
            "ownerReferences": [
                {"uid": uid(9101), "kind": "DaemonSet", "name": "agent-a", "controller": True},
                {"uid": uid(9102), "kind": "DaemonSet", "name": "agent-b", "controller": True},
            ],
        }},
    ]
    inventory = parse_kubernetes_inventory_json(
        json.dumps(objects), cluster_id="owner-edge-cluster"
    )
    import_kubernetes_inventory(engagement.engagement_id, inventory)
    relationships = list_asset_relationships(engagement.engagement_id)
    managed_child_uids = {
        item.evidence["child_uid"] for item in relationships
        if item.relationship_type == "manages_pod"
    }
    assert managed_child_uids == {uid(9104), uid(9105)}



def test_core_operation_plan_missing_evidence_is_persisted_as_engagement_gap() -> None:
    project = create_project("Core operation evidence gaps")
    engagement = create_engagement(
        project.project_id,
        "Operation prerequisite projection",
        scope_mode="unscoped",
    )
    plan = {
        "engagement_id": engagement.engagement_id,
        "selected_operation": "network.service_inventory",
        "entry_point": "network_target",
        "missing_prerequisites": [
            {
                "kind": "evidence",
                "key": "network.hosts",
                "description": "A verified host inventory is required.",
            },
            {
                "kind": "input",
                "key": "target",
                "description": "An explicit target is required.",
            },
        ],
    }

    first = save_core_operation_plan(
        engagement.engagement_id,
        request={"operation_id": "network.service_inventory"},
        plan=plan,
        created_by="test-analyst",
    )
    gaps = list_engagement_evidence_gaps(engagement.engagement_id)

    assert len(gaps) == 1
    gap = gaps[0]
    assert gap["domain"] == "network"
    assert gap["source_type"] == "core_operation_plan"
    assert gap["source_ref"] == f"core-plan:{first['plan_id']}"
    assert gap["gap_type"] == "operation_prerequisite"
    assert gap["required_evidence"] == ["network.hosts"]
    assert gap["status"] == "unresolved"
    assert gap["confirmation_status"] == "not_confirmed"
    assert gap["provenance"]["plan_id"] == first["plan_id"]
    assert gap["provenance"]["plan_sha256"] == first["plan_sha256"]
    assert gap["provenance"]["automatic_resolution"] is False

    second = save_core_operation_plan(
        engagement.engagement_id,
        request={"operation_id": "network.service_inventory", "revision": 2},
        plan=plan,
        created_by="test-analyst",
    )
    refreshed = list_engagement_evidence_gaps(engagement.engagement_id)

    assert len(refreshed) == 1
    assert refreshed[0]["gap_id"] == gap["gap_id"]
    assert refreshed[0]["occurrence_count"] == 2
    assert refreshed[0]["latest_source_record_id"] == second["plan_id"]
    assert refreshed[0]["status"] == "unresolved"


def test_core_operation_refresh_event_is_append_only_idempotent_and_engagement_scoped():
    project = create_project("Core refresh event project")
    engagement = create_engagement(
        project.project_id,
        "Core refresh event engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.91",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="core-refresh-event-task",
        created_by="operator",
        third_party=False,
    )
    claimed = claim_next_task(
        worker_id="core-refresh-worker",
        actor="core-refresh-worker",
        engagement_id=engagement.engagement_id,
    )
    assert claimed is not None
    completed = transition_task_record(
        task.task_id,
        TaskAction.COMPLETE,
        actor="core-refresh-worker",
        worker_id="core-refresh-worker",
        expected_attempt=claimed.attempt,
        result={"report_id": 123},
    )
    assert completed.status.value == "succeeded"

    payload = {
        "refresh_key": f"{task.task_id}:{claimed.attempt}",
        "status": "completed",
        "summary": {"operation_count": 5, "ready_count": 2},
        "candidates": [],
    }
    first = record_core_operation_refresh_event(
        task.task_id,
        expected_attempt=claimed.attempt,
        actor="core-refresh-worker",
        event_type="core_operation_candidates_refreshed",
        payload=payload,
    )
    second = record_core_operation_refresh_event(
        task.task_id,
        expected_attempt=claimed.attempt,
        actor="core-refresh-worker",
        event_type="core_operation_candidates_refreshed",
        payload=payload,
    )

    assert first["duplicate"] is False
    assert second["duplicate"] is True
    assert second["event_id"] == first["event_id"]
    refreshes = list_engagement_core_operation_refreshes(
        engagement.engagement_id
    )
    assert len(refreshes) == 1
    assert refreshes[0]["payload"]["summary"]["ready_count"] == 2
    assert refreshes[0]["task_type"] == "network_discovery"
    assert refreshes[0]["task_status"] == "succeeded"
    assert refreshes[0]["task_attempt"] == claimed.attempt

    other_project = create_project("Other refresh event project")
    other_engagement = create_engagement(
        other_project.project_id, "Other refresh event engagement"
    )
    assert list_engagement_core_operation_refreshes(
        other_engagement.engagement_id
    ) == []



def test_core_operation_handoff_lifecycle_validates_feedback_and_deduplicates() -> None:
    project = create_project("Core handoff lifecycle")
    engagement = create_engagement(
        project.project_id, "Core handoff lifecycle",
        operating_mode="automated", scope_mode="unscoped",
    )
    source_plan = save_core_operation_plan(
        engagement.engagement_id,
        request={"inputs": {"target": "198.51.100.40"}},
        plan={
            "engagement_id": engagement.engagement_id,
            "selected_operation": "network.service_inventory",
            "entry_point": "network_target", "status": "ready_for_analysis",
            "missing_prerequisites": [], "stealth_strategy": {},
            "stealth_strategy_version": 1, "verified_evidence": [],
            "expected_evidence": ["network.services"],
        },
        created_by="operator",
    )
    source_task = create_task(
        engagement_id=engagement.engagement_id, task_type="core_operation",
        target="198.51.100.40", action="active_scanning", tool_id="nmap",
        idempotency_key="handoff-source-task", created_by="operator",
        input_data={
            "aptt_core_operation": {
                "plan_id": source_plan["plan_id"],
                "plan_sha256": source_plan["plan_sha256"],
                "operation_id": source_plan["operation_id"],
                "entry_point": source_plan["entry_point"],
            },
            "operator_inputs": {"target": "198.51.100.40"},
            "verified_evidence": [], "expected_evidence": ["network.services"],
            "source_feedback": None,
        },
        third_party=False,
    )
    claimed = claim_next_task(
        worker_id="handoff-source-worker", actor="handoff-source-worker",
        engagement_id=engagement.engagement_id,
    )
    assert claimed is not None
    transition_task_record(
        source_task.task_id, TaskAction.COMPLETE, actor="handoff-source-worker",
        worker_id="handoff-source-worker", expected_attempt=claimed.attempt,
        result={"complete": True},
    )
    candidate = {
        "candidate_key": "candidate-network-inventory",
        "operation_id": "network.service_inventory",
        "entry_point": "network_target",
    }
    source_feedback = {
        "source_task_id": source_task.task_id,
        "source_attempt": claimed.attempt,
        "candidate_key": candidate["candidate_key"],
        "source_plan_id": source_plan["plan_id"],
        "source_plan_sha256": source_plan["plan_sha256"],
    }
    record_core_operation_refresh_event(
        source_task.task_id, expected_attempt=claimed.attempt,
        actor="handoff-source-worker",
        event_type="core_operation_candidates_refreshed",
        payload={
            "refresh_key": f"{source_task.task_id}:{claimed.attempt}",
            "status": "completed", "engagement_id": engagement.engagement_id,
            "source_task_id": source_task.task_id, "source_attempt": claimed.attempt,
            "source_plan_id": source_plan["plan_id"],
            "source_plan_sha256": source_plan["plan_sha256"],
            "candidates": [candidate],
        },
    )
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={
            "inputs": {"target": "198.51.100.41"},
            "source_feedback": source_feedback,
        },
        plan={
            "engagement_id": engagement.engagement_id,
            "selected_operation": "network.service_inventory",
            "entry_point": "network_target", "status": "ready_for_analysis",
            "missing_prerequisites": [], "stealth_strategy": {},
            "stealth_strategy_version": 1, "verified_evidence": [],
            "expected_evidence": ["network.services"],
        },
        created_by="operator",
    )
    task = create_task(
        engagement_id=engagement.engagement_id, task_type="core_operation",
        target="198.51.100.41", action="active_scanning", tool_id="nmap",
        idempotency_key="handoff-target-task", created_by="operator",
        input_data={
            "aptt_core_operation": {
                "plan_id": saved["plan_id"], "plan_sha256": saved["plan_sha256"],
                "operation_id": saved["operation_id"], "entry_point": saved["entry_point"],
            },
            "operator_inputs": {"target": "198.51.100.41"},
            "verified_evidence": [], "expected_evidence": ["network.services"],
            "source_feedback": source_feedback,
        },
        third_party=False,
    )
    first = record_core_operation_handoff(
        engagement.engagement_id, plan_id=saved["plan_id"], task_id=task.task_id,
        idempotency_key="handoff-lifecycle-key", created_by="operator",
        source_feedback=source_feedback,
    )
    second = record_core_operation_handoff(
        engagement.engagement_id, plan_id=saved["plan_id"], task_id=task.task_id,
        idempotency_key="handoff-retry-with-different-key", created_by="operator",
        source_feedback=source_feedback,
    )
    assert first["duplicate"] is False
    assert second["duplicate"] is True
    assert second["handoff_id"] == first["handoff_id"]
    listed = list_core_operation_handoffs(engagement.engagement_id)
    assert len(listed) == 1
    assert listed[0]["task_id"] == task.task_id
    assert listed[0]["source_task_id"] == source_task.task_id
    assert listed[0]["source_attempt"] == claimed.attempt
    assert listed[0]["source_candidate_key"] == candidate["candidate_key"]
    assert listed[0]["resume_supported"] is True
    assert listed[0]["automatic_execution"] is False
    complete_history = list_all_engagement_core_operation_handoffs(
        engagement.engagement_id
    )
    assert [item["handoff_id"] for item in complete_history] == [
        first["handoff_id"]
    ]


def test_core_handoff_history_uses_compound_keyset_and_fails_closed(monkeypatch) -> None:
    from vre import storage

    timestamps = [
        (datetime(2026, 12, 23, tzinfo=UTC) - timedelta(minutes=index)).isoformat()
        for index in range(501)
    ]
    requested: list[tuple[str | None, str | None]] = []

    def fake_page(
        _engagement_id,
        *,
        plan_id=None,
        limit=100,
        before_created_at=None,
        before_handoff_id=None,
    ):
        cursor = (
            before_created_at.isoformat() if before_created_at else None,
            before_handoff_id,
        )
        requested.append(cursor)
        start = 0 if before_created_at is None else timestamps.index(
            before_created_at.isoformat()
        ) + 1
        return [
            {
                "handoff_id": f"handoff-{index}",
                "created_at": timestamps[index],
            }
            for index in range(start, min(start + limit, len(timestamps)))
        ]

    monkeypatch.setattr(storage, "list_core_operation_handoffs", fake_page)
    history = storage.list_all_engagement_core_operation_handoffs(
        "engagement-test", max_events=1_000
    )
    assert len(history) == 501
    assert history[0]["handoff_id"] == "handoff-0"
    assert history[-1]["handoff_id"] == "handoff-500"
    assert requested == [
        (None, None),
        (timestamps[499], "handoff-499"),
    ]

    requested.clear()

    def overflow_page(
        _engagement_id,
        *,
        plan_id=None,
        limit=100,
        before_created_at=None,
        before_handoff_id=None,
    ):
        if before_created_at is None:
            return [
                {"handoff_id": f"handoff-{index}", "created_at": timestamps[0]}
                for index in range(limit)
            ]
        return [{"handoff_id": "overflow", "created_at": timestamps[-1]}]

    monkeypatch.setattr(storage, "list_core_operation_handoffs", overflow_page)
    with pytest.raises(ValueError, match="exceeds the 2-event safety bound"):
        storage.list_all_engagement_core_operation_handoffs(
            "engagement-test", max_events=2
        )


def test_campaign_stage_progress_requires_explicit_transitions_and_keeps_history() -> None:
    project = create_project("Stage progress")
    engagement = create_engagement(project.project_id, "Campaign stage progress")
    initial = list_engagement_stage_progress(engagement.engagement_id)
    assert len(initial) == 12
    assert {item.status for item in initial} == {"not_started"}
    assert initial[0].stage_id == "engagement_setup"

    started = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start",
        actor="analyst", reason="Begin external asset discovery",
    )
    assert started.status == "in_progress"
    assert started.visit_count == 1
    assert started.started_at is not None
    repeated_start = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start",
        actor="analyst", reason="Repeated start must be idempotent",
    )
    assert repeated_start.visit_count == 1

    completed = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "complete",
        actor="analyst", reason="Evidence review completed",
    )
    assert completed.status == "completed"
    assert completed.completed_at is not None

    reopened = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start",
        actor="analyst", reason="Revisit after new evidence",
    )
    assert reopened.status == "in_progress"
    assert reopened.visit_count == 2
    assert reopened.completed_at is None

    events = list_engagement_stage_events(
        engagement.engagement_id, "external_reconnaissance"
    )
    assert [event.event_type for event in events] == [
        "started", "completed", "reopened"
    ]
    assert [event.new_status for event in events] == [
        "in_progress", "completed", "in_progress"
    ]


def test_campaign_stage_progress_rejects_invalid_transitions_and_closed_engagement() -> None:
    project = create_project("Stage progress validation")
    engagement = create_engagement(project.project_id, "Validation")
    with pytest.raises(ValueError, match="Unknown assessment stage"):
        transition_engagement_stage(engagement.engagement_id, "not-a-stage", "start")
    with pytest.raises(ValueError, match="Cannot complete"):
        transition_engagement_stage(
            engagement.engagement_id, "reporting", "complete"
        )
    set_engagement_status(engagement.engagement_id, "closed")
    with pytest.raises(ValueError, match="Only active engagements"):
        transition_engagement_stage(
            engagement.engagement_id, "reporting", "start"
        )



def test_engagement_active_stage_is_persisted_and_validated() -> None:
    project = create_project("Active stage persistence")
    engagement = create_engagement(project.project_id, "Active stage")
    selected = set_engagement_active_stage(
        engagement.engagement_id, "vulnerability_research"
    )
    assert selected.active_stage_id == "vulnerability_research"
    assert get_engagement(engagement.engagement_id).active_stage_id == (
        "vulnerability_research"
    )
    with pytest.raises(ValueError, match="Unknown assessment stage"):
        set_engagement_active_stage(engagement.engagement_id, "invalid")
    set_engagement_status(engagement.engagement_id, "closed")
    with pytest.raises(ValueError, match="Only an active Engagement"):
        set_engagement_active_stage(engagement.engagement_id, "reporting")




def test_campaign_discovery_snapshots_are_immutable_deduplicated_and_engagement_scoped() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.storage import _connect, save_campaign_discovery_snapshot

    project = create_project("Persistent campaign Discovery")
    engagement = create_engagement(project.project_id, "Discovery snapshot history")
    other_engagement = create_engagement(project.project_id, "Other Discovery history")
    initial_payload = {
        "engagement_id": engagement.engagement_id,
        "summary": {"asset_count": 2, "coverage_gap_count": 1},
        "next_actions": [{"operation_id": "network.inventory", "automatic_execution": False}],
    }

    first = save_campaign_discovery_snapshot(
        engagement.engagement_id, initial_payload, created_by="operator"
    )
    assert first["revision"] == 1
    assert first["duplicate"] is False
    assert len(first["snapshot_sha256"]) == 64
    latest = get_latest_campaign_discovery_snapshot(engagement.engagement_id)
    assert latest["snapshot"] == initial_payload
    assert get_campaign_discovery_snapshot(
        other_engagement.engagement_id, str(first["snapshot_id"])
    ) is None

    duplicate = save_campaign_discovery_snapshot(
        engagement.engagement_id, initial_payload, created_by="operator"
    )
    assert duplicate["snapshot_id"] == first["snapshot_id"]
    assert duplicate["revision"] == 1
    assert duplicate["duplicate"] is True

    changed_payload = {
        **initial_payload,
        "summary": {"asset_count": 3, "coverage_gap_count": 2},
    }
    second = save_campaign_discovery_snapshot(
        engagement.engagement_id, changed_payload, created_by="worker"
    )
    assert second["revision"] == 2
    assert second["snapshot_id"] != first["snapshot_id"]
    assert second["snapshot_sha256"] != first["snapshot_sha256"]
    assert [item["revision"] for item in list_campaign_discovery_snapshots(
        engagement.engagement_id
    )] == [2, 1]

    with pytest.raises(DBAPIError, match="append-only"):
        with _connect() as connection:
            connection.execute(
                "UPDATE campaign_discovery_snapshots SET created_by = ? WHERE snapshot_id = ?",
                ("tampered", first["snapshot_id"]),
            )
    with pytest.raises(DBAPIError, match="append-only"):
        with _connect() as connection:
            connection.execute(
                "DELETE FROM campaign_discovery_snapshots WHERE snapshot_id = ?",
                (first["snapshot_id"],),
            )

    set_engagement_status(engagement.engagement_id, "closed")
    with pytest.raises(ValueError, match="active Engagement"):
        save_campaign_discovery_snapshot(
            engagement.engagement_id,
            {**changed_payload, "summary": {"asset_count": 4}},
        )

def test_campaign_stage_event_history_is_append_only() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.storage import _connect

    project = create_project("Immutable stage history")
    engagement = create_engagement(project.project_id, "Immutable stage events")
    transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start"
    )
    event = list_engagement_stage_events(engagement.engagement_id)[0]

    with pytest.raises(DBAPIError, match="append-only"):
        with _connect() as connection:
            connection.execute(
                "UPDATE engagement_stage_events SET reason = ? WHERE event_id = ?",
                ("tampered", event.event_id),
            )

    with pytest.raises(DBAPIError, match="append-only"):
        with _connect() as connection:
            connection.execute(
                "DELETE FROM engagement_stage_events WHERE event_id = ?",
                (event.event_id,),
            )

    assert len(list_engagement_stage_events(engagement.engagement_id)) == 1



def test_campaign_stage_progress_is_complete_idempotent_and_reopenable() -> None:
    project = create_project("Campaign stage progress lifecycle")
    engagement = create_engagement(project.project_id, "Campaign stage progress lifecycle")

    initial = list_engagement_stage_progress(engagement.engagement_id)
    assert len(initial) == 12
    assert {item.status for item in initial} == {"not_started"}
    assert initial[0].stage_id == "engagement_setup"
    assert initial[-1].stage_id == "reporting"

    transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start",
        actor="operator", reason="Begin discovery",
    )
    repeated = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start",
        actor="operator", reason="Repeated command must be idempotent",
    )
    assert repeated.status == "in_progress"
    assert repeated.visit_count == 1
    assert len(list_engagement_stage_events(
        engagement.engagement_id, "external_reconnaissance"
    )) == 1

    completed = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "complete",
    )
    assert completed.status == "completed"
    reopened = transition_engagement_stage(
        engagement.engagement_id, "external_reconnaissance", "start",
        reason="New evidence arrived",
    )
    assert reopened.status == "in_progress"
    assert reopened.visit_count == 2
    assert reopened.completed_at is None

    skipped = transition_engagement_stage(
        engagement.engagement_id, "reporting", "skip",
        reason="No report requested",
    )
    assert skipped.status == "skipped"
    assert skipped.skipped_at is not None
    history = list_engagement_stage_events(engagement.engagement_id)
    assert [item.event_type for item in history] == [
        "started", "completed", "reopened", "skipped"
    ]


def test_task_queue_overview_reports_exact_status_tool_and_expired_lease_counts():
    from vre import storage

    project = create_project("Queue overview")
    engagement = create_engagement(
        project.project_id, "Queue health", operating_mode="manual",
        scope_mode="unscoped", execution_impact_profile="active",
    )
    def new_task(key, tool):
        return create_task(
            engagement_id=engagement.engagement_id,
            task_type="network_discovery",
            target="198.51.100.80",
            action=ScopeAction.ACTIVE_SCANNING,
            tool_id=tool,
            idempotency_key=key,
            created_by="queue-test",
            third_party=False,
        )

    waiting = new_task("queue-waiting", "nmap")
    queued = new_task("queue-queued", "nmap")
    blocked = new_task("queue-blocked", "httpx")
    running = new_task("queue-running", "nmap")
    transition_task_record(queued.task_id, TaskAction.OPERATOR_START, actor="operator")
    transition_task_record(blocked.task_id, TaskAction.OPERATOR_START, actor="operator")
    transition_task_record(blocked.task_id, TaskAction.BLOCK, actor="operator")
    transition_task_record(running.task_id, TaskAction.OPERATOR_START, actor="operator")
    transition_task_record(
        running.task_id, TaskAction.DISPATCH, actor="queue-worker",
        worker_id="queue-worker", lease_seconds=5,
    )
    expired_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    with storage._connect() as connection:
        connection.execute(
            "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
            (expired_at, running.task_id),
        )

    overview = get_task_queue_overview(engagement.engagement_id)

    assert overview["total_tasks"] == 4
    assert overview["waiting_for_operator"] == 1
    assert overview["queue_depth"] == 1
    assert overview["running"] == 1
    assert overview["expired_leases"] == 1
    assert overview["counts"]["blocked"] == 1
    tools = {item["tool_id"]: item["counts"] for item in overview["by_tool"]}
    assert tools["nmap"]["awaiting_operator"] == 1
    assert tools["nmap"]["queued"] == 1
    assert tools["httpx"]["blocked"] == 1
    assert overview["oldest_queued_age_seconds"] is not None

    transition_task_record(
        waiting.task_id, TaskAction.CANCEL, actor="queue-test-cleanup"
    )
    transition_task_record(
        queued.task_id, TaskAction.CANCEL, actor="queue-test-cleanup"
    )
    with storage._connect() as connection:
        connection.execute(
            "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
            ((datetime.now(UTC) + timedelta(minutes=5)).isoformat(), running.task_id),
        )
    transition_task_record(
        running.task_id, TaskAction.FAIL, actor="queue-worker",
        worker_id="queue-worker", expected_attempt=1,
        error="Queue overview test cleanup.",
    )


def test_task_retry_requires_acknowledgement_reason_and_active_engagement():
    project = create_project("Reviewed retry")
    engagement = create_engagement(
        project.project_id, "Retry safety", operating_mode="manual",
        scope_mode="unscoped", execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.91",
        action=ScopeAction.ACTIVE_SCANNING,
        tool_id="nmap",
        idempotency_key="reviewed-retry-001",
        created_by="operator",
        third_party=False,
    )
    transition_task_record(task.task_id, TaskAction.OPERATOR_START, actor="operator")
    transition_task_record(task.task_id, TaskAction.DISPATCH, actor="worker")
    transition_task_record(
        task.task_id, TaskAction.FAIL, actor="worker", error="timeout"
    )

    with pytest.raises(ValueError, match="explicit acknowledgement"):
        transition_task_record(task.task_id, TaskAction.RETRY, actor="operator")
    with pytest.raises(ValueError, match="operator reason"):
        transition_task_record(
            task.task_id, TaskAction.RETRY, actor="operator",
            retry_acknowledged=True,
        )

    retried = transition_task_record(
        task.task_id, TaskAction.RETRY, actor="operator",
        retry_acknowledged=True,
        retry_reason="Reviewed timeout and partial output; retrying deliberately.",
    )
    assert retried.status.value == "queued"
    assert retried.started_at is None
    assert retried.finished_at is None
    retry_event = list_task_events(task.task_id)[-1]
    assert retry_event.payload["acknowledge_uncertain"] is True
    assert retry_event.payload["retry_reason"].startswith("Reviewed timeout")
    assert retry_event.payload["previous_attempt"] == 1
    transition_task_record(task.task_id, TaskAction.CANCEL, actor="operator")
