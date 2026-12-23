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


def test_resolve_worker_feedback_candidate_requires_current_exact_candidate() -> None:
    from vre.core.campaign_discovery import resolve_worker_feedback_candidate

    event = {
        "event_id": 1,
        "task_id": "source-task",
        "task_type": "core_operation",
        "task_status": "succeeded",
        "task_attempt": 3,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": "source-task",
            "source_attempt": 3,
            "source_plan_id": "source-plan",
            "source_plan_sha256": "a" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "candidate-1",
                "operation_id": "source.dependency_review",
                "entry_point": "source_repository",
            }],
        },
    }

    resolved = resolve_worker_feedback_candidate(
        engagement_id=ENGAGEMENT,
        source_task_id="source-task",
        source_attempt=3,
        candidate_key="candidate-1",
        operation_id="source.dependency_review",
        entry_point="source_repository",
        events=[event],
    )
    assert resolved == {
        "source_task_id": "source-task",
        "source_attempt": 3,
        "source_plan_id": "source-plan",
        "source_plan_sha256": "a" * 64,
        "candidate_key": "candidate-1",
    }

    with pytest.raises(ValueError, match="latest successful Task attempt"):
        resolve_worker_feedback_candidate(
            engagement_id=ENGAGEMENT,
            source_task_id="source-task",
            source_attempt=2,
            candidate_key="candidate-1",
            operation_id="source.dependency_review",
            entry_point="source_repository",
            events=[event],
        )


def test_current_worker_feedback_events_rejects_stale_or_untrusted_rows() -> None:
    from vre.core.campaign_discovery import current_worker_feedback_events

    valid = {
        "task_id": "task-current",
        "task_type": "core_operation",
        "task_status": "succeeded",
        "task_attempt": 2,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": "task-current",
            "source_attempt": 2,
            "status": "completed",
        },
    }
    events = [
        valid,
        {
            **valid,
            "payload": {**valid["payload"], "source_attempt": 1},
        },
        {**valid, "task_status": "failed"},
        {**valid, "task_type": "manual"},
        {**valid, "payload": {**valid["payload"], "engagement_id": "foreign"}},
        {**valid, "task_attempt": True},
    ]

    assert current_worker_feedback_events(
        engagement_id=ENGAGEMENT, events=events
    ) == [{
        "task_id": "task-current",
        "event_type": "core_operation_candidates_refreshed",
        "payload": valid["payload"],
    }]

    older = {
        **valid,
        "event_id": 10,
        "payload": {**valid["payload"], "revision": "older"},
    }
    newer = {
        **valid,
        "event_id": 11,
        "payload": {**valid["payload"], "revision": "newer"},
    }
    latest = current_worker_feedback_events(
        engagement_id=ENGAGEMENT, events=[newer, older]
    )
    assert len(latest) == 1
    assert latest[0]["payload"]["revision"] == "newer"

    empty_revision = {
        **newer,
        "event_id": 12,
        "payload": {**newer["payload"], "candidates": []},
    }
    cleared = current_worker_feedback_events(
        engagement_id=ENGAGEMENT, events=[empty_revision, older]
    )
    assert len(cleared) == 1
    assert cleared[0]["payload"]["candidates"] == []


def test_campaign_discovery_requires_engagement_identity() -> None:
    with pytest.raises(ValueError, match="Engagement identifier"):
        build_campaign_discovery_snapshot(
            engagement={},
            assets=[],
            observations=[],
            relationships=[],
        )



def test_campaign_discovery_binds_asset_to_operation_inputs_and_prerequisites() -> None:
    result = _build()
    action = next(
        item for item in result["next_actions"]
        if item["operation_id"] == "network.service_inventory"
    )

    assert action["asset_value"] == "192.0.2.10"
    assert action["inputs"]["entry_point"] == "ip"
    assert action["inputs"]["target"] == "192.0.2.10"
    assert action["required_inputs"][0]["key"] == "target"
    assert action["planner_status"] == "ready_for_analysis"
    assert action["missing_prerequisites"] == []
    assert action["expected_evidence"] == ["network.hosts", "network.services"]
    assert action["automatic_task_creation"] is False
    assert action["automatic_execution"] is False



def test_campaign_discovery_keeps_asset_operation_inputs_isolated() -> None:
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[
            _asset(ASSET_IP, "ip_address", "192.0.2.10"),
            _asset("asset-00000000-0000-0000-0000-000000000003",
                   "ip_address", "192.0.2.11"),
        ],
        observations=[],
        relationships=[],
    )

    targets = {
        item["asset_value"]: item["inputs"]["target"]
        for item in result["next_actions"]
        if item["operation_id"] == "network.service_inventory"
    }
    assert targets == {
        "192.0.2.10": "192.0.2.10",
        "192.0.2.11": "192.0.2.11",
    }


def test_campaign_discovery_only_promotes_context_bound_verified_evidence() -> None:
    matching = _build(
        verified_evidence={
            "network.services": {
                "resolver": "test_resolver",
                "sources": [{"target": "192.0.2.10"}],
            }
        }
    )
    action = next(
        item for item in matching["next_actions"]
        if item["operation_id"] == "network.service_inventory"
    )
    assert action["verified_evidence"][0]["key"] == "network.services"
    assert matching["summary"]["verified_evidence_category_count"] == 1

    mismatched = _build(
        verified_evidence={
            "network.services": {
                "resolver": "test_resolver",
                "sources": [{"target": "192.0.2.99"}],
            }
        }
    )
    mismatched_action = next(
        item for item in mismatched["next_actions"]
        if item["operation_id"] == "network.service_inventory"
    )
    assert mismatched_action["verified_evidence"] == []



def test_campaign_discovery_prefers_declared_entry_point_order_for_ambiguous_assets() -> None:
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[_asset(
            "asset-00000000-0000-0000-0000-000000000004",
            "web_api",
            "https://api.example.test",
        )],
        observations=[],
        relationships=[],
    )
    action = next(
        item for item in result["next_actions"]
        if item["operation_id"] == "web.endpoint_inventory"
    )

    assert action["matched_entry_points"] == [
        "graphql_schema", "openapi_schema", "web_url"
    ]
    assert action["inputs"]["entry_point"] == "web_url"
    assert action["required_inputs"][0]["key"] == "base_url"
    assert "base_url" not in action["inputs"]


def test_campaign_discovery_explains_missing_evidence_provider_and_inputs() -> None:
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[_asset(
            "asset-00000000-0000-0000-0000-000000000005",
            "source_repository",
            "https://example.test/repository.git",
        )],
        observations=[],
        relationships=[],
    )
    action = next(
        item for item in result["next_actions"]
        if item["operation_id"] == "source.dependency_review"
    )
    request = next(
        item for item in action["evidence_requests"]
        if item["key"] == "source.components"
    )
    provider = next(
        item for item in request["provider_candidates"]
        if item["operation_id"] == "source.sbom_import"
    )
    assert request["status"] == "provider_available"
    assert provider["phase"] == "external_reconnaissance"
    assert provider["missing_inputs"] == ["source_ref"]
    coverage = result["coverage"][0]
    assert coverage["operation_prerequisite_gap_count"] >= 1
    assert any(
        gap["operation_id"] == "source.dependency_review"
        and gap["kind"] == "evidence"
        and gap["key"] == "source.components"
        for gap in coverage["operation_prerequisite_gaps"]
    )
    assert result["summary"]["operation_prerequisite_gap_count"] >= 1
    assert coverage["status"] in {"partial", "assessed_with_gaps"}
    assert action["automatic_task_creation"] is False
    assert action["automatic_execution"] is False



def test_worker_feedback_branches_are_replanned_against_current_evidence() -> None:
    from vre.core.campaign_discovery import build_worker_feedback_candidates
    from vre.core.operations import build_campaign_operation_candidates

    task_id = "task-00000000-0000-0000-0000-000000000099"
    engagement = {
        "engagement_id": ENGAGEMENT,
        "assessment_profile": "black_box",
        "operating_mode": "manual",
        "execution_impact_profile": "passive",
        "scope_mode": "scoped",
    }
    event = {
        "task_id": task_id,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": task_id,
            "source_attempt": 1,
            "source_plan_id": "plan-00000000-0000-0000-0000-000000000099",
            "source_plan_sha256": "c" * 64,
            "status": "completed",
            "source_input_bindings": {
                "source_ref": {
                    "value": "sbom://engagement/components",
                    "asset_types": ["sbom_document"],
                },
            },
            "candidates": [{
                "candidate_key": "source-follow-up",
                "operation_id": "source.dependency_review",
                "entry_point": "source_repository",
                "phase": "vulnerability_research",
                "status": "needs_prerequisites",
                "missing_prerequisites": [
                    {"kind": "input", "key": "stale.worker.input"}
                ],
                "suggested_branches": [{
                    "branch_type": "backward",
                    "operation": {
                        "operation_id": "source.sbom_import",
                        "provider_missing_inputs": ["stale.input.from.worker"],
                        "provider_missing_evidence": ["stale.evidence.from.worker"],
                    },
                }],
                "forward_candidates": [{
                    "operation_id": "source.dependency_review",
                    "title": "Dependency review",
                    "phase": "vulnerability_research",
                }],
            }],
        },
    }
    verified = {}
    actions = build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[event],
        engagement=engagement,
        verified_evidence=verified,
    )
    branch = next(item for item in actions if item["kind"] == "worker_feedback_branch")
    expected = build_campaign_operation_candidates(
        engagement=engagement,
        inputs_by_operation={
            "source.sbom_import": {
                "entry_point": branch["inputs"]["entry_point"],
                "source_ref": "sbom://engagement/components",
            }
        },
        verified_evidence=verified,
    )
    expected_branch = next(
        item for item in expected["candidates"]
        if item["operation_id"] == "source.sbom_import"
        and item["entry_point"] == branch["inputs"]["entry_point"]
    )
    expected_parent = build_campaign_operation_candidates(
        engagement=engagement,
        inputs_by_operation={
            "source.dependency_review": {"entry_point": "source_repository"}
        },
        verified_evidence=verified,
    )
    expected_parent_candidate = next(
        item for item in expected_parent["candidates"]
        if item["operation_id"] == "source.dependency_review"
        and item["entry_point"] == "source_repository"
    )
    parent = next(
        item for item in actions if item["kind"] == "worker_feedback_candidate"
    )

    assert parent["planner_status"] == expected_parent_candidate["status"]
    assert "stale.worker.input" not in str(parent["missing_prerequisites"])
    assert parent["suggested_branches"] == expected_parent_candidate["suggested_branches"]
    assert parent["forward_candidates"] == (
        expected_parent_candidate["forward_candidates"]
        or [{
            "operation_id": "source.dependency_review",
            "title": "Dependency review",
            "phase": "vulnerability_research",
        }]
    )
    assert branch["inputs"]["source_ref"] == "sbom://engagement/components"
    assert branch["planner_status"] == expected_branch["status"]
    assert branch["missing_prerequisites"] == expected_branch["missing_prerequisites"]
    assert branch["verified_evidence"] == expected_branch["plan"]["verified_evidence"]
    assert branch["suggested_branches"] == expected_branch["suggested_branches"]
    assert branch["forward_candidates"] == expected_branch["forward_candidates"]
    assert "stale.input.from.worker" not in str(branch["missing_prerequisites"])
    assert "stale.evidence.from.worker" not in str(branch["evidence_requests"])
    assert branch["automatic_task_creation"] is False
    assert branch["automatic_execution"] is False


def test_worker_feedback_events_become_reviewable_campaign_follow_ups() -> None:
    from vre.core.campaign_discovery import build_worker_feedback_candidates

    event = {
        "task_id": "task-00000000-0000-0000-0000-000000000010",
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": "task-00000000-0000-0000-0000-000000000010",
            "source_attempt": 2,
            "source_plan_id": "plan-00000000-0000-0000-0000-000000000010",
            "source_plan_sha256": "a" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "candidate-1",
                "operation_id": "source.dependency_review",
                "title": "Source and dependency review",
                "domain": "source",
                "phase": "vulnerability_research",
                "entry_point": "source_repository",
                "status": "needs_prerequisites",
                "missing_prerequisites": [{"kind": "evidence", "key": "source.components"}],
                "operator_input_requests": [],
                "suggested_branches": [{
                    "branch_type": "backward",
                    "operation": {
                        "operation_id": "source.sbom_import",
                        "title": "Import source/SBOM inventory",
                        "phase": "external_reconnaissance",
                        "provider_missing_inputs": ["source_ref"],
                        "provider_missing_evidence": [],
                    },
                }],
                "forward_candidates": [],
                "expected_evidence": ["source.dependencies"],
            }],
        },
    }
    actions = build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[event],
        current_attempts={"task-00000000-0000-0000-0000-000000000010": 2},
    )
    assert len(actions) == 2
    action = next(item for item in actions if item["kind"] == "worker_feedback_candidate")
    branch = next(item for item in actions if item["kind"] == "worker_feedback_branch")
    assert branch["operation_id"] == "source.sbom_import"
    assert branch["branch_type"] == "backward"
    assert branch["parent_operation_id"] == "source.dependency_review"
    assert branch["automatic_task_creation"] is False
    assert branch["automatic_execution"] is False
    assert action["kind"] == "worker_feedback_candidate"
    assert action["inputs"] == {"entry_point": "source_repository"}
    assert action["evidence_requests"][0]["provider_candidates"][0]["missing_inputs"] == [
        "source_ref"
    ]
    assert action["worker_feedback"]["source_attempt"] == 2
    assert action["automatic_task_creation"] is False
    assert action["automatic_execution"] is False

    stale = {
        **event,
        "payload": {**event["payload"], "source_attempt": 1},
    }
    foreign = {
        **event,
        "payload": {**event["payload"], "engagement_id": "other-engagement"},
    }
    assert build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[stale, foreign],
        current_attempts={"task-00000000-0000-0000-0000-000000000010": 2},
    ) == []


def test_campaign_discovery_does_not_advertise_unavailable_evidence_providers() -> None:
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[_asset(
            "asset-00000000-0000-0000-0000-000000000031",
            "source_repository",
            "https://example.test/repository.git",
        )],
        observations=[],
        relationships=[],
        registry=({
            "operation_id": "source.dependency_review",
            "title": "Source and dependency review",
            "domain": "source",
            "phase": "vulnerability_research",
            "entry_points": ("source_repository",),
            "assessment_profiles": ("black_box",),
            "prerequisites": ({
                "kind": "evidence",
                "key": "source.components",
                "description": "A normalized source component inventory.",
                "providers": ("source.unavailable_provider",),
            },),
            "expected_evidence": ("source.dependencies",),
        },),
    )
    action = result["next_actions"][0]
    request = next(
        item for item in action["evidence_requests"]
        if item["key"] == "source.components"
    )

    assert request["status"] == "operator_evidence_required"
    assert request["provider_candidates"] == []


def test_worker_feedback_does_not_invent_missing_evidence_providers() -> None:
    from vre.core.campaign_discovery import build_worker_feedback_candidates

    task_id = "task-00000000-0000-0000-0000-000000000131"
    actions = build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[{
            "task_id": task_id,
            "event_type": "core_operation_candidates_refreshed",
            "payload": {
                "engagement_id": ENGAGEMENT,
                "source_task_id": task_id,
                "source_attempt": 1,
                "source_plan_id": "plan-00000000-0000-0000-0000-000000000131",
                "source_plan_sha256": "d" * 64,
                "status": "completed",
                "candidates": [{
                    "candidate_key": "source-follow-up-no-provider",
                    "operation_id": "source.dependency_review",
                    "entry_point": "source_repository",
                    "phase": "vulnerability_research",
                    "status": "needs_prerequisites",
                    "suggested_branches": [],
                    "forward_candidates": [],
                }],
            },
        }],
    )
    action = next(
        item for item in actions if item["kind"] == "worker_feedback_candidate"
    )
    request = next(
        item for item in action["evidence_requests"]
        if item["key"] == "source.components"
    )

    assert request["status"] == "operator_evidence_required"
    assert request["provider_candidates"] == []



def test_campaign_discovery_projects_all_persisted_stage_progress() -> None:
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
            "active_stage_id": "reporting",
        },
        assets=[],
        observations=[],
        relationships=[],
        stage_progress=[
            {
                "stage_id": "external_reconnaissance",
                "status": "completed",
                "visit_count": 2,
            },
            {
                "stage_id": "vulnerability_research",
                "status": "in_progress",
                "visit_count": 1,
            },
        ],
    )

    assert result["active_stage_id"] == "reporting"
    assert len(result["stage_progress"]) == 12
    by_stage = {item["stage_id"]: item for item in result["stage_progress"]}
    assert by_stage["external_reconnaissance"]["status"] == "completed"
    assert by_stage["external_reconnaissance"]["visit_count"] == 2
    assert by_stage["vulnerability_research"]["status"] == "in_progress"
    assert by_stage["reporting"]["status"] == "not_started"
    assert result["summary"]["completed_stage_count"] == 1
    assert result["summary"]["in_progress_stage_count"] == 1


def test_worker_feedback_uses_joined_current_task_attempt_when_snapshot_is_omitted() -> None:
    from vre.core.campaign_discovery import build_worker_feedback_candidates

    task_id = "task-00000000-0000-0000-0000-000000000141"
    event = {
        "task_id": task_id,
        "task_attempt": 2,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": task_id,
            "source_attempt": 1,
            "source_plan_id": "plan-00000000-0000-0000-0000-000000000141",
            "source_plan_sha256": "e" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "stale-source-follow-up",
                "operation_id": "source.dependency_review",
                "entry_point": "source_repository",
                "phase": "vulnerability_research",
                "status": "needs_prerequisites",
            }],
        },
    }

    assert build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[event],
    ) == []



@pytest.mark.parametrize(
    ("asset_type", "expected_domain"),
    [
        ("mobile_application", "mobile"),
        ("wifi", "wireless"),
        ("bluetooth", "wireless"),
        ("cloud_resource", "cloud"),
        ("container_image", "container"),
        ("database_instance", "database"),
        ("firmware_image", "iot_firmware"),
        ("network_appliance", "network_appliance"),
    ],
)
def test_campaign_discovery_distinguishes_known_domain_from_missing_operation(
    asset_type: str, expected_domain: str
) -> None:
    asset_id = f"asset-{asset_type}"
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[_asset(asset_id, asset_type, f"sample-{asset_type}")],
        observations=[{
            "observation_id": f"observation-{asset_type}",
            "engagement_id": ENGAGEMENT,
            "asset_id": asset_id,
            "source": "operator_inventory",
            "source_ref": f"inventory:{asset_type}",
            "confidence": "high",
            "observed_at": "2026-12-22T10:00:00+00:00",
            "details": {"platform": "Linux"},
        }],
        relationships=[],
        registry=(),
    )

    node = result["attack_surface"]["nodes"][0]
    coverage = result["coverage"][0]
    assert node["domain"] == expected_domain
    assert node["classification_status"] == "classified"
    assert coverage["gap_type"] == "no_registered_operation_for_entry_point"
    assert coverage["status"] == "not_assessed"
    assert coverage["missing_evidence"] == [
        "select a supported operation or import additional domain-specific evidence"
    ]
    assert result["summary"]["unsupported_asset_count"] == 1



def test_campaign_discovery_uses_provenance_bound_domain_for_generic_asset() -> None:
    asset_id = "asset-generic-device"
    result = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=[_asset(asset_id, "device", "operator-device-1")],
        observations=[{
            "observation_id": "observation-domain-hint",
            "engagement_id": ENGAGEMENT,
            "asset_id": asset_id,
            "source": "operator_inventory",
            "source_ref": "inventory:asset-domain",
            "confidence": "medium",
            "observed_at": "2026-12-22T10:00:00+00:00",
            "details": {"asset_domain": "wireless"},
        }],
        relationships=[],
        registry=(),
    )

    node = result["attack_surface"]["nodes"][0]
    claim = next(
        item for item in node["classification_claims"]
        if item["rule_id"] == "inventory.explicit_asset_domain"
    )
    assert node["domain"] == "wireless"
    assert claim["source_ref"] == "inventory:asset-domain"
    assert claim["observation_id"] == "observation-domain-hint"
    assert claim["confidence"] == "medium"
    assert result["coverage"][0]["gap_type"] == "no_registered_operation_for_entry_point"
    assert result["summary"]["unsupported_asset_count"] == 1


def test_worker_feedback_candidate_projects_matching_live_handoff_and_ignores_mismatches() -> None:
    from vre.core.campaign_discovery import build_worker_feedback_candidates

    task_id = "task-00000000-0000-0000-0000-000000000311"
    event = {
        "task_id": task_id,
        "task_attempt": 2,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": task_id,
            "source_attempt": 2,
            "source_plan_id": "source-plan",
            "source_plan_sha256": "e" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "candidate-exact",
                "operation_id": "source.dependency_review",
                "title": "Dependency review",
                "domain": "source",
                "phase": "vulnerability_research",
                "entry_point": "source_repository",
                "status": "needs_prerequisites",
                "missing_prerequisites": [],
                "suggested_branches": [{
                    "branch_type": "backward",
                    "operation": {
                        "operation_id": "source.sbom_import",
                        "title": "SBOM import",
                        "phase": "external_reconnaissance",
                        "provider_missing_inputs": [],
                        "provider_missing_evidence": [],
                    },
                }],
                "forward_candidates": [],
                "expected_evidence": ["source.dependencies"],
            }],
        },
    }
    handoffs = [
        {
            "handoff_id": "handoff-exact",
            "source_task_id": task_id,
            "source_attempt": 2,
            "source_candidate_key": "candidate-exact",
            "operation_id": "source.dependency_review",
            "entry_point": "source_repository",
            "plan_id": "selected-plan",
            "task_id": "follow-up-task",
            "task_status": "awaiting_operator",
            "task_attempt": 1,
            "tool_id": "operator-review",
            "target": "repo",
            "artifact_count": 0,
            "resume_supported": True,
        },
        {
            "handoff_id": "handoff-wrong-operation",
            "source_task_id": task_id,
            "source_attempt": 2,
            "source_candidate_key": "candidate-exact",
            "operation_id": "source.sbom_import",
            "entry_point": "source_repository",
            "task_id": "wrong-task",
            "task_status": "succeeded",
        },
    ]
    actions = build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[event],
        current_attempts={task_id: 2},
        handoffs=[
            handoffs[0],
            {
                **handoffs[0],
                "handoff_id": "handoff-older",
                "task_id": "older-task",
                "task_status": "succeeded",
                "created_at": "2026-12-20T10:00:00+00:00",
            },
            handoffs[1],
        ],
    )
    action = next(item for item in actions if item["kind"] == "worker_feedback_candidate")
    assert action["lifecycle_status"] == "awaiting_operator"
    assert action["handoff"]["handoff_id"] == "handoff-exact"
    assert action["handoff"]["task_id"] == "follow-up-task"
    assert action["handoff"]["resume_supported"] is True
    branch = next(item for item in actions if item["kind"] == "worker_feedback_branch")
    assert branch["operation_id"] == "source.sbom_import"
    assert branch["handoff"] is None
    assert branch["lifecycle_status"] == "not_handed_off"
    assert action["automatic_task_creation"] is False
    assert action["automatic_execution"] is False



def test_worker_feedback_branch_has_independent_resolvable_lineage() -> None:
    from vre.core.campaign_discovery import (
        build_worker_feedback_candidates,
        resolve_worker_feedback_candidate,
    )
    from vre.core.operations import list_core_operations

    operations = {item["operation_id"]: item for item in list_core_operations()}
    parent_operation = operations["source.dependency_review"]
    branch_operation = operations["source.sbom_import"]
    parent_entry = next(
        value for value in parent_operation["entry_points"] if value != "*"
    )
    branch_entry = (
        parent_entry if parent_entry in branch_operation["entry_points"]
        else next(
            (value for value in branch_operation["entry_points"] if value != "*"),
            "campaign_context",
        )
    )
    task_id = "source-task-branch-lineage"
    event = {
        "event_id": 1,
        "task_id": task_id,
        "task_type": "core_operation",
        "task_status": "succeeded",
        "task_attempt": 1,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": ENGAGEMENT,
            "source_task_id": task_id,
            "source_attempt": 1,
            "source_plan_id": "source-plan",
            "source_plan_sha256": "b" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "parent-candidate",
                "operation_id": "source.dependency_review",
                "entry_point": parent_entry,
                "phase": parent_operation["phase"],
                "status": "needs_prerequisites",
                "suggested_branches": [{
                    "branch_type": "backward",
                    "operation": {
                        "operation_id": "source.sbom_import",
                        "title": branch_operation["title"],
                    },
                }],
                "forward_candidates": [],
            }],
        },
    }
    actions = build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[event],
        registry=list(operations.values()),
    )
    branch = next(item for item in actions if item["kind"] == "worker_feedback_branch")
    feedback = branch["worker_feedback"]
    assert feedback["candidate_key"] != "parent-candidate"
    assert feedback["parent_candidate_key"] == "parent-candidate"
    assert feedback["branch_type"] == "backward"
    assert feedback["branch_operation_id"] == "source.sbom_import"
    assert feedback["branch_entry_point"] == branch_entry

    resolved = resolve_worker_feedback_candidate(
        engagement_id=ENGAGEMENT,
        source_task_id=task_id,
        source_attempt=1,
        candidate_key=feedback["candidate_key"],
        operation_id="source.sbom_import",
        entry_point=branch_entry,
        events=[event],
    )
    assert resolved["candidate_key"] == feedback["candidate_key"]
    assert resolved["parent_candidate_key"] == "parent-candidate"
    assert resolved["branch_type"] == "backward"

    branch_handoff = {
        "handoff_id": "branch-handoff",
        "source_task_id": task_id,
        "source_attempt": 1,
        "source_candidate_key": feedback["candidate_key"],
        "operation_id": "source.sbom_import",
        "entry_point": branch_entry,
        "task_id": "branch-follow-up-task",
        "task_status": "failed",
        "task_attempt": 2,
        "error_text": "Worker exited with a non-zero status.",
    }
    resumed_actions = build_worker_feedback_candidates(
        engagement_id=ENGAGEMENT,
        events=[event],
        registry=list(operations.values()),
        handoffs=[branch_handoff],
    )
    resumed_branch = next(
        item for item in resumed_actions if item["kind"] == "worker_feedback_branch"
    )
    assert resumed_branch["handoff"]["handoff_id"] == "branch-handoff"
    assert resumed_branch["handoff"]["task_attempt"] == 2
    assert resumed_branch["handoff"]["error_text"] == (
        "Worker exited with a non-zero status."
    )
    assert resumed_branch["lifecycle_status"] == "failed"

    with pytest.raises(ValueError, match="branch is no longer present"):
        resolve_worker_feedback_candidate(
            engagement_id=ENGAGEMENT,
            source_task_id=task_id,
            source_attempt=1,
            candidate_key=feedback["candidate_key"],
            operation_id="source.dependency_review",
            entry_point=parent_entry,
            events=[event],
        )

def test_campaign_discovery_projects_cross_domain_operations_and_provider_branches() -> None:
    assets = [
        _asset("asset-mobile", "mobile_application", "com.example.mobile"),
        _asset("asset-wireless", "wifi", "wireless:corp"),
        _asset("asset-endpoint", "windows_host", "host:win-01"),
        _asset("asset-cloud", "cloud_account", "account:1234"),
        _asset("asset-database", "database_instance", "db:prod-01"),
        _asset("asset-firmware", "firmware_image", "firmware:router-01"),
        _asset("asset-appliance", "network_appliance", "appliance:edge-01"),
        _asset("asset-container", "container_instance", "container:api-01"),
        _asset("asset-container-runtime", "container_runtime", "docker-engine:host-01"),
        _asset("asset-image", "container_image", "oci:registry.example/api@sha256:" + "a" * 64),
    ]
    snapshot = build_campaign_discovery_snapshot(
        engagement={
            "engagement_id": ENGAGEMENT,
            "assessment_profile": "gray_box",
            "operating_mode": "manual",
            "execution_impact_profile": "passive",
            "scope_mode": "scoped",
        },
        assets=assets,
        observations=[],
        relationships=[],
    )
    actions = {
        (item["asset_id"], item["operation_id"]): item
        for item in snapshot["next_actions"]
    }
    pairs = [
        ("asset-mobile", "mobile.evidence_intake", "mobile.application_surface_review"),
        ("asset-wireless", "wireless.evidence_intake", "wireless.security_review"),
        ("asset-endpoint", "endpoint.evidence_intake", "endpoint.privilege_boundary_review"),
        ("asset-cloud", "cloud.evidence_intake", "cloud.identity_policy_review"),
        ("asset-database", "database.evidence_intake", "database.access_control_review"),
        ("asset-firmware", "iot.evidence_intake", "iot.firmware_security_review"),
        ("asset-appliance", "network_appliance.evidence_intake",
         "network_appliance.management_review"),
        ("asset-container", "container.evidence_intake",
         "container.runtime_security_review"),
        ("asset-container-runtime", "container.evidence_intake",
         "container.runtime_security_review"),
        ("asset-image", "container.evidence_intake",
         "container.image_supply_chain_review"),
    ]
    for asset_id, intake_id, review_id in pairs:
        intake = actions[(asset_id, intake_id)]
        review = actions[(asset_id, review_id)]
        assert intake["operator_evidence_only"] is True
        assert intake["planner_status"] == "needs_prerequisites"
        assert "evidence_ref" in {
            item["key"] for item in intake["missing_prerequisites"]
        }
        assert review["planner_status"] == "needs_prerequisites"
        assert review["operator_evidence_only"] is True
        assert all(item["provider_candidates"] for item in review["evidence_requests"])
        assert review["automatic_task_creation"] is False
        assert review["automatic_execution"] is False
    assert actions[("asset-container-runtime", "container.runtime_security_review")][
        "inputs"
    ]["asset_ref"] == "docker-engine:host-01"
    assert actions[("asset-image", "container.image_supply_chain_review")][
        "inputs"
    ]["asset_ref"] == "oci:registry.example/api@sha256:" + "a" * 64
    assert snapshot["summary"]["unsupported_asset_count"] == 0
