import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from vre.api.app import app

client = TestClient(app, client=("127.0.0.1", 50000))


def test_api_startup_validates_postgresql_schema() -> None:
    with TestClient(app, client=("127.0.0.1", 50001)) as startup_client:
        response = startup_client.get("/health")
    assert response.status_code == 200


def test_engagement_stealth_strategy_api_updates_with_versioned_history() -> None:
    from vre.storage import create_project

    project = create_project("API stealth strategy lifecycle")
    created = client.post(
        f"/v1/projects/{project.project_id}/engagements",
        json={
            "name": "Visibility assessment",
            "stealth_strategy": {
                "profile": "low_observability",
                "execution_mode": "controlled_validation",
            },
        },
    )
    assert created.status_code == 200
    engagement = created.json()
    assert engagement["stealth_strategy_version"] == 1

    updated = client.put(
        f"/v1/engagements/{engagement['engagement_id']}/stealth-strategy",
        json={
            "strategy": {
                "profile": "controlled_detection_validation",
                "execution_mode": "simulation",
                "expected_telemetry": ["EDR alert"],
            },
            "expected_version": 1,
            "actor": "api-test",
            "change_reason": "Validate expected telemetry in a lab harness",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["stealth_strategy_version"] == 2

    stale = client.put(
        f"/v1/engagements/{engagement['engagement_id']}/stealth-strategy",
        json={
            "strategy": {"profile": "standard"},
            "expected_version": 1,
            "actor": "api-test",
            "change_reason": "Stale version conflict",
        },
    )
    assert stale.status_code == 409

    history = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/stealth-strategy/events"
    )
    assert history.status_code == 200
    assert [item["version"] for item in history.json()["events"]] == [1, 2]


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_parse_endpoint_accepts_pasted_nmap_output(monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    response = client.post(
        "/v1/parse",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.10\n"
                "Host is up (0.00037s latency).\n"
                "PORT   STATE SERVICE VERSION\n"
                "22/tcp open ssh OpenSSH 9.3p1"
            )
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["services"][0]["fingerprint"]["product"] == "OpenSSH"
    assert body["hosts"][0]["latency_ms"] == 0.37
    assert body["evidence_gaps"]
    gap = body["evidence_gaps"][0]
    assert gap["domain"] == "network"
    assert gap["confirmation_status"] == "not_confirmed"
    assert gap["source_type"] == "normalized_scan_report"
    assert gap["required_evidence"]
    assert body["coverage"]["overall_status"] in {"assessed_with_gaps", "assessed"}
    assert body["coverage"]["dimensions"][0]["domain"] == "network"
    assert body["recommendations"][0]["evidence_gap_id"] in {
        item["gap_id"] for item in body["evidence_gaps"]
    }


def test_analyze_endpoint_returns_nuclei_findings() -> None:
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                '{"template-id":"exposed-panel",'
                '"info":{"name":"Exposed panel","severity":"medium"},'
                '"host":"https://192.0.2.44",'
                '"matched-at":"https://192.0.2.44/admin"}'
            )
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["parser"] == "nuclei_json"
    assert body["findings"][0]["title"] == "Exposed panel"


def test_analysis_report_is_available_in_local_history(tmp_path, monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.10\n"
                "PORT   STATE SERVICE VERSION\n"
                "22/tcp open ssh OpenSSH 9.3p1"
            ),
            "format": "nmap",
        },
    )
    assert response.status_code == 200

    history = client.get("/v1/reports")
    assert history.status_code == 200
    reports = history.json()["reports"]
    assert len(reports) == 1

    report = client.get(f"/v1/reports/{reports[0]['id']}")
    assert report.status_code == 200
    assert report.json()["services"][0]["fingerprint"]["product"] == "OpenSSH"


def test_api_report_history_returns_404_for_missing_report() -> None:
    response = client.get("/v1/reports/987654321")
    assert response.status_code == 404



def test_api_can_compare_two_saved_reports(tmp_path, monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    raw_v1 = (
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.3p1"
    )
    raw_v2 = (
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.9p1"
    )
    first = client.post("/v1/analyze", json={"raw_text": raw_v1, "format": "nmap"})
    second = client.post("/v1/analyze", json={"raw_text": raw_v2, "format": "nmap"})
    assert first.status_code == second.status_code == 200

    history = client.get("/v1/reports").json()["reports"]
    old_id, new_id = [item["id"] for item in history[:2]][::-1]
    diff = client.get(f"/v1/reports/{old_id}/compare/{new_id}")

    assert diff.status_code == 200
    assert len(diff.json()["services"]["changed"]) == 1



def test_analyze_endpoint_includes_core_follow_up_recommendations(monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_cves", lambda identifiers: ([], [], [])
    )
    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.88\n"
                "Host is up.\n"
                "PORT   STATE SERVICE\n"
                "8443/tcp open https"
            ),
            "format": "nmap",
            "source_name": "test-nmap-output.txt",
        },
    )

    assert response.status_code == 200
    assert isinstance(response.json()["report_id"], int)
    assert response.json()["source_name"] == "test-nmap-output.txt"
    assert len(response.json()["source_sha256"]) == 64
    recommendations = response.json()["recommendations"]
    assert recommendations
    assert recommendations[0]["tool"] == "nmap"
    assert recommendations[0]["command"] == (
        "nmap -sV --version-light -p T:8443 192.0.2.88"
    )
    assert recommendations[0]["status"] == "suggested"


def test_recommendation_status_endpoint_persists_status(tmp_path, monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.90\n"
                "PORT   STATE SERVICE\n"
                "22/tcp open ssh"
            ),
            "format": "nmap",
        },
    )
    assert response.status_code == 200
    recommendation = response.json()["recommendations"][0]
    recommendation_id = recommendation["recommendation_id"]

    updated = client.put(
        f"/v1/recommendations/{recommendation_id}/status",
        json={"status": "executed"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "executed"

    repeated = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.90\n"
                "PORT   STATE SERVICE\n"
                "22/tcp open ssh"
            ),
            "format": "nmap",
        },
    )
    assert repeated.status_code == 200
    assert any(
        item["recommendation_id"] == recommendation_id
        and item["status"] == "executed"
        for item in repeated.json()["recommendations"]
    )


def test_recommendation_status_endpoint_rejects_unknown_id() -> None:
    response = client.put(
        "/v1/recommendations/not-a-real-id/status",
        json={"status": "completed"},
    )
    assert response.status_code == 404



def test_analyze_endpoint_supports_no_enrichment_and_no_store(monkeypatch) -> None:
    def unexpected_research(*args, **kwargs):
        raise AssertionError("external research must be skipped when enrich=false")

    monkeypatch.setattr("vre.api.app.research_cves", unexpected_research)
    monkeypatch.setattr("vre.api.app.research_services", unexpected_research)
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.111\n"
                "PORT STATE SERVICE\n"
                "22/tcp open ssh"
            ),
            "format": "nmap",
            "enrich": False,
            "store": False,
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["report_id"] is None
    assert payload["services"][0]["candidates"] == []
    assert payload["recommendations"]



def test_api_requires_bearer_token_for_non_loopback_clients(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from vre.api.app import app
    from vre.config import settings

    monkeypatch.setattr(settings, "api_token", "unit-test-token")
    remote_client = TestClient(app, client=("192.0.2.55", 50000))
    disabled = remote_client.get("/health")
    assert disabled.status_code == 403
    assert "disabled by configuration" in disabled.json()["detail"]

    monkeypatch.setattr(settings, "allow_non_loopback_api", True)
    response = remote_client.get("/health")
    assert response.status_code == 403
    assert "bearer token" in response.json()["detail"]

    authorized = remote_client.get(
        "/health", headers={"Authorization": "Bearer unit-test-token"}
    )
    assert authorized.status_code == 200


def test_project_engagement_api_and_report_isolation(tmp_path, monkeypatch) -> None:
    from vre.core.models import ServiceResearch

    monkeypatch.setattr(
        "vre.api.app.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )
    project_response = client.post(
        "/v1/projects", json={"name": "API assessment", "description": "Test workspace"}
    )
    assert project_response.status_code == 200
    project = project_response.json()
    project_detail = client.get(f"/v1/projects/{project['project_id']}")
    assert project_detail.status_code == 200
    assert project_detail.json()["name"] == "API assessment"

    engagement_response = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Black-box campaign",
            "objective": "External surface review",
            "assessment_profile": "black_box",
            "operating_mode": "assisted",
            "scope_mode": "unscoped",
            "execution_impact_profile": "low_impact",
            "scope": {"include": ["192.0.2.10"], "exclude": ["192.0.2.11"]},
        },
    )
    assert engagement_response.status_code == 200
    engagement = engagement_response.json()
    assert engagement["scope_mode"] == "unscoped"
    assert engagement["execution_impact_profile"] == "low_impact"
    engagement_detail = client.get(
        f"/v1/engagements/{engagement['engagement_id']}"
    )
    assert engagement_detail.status_code == 200
    assert engagement_detail.json()["assessment_profile"] == "black_box"

    analyzed = client.post(
        "/v1/analyze",
        json={
            "raw_text": (
                "Nmap scan report for 192.0.2.10\n"
                "PORT STATE SERVICE VERSION\n"
                "22/tcp open ssh OpenSSH 9.3p1"
            ),
            "format": "nmap",
            "engagement_id": engagement["engagement_id"],
        },
    )
    assert analyzed.status_code == 200
    assert analyzed.json()["engagement_id"] == engagement["engagement_id"]

    scoped_history = client.get(
        "/v1/reports", params={"engagement_id": engagement["engagement_id"]}
    )
    assert scoped_history.status_code == 200
    assert len(scoped_history.json()["reports"]) == 1
    assert scoped_history.json()["reports"][0]["engagement_id"] == engagement["engagement_id"]

    project_engagements = client.get(
        f"/v1/projects/{project['project_id']}/engagements"
    )
    assert project_engagements.status_code == 200
    assert len(project_engagements.json()["engagements"]) == 1

    recommendations = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/recommendations"
    )
    assert recommendations.status_code == 200
    assert isinstance(recommendations.json()["recommendations"], list)


def test_engagement_findings_api_lists_and_updates_lifecycle() -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import create_engagement, create_project, save_report

    project = create_project("Finding API workspace")
    engagement = create_engagement(project.project_id, "Finding campaign")
    finding = Finding(
        source="nuclei_json",
        finding_id="api-finding-001",
        title="Exposed test endpoint",
        severity="medium",
        host="192.0.2.90",
        matched_at="https://192.0.2.90/test",
    )
    save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[finding],
        )
    )

    listing = client.get(
        f"/v1/engagements/{engagement.engagement_id}/findings"
    )
    assert listing.status_code == 200
    record = listing.json()["findings"][0]
    assert record["status"] == "new"

    updated = client.put(
        f"/v1/engagements/{engagement.engagement_id}/findings/"
        f"{record['finding_id']}/status",
        json={
            "status": "accepted",
            "actor": "api-analyst",
            "note": "Accepted after review",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "accepted"

    events = client.get(
        f"/v1/engagements/{engagement.engagement_id}/findings/"
        f"{record['finding_id']}/events"
    )
    assert events.status_code == 200
    assert len(events.json()["events"]) == 2
    assert events.json()["events"][1]["actor"] == "api-analyst"
    assert events.json()["events"][1]["note"] == "Accepted after review"

    refreshed = client.get(
        f"/v1/engagements/{engagement.engagement_id}/findings"
    )
    assert refreshed.json()["findings"][0]["status"] == "accepted"

    timeline = client.get(
        f"/v1/engagements/{engagement.engagement_id}/timeline"
    )
    assert timeline.status_code == 200
    event_types = [item["event_type"] for item in timeline.json()["events"]]
    assert "report_saved" in event_types
    assert "finding_lifecycle" in event_types


def test_engagement_asset_api_preserves_engagement_isolation() -> None:
    project = client.post("/v1/projects", json={"name": "Asset API workspace"}).json()
    first = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "External assessment", "scope_mode": "unscoped"},
    ).json()
    second = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "Retest", "scope_mode": "unscoped"},
    ).json()

    created = client.post(
        f"/v1/engagements/{first['engagement_id']}/assets",
        json={
            "asset_type": "hostname",
            "value": "WWW.Example.Test.",
            "source": "nmap",
            "source_ref": "report:1",
            "confidence": "high",
            "details": {"resolved_addresses": ["192.0.2.10"]},
        },
    )
    assert created.status_code == 200
    asset_id = created.json()["asset"]["asset_id"]
    assert created.json()["asset"]["canonical_value"] == "www.example.test"

    first_assets = client.get(f"/v1/engagements/{first['engagement_id']}/assets")
    second_assets = client.get(f"/v1/engagements/{second['engagement_id']}/assets")
    assert len(first_assets.json()["assets"]) == 1
    assert second_assets.json()["assets"] == []
    hidden = client.get(
        f"/v1/engagements/{second['engagement_id']}/assets/{asset_id}"
    )
    assert hidden.status_code == 404

    linked = client.post(
        f"/v1/engagements/{second['engagement_id']}/assets",
        json={"asset_type": "hostname", "value": "www.example.test", "source": "manual"},
    )
    assert linked.status_code == 200
    assert linked.json()["asset"]["asset_id"] == asset_id
    visible = client.get(
        f"/v1/engagements/{second['engagement_id']}/assets/{asset_id}"
    )
    assert visible.status_code == 200
    assert visible.json()["observation_count"] == 1
    observations = client.get(
        f"/v1/engagements/{second['engagement_id']}/assets/{asset_id}/observations"
    )
    assert observations.status_code == 200
    assert len(observations.json()["observations"]) == 1
    assert observations.json()["observations"][0]["source"] == "manual"


def test_analyze_api_rejects_missing_or_closed_engagement(tmp_path, monkeypatch) -> None:
    from vre.storage import create_engagement, create_project, set_engagement_status

    missing = client.post(
        "/v1/analyze",
        json={
            "raw_text": "Nmap scan report for 192.0.2.10",
            "engagement_id": "00000000-0000-0000-0000-000000000000",
        },
    )
    assert missing.status_code == 404

    project = create_project("Closed workspace")
    engagement = create_engagement(project.project_id, "Closed campaign")
    set_engagement_status(engagement.engagement_id, "closed")
    closed = client.post(
        "/v1/analyze",
        json={
            "raw_text": "Nmap scan report for 192.0.2.10",
            "engagement_id": engagement.engagement_id,
        },
    )
    assert closed.status_code == 409



def test_tool_capability_api_filters_declared_catalog() -> None:
    response = client.get(
        "/v1/tools/capabilities",
        params={"domain": "web", "action": "active_scan"},
    )

    assert response.status_code == 200
    tool_ids = {item["tool_id"] for item in response.json()["tools"]}
    assert "nuclei" in tool_ids
    assert "owasp-zap" in tool_ids
    assert next(
        item["execution_adapter"]
        for item in response.json()["tools"]
        if item["tool_id"] == "nuclei"
    ) is True
    assert all(
        item["execution_adapter"] is False
        for item in response.json()["tools"]
        if item["tool_id"] != "nuclei"
    )



def test_scope_policy_api_does_not_require_legal_authorization_attestation() -> None:
    from vre.api.schemas import ScopePolicyCreateRequest

    required = ScopePolicyCreateRequest.model_json_schema()["required"]
    assert "authorization_reference" not in required
    assert "authorizing_party" not in required
    assert "responsible_operator" not in required
    assert "confirmed_at" not in required
    assert "unrestricted_confirmed_at" not in ScopePolicyCreateRequest.model_fields


def test_scope_policy_api_persists_versions_and_decisions() -> None:
    from datetime import UTC, datetime, timedelta

    from vre.storage import create_engagement, create_project

    project = create_project("Scope API workspace")
    engagement = create_engagement(
        project.project_id,
        "Scope API campaign",
        execution_impact_profile="active",
    )
    now = datetime.now(UTC)
    policy_payload = {
        "inclusions": [{"kind": "cidr", "value": "192.0.2.0/24"}],
        "permitted_actions": ["active_scanning"],
        "valid_from": (now - timedelta(minutes=5)).isoformat(),
        "valid_until": (now + timedelta(minutes=30)).isoformat(),
        "created_by": "api-test-operator",
        "change_reason": "Initial authorized scope",
    }

    created = client.post(
        f"/v1/engagements/{engagement.engagement_id}/scope",
        json=policy_payload,
    )
    assert created.status_code == 200
    assert created.json()["version"] == 1

    current = client.get(f"/v1/engagements/{engagement.engagement_id}/scope")
    assert current.status_code == 200
    assert current.json()["engagement_id"] == engagement.engagement_id

    allowed = client.post(
        f"/v1/engagements/{engagement.engagement_id}/scope/evaluate",
        json={
            "target": "192.0.2.10",
            "action": "active_scanning",
            "created_by": "api-test-operator",
            "task_id": "scope-task-01",
            "third_party": False,
        },
    )
    assert allowed.status_code == 200
    assert allowed.json()["allowed"] is True

    denied = client.post(
        f"/v1/engagements/{engagement.engagement_id}/scope/evaluate",
        json={
            "target": "198.51.100.10",
            "action": "active_scanning",
            "created_by": "api-test-operator",
            "third_party": False,
        },
    )
    assert denied.status_code == 200
    assert denied.json()["allowed"] is False

    history = client.get(
        f"/v1/engagements/{engagement.engagement_id}/scope/history"
    )
    decisions = client.get(
        f"/v1/engagements/{engagement.engagement_id}/scope/decisions",
        params={"task_id": "scope-task-01"},
    )
    assert history.status_code == 200
    assert len(history.json()["history"]) == 1
    assert decisions.status_code == 200
    assert len(decisions.json()["decisions"]) == 1



def test_task_manager_api_persists_idempotent_tasks_and_transitions() -> None:
    project = client.post("/v1/projects", json={"name": "Task Manager API"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Unscoped task workflow",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    payload = {
        "task_type": "network_discovery",
        "target": "198.51.100.40",
        "action": "active_scanning",
        "tool_id": "nmap",
        "idempotency_key": "api-task-0001",
        "created_by": "api-test-operator",
        "input_data": {"profile": "quick_tcp"},
        "priority": 80,
        "third_party": None,
    }

    created = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json=payload,
    )
    assert created.status_code == 200
    task = created.json()
    queue = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/task-queue"
    )
    assert queue.status_code == 200
    assert queue.json()["total_tasks"] == 1
    assert queue.json()["waiting_for_operator"] == 1
    assert queue.json()["by_tool"][0]["tool_id"] == "nmap"

    assert task["status"] == "awaiting_operator"
    assert task["priority"] == 80
    assert task["scope_decision_id"]

    repeated = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json=payload,
    )
    assert repeated.status_code == 200
    assert repeated.json()["task_id"] == task["task_id"]

    conflicting = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={**payload, "target": "198.51.100.41"},
    )
    assert conflicting.status_code == 409
    assert "different parameters" in conflicting.json()["detail"]

    priority_conflict = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={**payload, "priority": 20},
    )
    assert priority_conflict.status_code == 409
    assert "different parameters" in priority_conflict.json()["detail"]

    invalid_priority = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            **payload,
            "idempotency_key": "api-task-invalid-priority",
            "priority": 101,
        },
    )
    assert invalid_priority.status_code == 422

    started = client.post(
        f"/v1/tasks/{task['task_id']}/transition",
        json={"action": "operator_start", "actor": "api-test-operator"},
    )
    assert started.status_code == 200
    assert started.json()["status"] == "queued"

    running = client.post(
        f"/v1/tasks/{task['task_id']}/transition",
        json={"action": "dispatch", "actor": "worker-1"},
    )
    assert running.status_code == 200
    assert running.json()["status"] == "running"
    assert running.json()["attempt"] == 1
    assert running.json()["scope_decision_id"] != task["scope_decision_id"]

    completed = client.post(
        f"/v1/tasks/{task['task_id']}/transition",
        json={
            "action": "complete",
            "actor": "worker-1",
            "result": {"hosts_discovered": 1},
        },
    )
    assert completed.status_code == 200
    assert completed.json()["status"] == "succeeded"

    attempts = client.get(f"/v1/tasks/{task['task_id']}/attempts")
    assert attempts.status_code == 200
    assert attempts.json()["attempt_count"] == 1
    assert attempts.json()["attempts"][0]["status"] == "succeeded"
    assert attempts.json()["summary"]["succeeded"] == 1

    events = client.get(f"/v1/tasks/{task['task_id']}/events")
    assert events.status_code == 200
    assert [item["event_type"] for item in events.json()["events"]] == [
        "created",
        "operator_start",
        "dispatch",
        "complete",
    ]



def test_task_manager_does_not_block_action_above_impact_profile() -> None:
    project = client.post("/v1/projects", json={"name": "Impact ceiling API"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Passive-only engagement",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    created = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "active_scan",
            "target": "198.51.100.42",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "passive-ceiling-001",
            "created_by": "api-test-operator",
        },
    )

    assert created.status_code == 200
    task = created.json()
    assert task["status"] == "awaiting_operator"
    assert task["scope_decision_id"]



def test_task_creation_uses_manual_assisted_and_automated_modes() -> None:
    project = client.post("/v1/projects", json={"name": "Operating modes"}).json()
    expected = {
        "manual": "awaiting_operator",
        "assisted": "awaiting_approval",
        "automated": "queued",
    }
    for mode, expected_status in expected.items():
        engagement = client.post(
            f"/v1/projects/{project['project_id']}/engagements",
            json={
                "name": f"{mode} engagement",
                "operating_mode": mode,
                "scope_mode": "unscoped",
                "execution_impact_profile": "active",
            },
        ).json()
        response = client.post(
            f"/v1/engagements/{engagement['engagement_id']}/tasks",
            json={
                "task_type": "network_discovery",
                "target": "198.51.100.43",
                "action": "active_scanning",
                "tool_id": "nmap",
                "idempotency_key": f"mode-{mode}",
                "created_by": "api-test-operator",
            },
        )
        assert response.status_code == 200
        assert response.json()["status"] == expected_status



def test_worker_lease_heartbeat_and_immutable_task_artifact() -> None:
    from vre.core.tasks import TaskAction
    from vre.storage import (
        _connect,
        claim_next_task,
        heartbeat_task_lease,
        list_task_artifacts,
        list_task_events,
        recover_expired_task_leases,
        save_task_artifact,
        transition_task_record,
    )

    project = client.post("/v1/projects", json={"name": "Worker lease workflow"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Automated worker engagement",
            "operating_mode": "automated",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    response = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "network_discovery",
            "target": "198.51.100.77",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "worker-lease-test-001",
            "created_by": "api-test-operator",
            "input_data": {"profile": "quick_tcp"},
        },
    )
    assert response.status_code == 200
    task_id = response.json()["task_id"]

    claimed = claim_next_task(
        worker_id="worker-test-1",
        actor="worker-test-1",
        engagement_id=engagement["engagement_id"],
    )
    assert claimed is not None
    assert claimed.task_id == task_id
    assert claimed.status.value == "running"
    assert claimed.worker_id == "worker-test-1"
    assert claimed.lease_expires_at is not None

    with pytest.raises(ValueError, match="does not own"):
        heartbeat_task_lease(
            task_id, worker_id="different-worker", expected_attempt=claimed.attempt
        )

    renewed = heartbeat_task_lease(
        task_id, worker_id="worker-test-1", expected_attempt=claimed.attempt
    )
    assert renewed.heartbeat_at is not None
    assert renewed.lease_expires_at > claimed.lease_expires_at

    raw_xml = b"<nmaprun><host /></nmaprun>"
    artifact = save_task_artifact(
        task_id,
        name="nmap-output.xml",
        media_type="application/xml",
        content=raw_xml,
        actor="worker-test-1",
    )
    assert artifact["sha256"] == hashlib.sha256(raw_xml).hexdigest()
    assert artifact["attempt"] == 1
    listed = list_task_artifacts(task_id)
    assert len(listed) == 1
    assert listed[0]["artifact_id"] == artifact["artifact_id"]

    completed = transition_task_record(
        task_id, TaskAction.COMPLETE, actor="worker-test-1",
        worker_id="worker-test-1",
        expected_attempt=claimed.attempt,
        result={"artifact_id": artifact["artifact_id"]},
    )
    assert completed.status.value == "succeeded"
    assert completed.worker_id is None
    assert completed.lease_expires_at is None

    second = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "network_discovery",
            "target": "198.51.100.78",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "worker-lease-test-002",
            "created_by": "api-test-operator",
            "input_data": {"profile": "quick_tcp"},
        },
    ).json()
    stale = claim_next_task(
        worker_id="worker-test-2",
        actor="worker-test-2",
        engagement_id=engagement["engagement_id"],
    )
    assert stale is not None and stale.task_id == second["task_id"]
    stale_artifact = save_task_artifact(
        stale.task_id,
        name="partial-output.json",
        media_type="application/json",
        content=b'{"partial":true}',
        actor="worker-test-2",
    )
    assert stale_artifact["attempt"] == 1
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
            ("2000-01-01T00:00:00+00:00", stale.task_id),
        )
    with pytest.raises(ValueError, match="lease has expired"):
        heartbeat_task_lease(
            stale.task_id, worker_id="worker-test-2", expected_attempt=stale.attempt
        )
    recovered = recover_expired_task_leases(actor="worker-recovery")
    assert stale.task_id in recovered
    recovered_task = client.get(f"/v1/tasks/{stale.task_id}").json()
    assert recovered_task["status"] == "failed"
    assert recovered_task["worker_id"] is None
    assert "outcome is uncertain" in recovered_task["error"]
    recovery_event = next(
        event for event in list_task_events(stale.task_id)
        if event.event_type == "lease_expired"
    )
    assert recovery_event.payload["automatic_retry"] is False
    assert recovery_event.payload["attempt"] == 1
    assert recovery_event.payload["artifacts"][0]["artifact_id"] == (
        stale_artifact["artifact_id"]
    )
    assert recovery_event.payload["artifacts"][0]["attempt"] == 1

    # A worker process that resumes after recovery must not mutate the new
    # attempt, even if its stable worker ID has been assigned the Task again.
    retried = client.post(
        f"/v1/tasks/{stale.task_id}/transition",
        json={
            "action": "retry", "actor": "operator",
            "acknowledge_uncertain": True,
            "retry_reason": "Reviewed expired lease and preserved artifacts before retry.",
        },
    )
    assert retried.status_code == 200
    reclaimed = claim_next_task(
        worker_id="worker-test-2",
        actor="worker-test-2",
        engagement_id=engagement["engagement_id"],
    )
    assert reclaimed is not None
    assert reclaimed.attempt == stale.attempt + 1

    with pytest.raises(ValueError, match="attempt has changed"):
        save_task_artifact(
            stale.task_id,
            name="stale-worker-output.json",
            media_type="application/json",
            content=b'{"stale":true}',
            actor="worker-test-2",
            expected_attempt=stale.attempt,
            require_active_lease=True,
        )
    with pytest.raises(ValueError, match="attempt has changed"):
        heartbeat_task_lease(
            stale.task_id,
            worker_id="worker-test-2",
            expected_attempt=stale.attempt,
        )
    with pytest.raises(ValueError, match="attempt has changed"):
        transition_task_record(
            stale.task_id,
            TaskAction.COMPLETE,
            actor="worker-test-2",
            worker_id="worker-test-2",
            expected_attempt=stale.attempt,
            result={"stale": True},
        )

    current_artifact = save_task_artifact(
        stale.task_id,
        name="attempt-2-output.json",
        media_type="application/json",
        content=b'{"attempt":2}',
        actor="worker-test-2",
        expected_attempt=reclaimed.attempt,
        require_active_lease=True,
    )
    assert current_artifact["attempt"] == reclaimed.attempt
    completed_retry = transition_task_record(
        stale.task_id,
        TaskAction.COMPLETE,
        actor="worker-test-2",
        worker_id="worker-test-2",
        expected_attempt=reclaimed.attempt,
        result={"artifact_id": current_artifact["artifact_id"]},
    )
    assert completed_retry.status.value == "succeeded"



def test_task_artifact_api_lists_metadata_and_downloads_immutable_bytes() -> None:
    from vre.storage import save_task_artifact

    project = client.post("/v1/projects", json={"name": "Artifact API"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Artifact API engagement",
            "operating_mode": "automated",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    task = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "network_discovery",
            "target": "198.51.100.101",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "artifact-api-task-001",
            "created_by": "api-test-operator",
            "third_party": False,
        },
    ).json()
    raw = b"<nmaprun />"
    artifact = save_task_artifact(
        task["task_id"],
        name="nmap-output.xml",
        media_type="application/xml",
        content=raw,
        actor="api-test-worker",
    )

    listed = client.get(f"/v1/tasks/{task['task_id']}/artifacts")
    assert listed.status_code == 200
    assert listed.json()["artifacts"][0]["sha256"] == artifact["sha256"]
    assert listed.json()["artifacts"][0]["attempt"] == 0
    assert "content" not in listed.json()["artifacts"][0]

    downloaded = client.get(
        f"/v1/tasks/{task['task_id']}/artifacts/{artifact['artifact_id']}"
    )
    assert downloaded.status_code == 200
    assert downloaded.content == raw
    assert downloaded.headers["x-content-sha256"] == artifact["sha256"]
    assert "attachment" in downloaded.headers["content-disposition"]


def test_engagement_artifact_inventory_aggregates_task_evidence() -> None:
    from vre.storage import save_task_artifact

    project = client.post("/v1/projects", json={"name": "Evidence inventory"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Evidence workspace",
            "operating_mode": "automated",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    task = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "network_discovery",
            "target": "198.51.100.111",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "evidence-inventory-001",
            "created_by": "api-test-operator",
        },
    ).json()
    artifact = save_task_artifact(
        task["task_id"],
        name="normalized-result.json",
        media_type="application/json",
        content=b'{"hosts": []}',
        actor="api-test-worker",
    )

    response = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/artifacts"
    )
    assert response.status_code == 200
    artifacts = response.json()["artifacts"]
    assert len(artifacts) == 1
    item = artifacts[0]
    assert item["artifact_id"] == artifact["artifact_id"]
    assert item["task_id"] == task["task_id"]
    assert item["engagement_id"] == engagement["engagement_id"]
    assert item["name"] == "normalized-result.json"
    assert item["media_type"] == "application/json"
    assert item["sha256"] == artifact["sha256"]
    assert item["size_bytes"] == len(b'{"hosts": []}')
    assert item["created_by"] == "api-test-worker"


def test_task_api_allows_retries_beyond_previous_attempt_limit() -> None:
    project = client.post("/v1/projects", json={"name": "Unlimited retries"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Retry lifecycle",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    task = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "network_discovery",
            "target": "198.51.100.77",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "api-unlimited-retry-001",
            "created_by": "api-test-operator",
        },
    ).json()
    task_id = task["task_id"]

    started = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={"action": "operator_start", "actor": "api-test-operator"},
    )
    assert started.status_code == 200

    for expected_attempt in range(1, 13):
        dispatched = client.post(
            f"/v1/tasks/{task_id}/transition",
            json={"action": "dispatch", "actor": "worker-test"},
        )
        assert dispatched.status_code == 200
        assert dispatched.json()["attempt"] == expected_attempt

        failed = client.post(
            f"/v1/tasks/{task_id}/transition",
            json={
                "action": "fail",
                "actor": "worker-test",
                "error": "simulated failure",
            },
        )
        assert failed.status_code == 200
        assert failed.json()["status"] == "failed"

        if expected_attempt < 12:
            retried = client.post(
                f"/v1/tasks/{task_id}/transition",
                json={
                    "action": "retry", "actor": "api-test-operator",
                    "acknowledge_uncertain": True,
                    "retry_reason": "Reviewed failed attempt and deliberately retried.",
                },
            )
            assert retried.status_code == 200
            assert retried.json()["status"] == "queued"

    assert "max_attempts" not in failed.json()



def test_cwe_hypothesis_api_keeps_mapping_lifecycle_separate_from_finding() -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.core.scope import ScopeAction
    from vre.core.tasks import TaskAction
    from vre.storage import (
        create_engagement,
        create_project,
        create_task,
        get_engagement_findings,
        save_report,
        save_task_artifact,
        transition_task_record,
    )

    project = create_project("CWE hypothesis API")
    engagement = create_engagement(
        project.project_id, "CWE API assessment", scope_mode="unscoped"
    )
    save_report(
        ResearchReport(
            parser="burp_xml", engagement_id=engagement.engagement_id,
            services=[], findings=[Finding(
                source="burp", title="Authorization behavior",
                host="192.0.2.140", matched_at="https://192.0.2.140/api/private",
            )],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    created = client.post(
        f"/v1/engagements/{engagement.engagement_id}/findings/"
        f"{finding.finding_id}/cwe-hypotheses",
        json={
            "cwe_id": "CWE-863",
            "cwe_name": "Incorrect Authorization",
            "mapping_source": "manual",
            "rationale": "Observed policy mismatch requires controlled validation.",
            "confidence": "low",
            "missing_evidence": ["Expected role policy", "Observed decision"],
            "domain": "web_api",
            "affected_assets": ["host:192.0.2.140"],
            "preconditions": ["Identify the effective caller identity."],
            "alternative_explanations": ["An upstream gateway may enforce authorization."],
        },
    )
    assert created.status_code == 200
    hypothesis = created.json()
    assert hypothesis["status"] == "proposed"
    assert hypothesis["domain"] == "web_api"
    assert hypothesis["affected_assets"] == ["host:192.0.2.140"]
    assert hypothesis["preconditions"] == ["Identify the effective caller identity."]
    assert hypothesis["alternative_explanations"] == [
        "An upstream gateway may enforce authorization."
    ]

    rejected_validation = client.put(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses/"
        f"{hypothesis['hypothesis_id']}",
        json={
            "status": "validated",
            "confidence": "low",
            "rationale": "Still only a candidate mapping without proof.",
            "evidence_refs": [],
        },
    )
    assert rejected_validation.status_code == 409

    task = create_task(
        engagement_id=engagement.engagement_id, task_type="evidence_capture",
        target="https://192.0.2.140/api/private", action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="test-fixture", idempotency_key="api-cwe-evidence",
        input_data={"finding_ids": [finding.finding_id]},
        created_by="api-analyst",
    )
    transition_task_record(task.task_id, TaskAction.OPERATOR_START, actor="api-analyst")
    transition_task_record(task.task_id, TaskAction.DISPATCH, actor="api-worker")
    artifact = save_task_artifact(
        task.task_id, name="authorization-matrix.txt", media_type="text/plain",
        content=b"role A denied; role B allowed", actor="api-worker",
    )
    evidence_ref = f"task-artifact:{task.task_id}:{artifact['artifact_id']}"
    contradictory_artifact = save_task_artifact(
        task.task_id, name="counter-evidence.txt", media_type="text/plain",
        content=b"Gateway policy may deny the observed request", actor="api-worker",
    )
    contradictory_ref = (
        f"task-artifact:{task.task_id}:{contradictory_artifact['artifact_id']}"
    )
    transition_task_record(
        task.task_id, TaskAction.COMPLETE, actor="api-worker",
        result={"evidence_capture": "completed"},
    )
    counter_recorded = client.put(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses/"
        f"{hypothesis['hypothesis_id']}",
        json={
            "status": "needs_evidence",
            "confidence": "medium",
            "rationale": "A gateway policy may explain the apparent authorization result.",
            "contradictory_evidence_refs": [contradictory_ref],
            "note": "Attached counter-evidence for analyst review.",
            "actor": "api-analyst",
        },
    )
    assert counter_recorded.status_code == 200
    blocked_by_counter_evidence = client.put(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses/"
        f"{hypothesis['hypothesis_id']}",
        json={
            "status": "validated",
            "confidence": "high",
            "rationale": "Controlled principal/action matrix confirms policy mismatch.",
            "evidence_refs": [evidence_ref],
            "contradictory_evidence_refs": [contradictory_ref],
            "note": "Counter-evidence remains unresolved.",
        },
    )
    assert blocked_by_counter_evidence.status_code == 409
    assert "contradictory evidence" in blocked_by_counter_evidence.json()["detail"]

    updated = client.put(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses/"
        f"{hypothesis['hypothesis_id']}",
        json={
            "status": "validated",
            "confidence": "high",
            "rationale": (
                "The gateway rule was checked and does not apply to this route; "
                "the controlled principal/action matrix confirms the mismatch."
            ),
            "evidence_refs": [evidence_ref],
            "contradictory_evidence_refs": [],
            "note": "Reviewed gateway counter-evidence; it does not apply to the affected route.",
            "domain": "web_api",
            "affected_assets": ["host:192.0.2.140", "location:/api/private"],
            "preconditions": ["Compare allowed and denied principals."],
            "alternative_explanations": ["A route-level policy may account for the response."],
            "actor": "api-analyst",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "validated"
    assert updated.json()["contradictory_evidence_refs"] == []
    assert updated.json()["domain"] == "web_api"
    assert updated.json()["affected_assets"] == [
        "host:192.0.2.140", "location:/api/private"
    ]
    assert updated.json()["preconditions"] == ["Compare allowed and denied principals."]
    assert updated.json()["alternative_explanations"] == [
        "A route-level policy may account for the response."
    ]

    partial_update = client.put(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses/"
        f"{hypothesis['hypothesis_id']}",
        json={
            "status": "needs_evidence",
            "confidence": "medium",
            "rationale": "The mapping remains plausible while additional evidence is collected.",
        },
    )
    assert partial_update.status_code == 200
    assert partial_update.json()["domain"] == "web_api"
    assert partial_update.json()["affected_assets"] == [
        "host:192.0.2.140", "location:/api/private"
    ]
    assert partial_update.json()["preconditions"] == [
        "Compare allowed and denied principals."
    ]
    assert partial_update.json()["alternative_explanations"] == [
        "A route-level policy may account for the response."
    ]

    listing = client.get(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses"
    )
    assert listing.status_code == 200
    assert listing.json()["hypotheses"][0]["cwe_id"] == "CWE-863"
    events = client.get(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses/"
        f"{hypothesis['hypothesis_id']}/events"
    )
    assert events.status_code == 200
    # Attaching counter-evidence is an auditable same-status review event.
    assert [event["to_status"] for event in events.json()["events"]] == [
        "proposed", "needs_evidence", "needs_evidence",
        "validated", "validated", "needs_evidence",
    ]
    assert any(
        event["from_status"] == event["to_status"] == "validated"
        and "Reviewed gateway counter-evidence" in (event["note"] or "")
        for event in events.json()["events"]
    )
    assert get_engagement_findings(engagement.engagement_id)[0].status == "new"



def test_sbom_components_are_returned_and_persisted_in_api_report() -> None:
    import json

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "bom-ref": "pkg:pypi/requests@2.31.0",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        }],
    }
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": json.dumps(document),
            "format": "auto",
            "source_name": "requirements.cdx.json",
            "enrich": False,
            "store": True,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["parser"] == "cyclonedx_json"
    assert body["findings"] == []
    assert body["components"][0]["purl"] == "pkg:pypi/requests@2.31.0"
    assert body["source_name"] == "requirements.cdx.json"
    assert len(body["source_sha256"]) == 64
    assert isinstance(body["report_id"], int)

    restored = client.get(f"/v1/reports/{body['report_id']}")
    assert restored.status_code == 200
    assert restored.json()["components"][0]["version"] == "2.31.0"



def test_api_returns_and_persists_component_cve_research(monkeypatch) -> None:
    import json

    from vre.core.models import (
        ComponentAdvisory,
        ComponentResearch,
        VulnerabilityCandidate,
    )

    def fake_component_research(components):
        return (
            [
                ComponentResearch(
                    component=item,
                    candidates=[
                        VulnerabilityCandidate(
                            cve_id="CVE-2025-12345",
                            affected="unknown",
                            confidence="unverified",
                        )
                    ],
                    advisories=[
                        ComponentAdvisory(
                            advisory_id="GHSA-example-1234",
                            aliases=["CVE-2025-12345"],
                            summary="Example ecosystem advisory",
                            queried_version="3.0.2",
                        )
                    ],
                    osv_lookup_status="completed",
                    lookup_status="completed",
                )
                for item in components
            ],
            [],
            ["NVD CPE"],
        )

    monkeypatch.setattr("vre.api.app.research_components", fake_component_research)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "name": "openssl",
            "version": "3.0.2",
            "cpe": "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*",
        }],
    }
    response = client.post(
        "/v1/analyze",
        json={"raw_text": json.dumps(document), "enrich": True, "store": True},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["component_research"][0]["candidates"][0]["cve_id"] == "CVE-2025-12345"
    assert body["component_research"][0]["candidates"][0]["affected"] == "unknown"
    assert body["component_research"][0]["advisories"][0]["advisory_id"] == "GHSA-example-1234"
    assert body["component_research"][0]["osv_lookup_status"] == "completed"
    component_recommendations = [
        item for item in body["recommendations"]
        if item["tool"] == "component-review"
    ]
    assert len(component_recommendations) == 1
    assert "GHSA-example-1234" in component_recommendations[0]["reason"]
    assert component_recommendations[0]["tool_executable"] is False
    assert "runtime/deployment asset" in " ".join(
        component_recommendations[0]["missing_data"]
    )
    assert body["components"][0]["cpe"] == [
        "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"
    ]
    assert "NVD CPE" in body["sources_queried"]

    restored = client.get(f"/v1/reports/{body['report_id']}")
    assert restored.status_code == 200
    assert restored.json()["component_research"][0]["lookup_status"] == "completed"
    assert restored.json()["component_research"][0]["advisories"][0]["aliases"] == [
        "CVE-2025-12345"
    ]


def test_asset_relationship_api_persists_provenance_and_enforces_engagement_boundary() -> None:
    from vre.storage import add_asset_observation, create_engagement, create_project

    project = create_project("Asset relationship API")
    engagement = create_engagement(project.project_id, "Relationship campaign")
    first, _ = add_asset_observation(
        engagement.engagement_id, "application", "payments-api",
        source="deployment-inventory", source_ref="deployment:payments",
    )
    second, _ = add_asset_observation(
        engagement.engagement_id, "software_component", "sha256:abc123",
        source="image-inventory", source_ref="image:sha256:abc123",
    )

    created = client.post(
        f"/v1/engagements/{engagement.engagement_id}/asset-relationships",
        json={
            "source_asset_id": first.asset_id,
            "target_asset_id": second.asset_id,
            "relationship_type": "contains_component",
            "source": "cyclonedx",
            "source_ref": "report:42",
            "confidence": "high",
            "evidence": {"image_digest": "sha256:abc123", "bom_ref": "pkg:generic/openssl"},
        },
    )
    assert created.status_code == 200
    relationship = created.json()
    assert relationship["relationship_type"] == "contains_component"
    assert relationship["evidence"]["image_digest"] == "sha256:abc123"
    assert relationship["source_ref"] == "report:42"

    listed = client.get(
        f"/v1/engagements/{engagement.engagement_id}/asset-relationships"
    )
    assert listed.status_code == 200
    assert [item["relationship_id"] for item in listed.json()["relationships"]] == [
        relationship["relationship_id"]
    ]

    filtered = client.get(
        f"/v1/engagements/{engagement.engagement_id}/asset-relationships",
        params={"asset_id": first.asset_id},
    )
    assert len(filtered.json()["relationships"]) == 1

    other_project = create_project("Separate relationship API project")
    other_engagement = create_engagement(other_project.project_id, "Isolated campaign")
    foreign, _ = add_asset_observation(
        other_engagement.engagement_id, "software_component", "sha256:foreign",
    )
    rejected = client.post(
        f"/v1/engagements/{engagement.engagement_id}/asset-relationships",
        json={
            "source_asset_id": first.asset_id,
            "target_asset_id": foreign.asset_id,
            "relationship_type": "contains_component",
            "source": "manual",
            "source_ref": "operator:note",
        },
    )
    assert rejected.status_code == 409



def test_docker_container_inventory_api_imports_inspect_evidence() -> None:
    from vre.storage import create_engagement, create_project, list_asset_relationships

    project = create_project("Docker inventory API")
    engagement = create_engagement(project.project_id, "Container assessment")
    raw = json.dumps([{
        "Id": "c" * 64,
        "Name": "/worker",
        "Image": "sha256:" + "d" * 64,
        "Config": {
            "Image": "registry.example.test/worker:stable",
            "Labels": {},
        },
        "State": {"Status": "running"},
    }])
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/container-inventory",
        json={"raw_text": raw, "source_name": "inspect.json"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["container_count"] == 1
    assert payload["relationships_created"] == 1
    assert payload["source_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    links = list_asset_relationships(engagement.engagement_id)
    assert len(links) == 1
    assert links[0].relationship_type == "runs_image"


def test_docker_container_inventory_api_rejects_malformed_and_closed_engagement() -> None:
    from vre.storage import create_engagement, create_project, set_engagement_status

    project = create_project("Invalid Docker inventory API")
    engagement = create_engagement(project.project_id, "Container assessment")
    invalid = client.post(
        f"/v1/engagements/{engagement.engagement_id}/container-inventory",
        json={"raw_text": "{not-json"},
    )
    assert invalid.status_code == 422

    set_engagement_status(engagement.engagement_id, "closed")
    closed = client.post(
        f"/v1/engagements/{engagement.engagement_id}/container-inventory",
        json={"raw_text": json.dumps({"Id": "e" * 64})},
    )
    assert closed.status_code == 409




def test_docker_image_inventory_api_imports_exact_manifest_digest_evidence() -> None:
    from vre.storage import create_engagement, create_project, list_asset_relationships

    project = create_project("Docker image inventory API")
    engagement = create_engagement(project.project_id, "Image assessment")
    raw = json.dumps([{
        "Id": "sha256:" + "f" * 64,
        "RepoTags": ["registry.example.test/service:current"],
        "RepoDigests": ["registry.example.test/service@sha256:" + "e" * 64],
        "Os": "linux",
        "Architecture": "amd64",
    }])
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/docker-image-inventory",
        json={"raw_text": raw, "source_name": "images.json"},
    )
    assert response.status_code == 200
    assert response.json()["relationships_created"] == 1
    assert response.json()["source_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    relationships = list_asset_relationships(engagement.engagement_id)
    assert [item.relationship_type for item in relationships] == ["has_manifest"]



def test_report_sbom_endpoint_returns_original_bytes_and_digest_headers(monkeypatch) -> None:
    content = b'{"bomFormat":"CycloneDX"}'
    digest = hashlib.sha256(content).hexdigest()
    monkeypatch.setattr(
        "vre.api.app.get_sbom_document",
        lambda report_id: {
            "content": content,
            "media_type": "application/vnd.cyclonedx+json",
            "sha256": digest,
        },
    )
    response = client.get("/v1/reports/42/sbom")
    assert response.status_code == 200
    assert response.content == content
    assert response.headers["x-content-sha256"] == digest
    assert response.headers["etag"] == f'"sha256:{digest}"'


def test_report_sbom_endpoint_returns_404_when_artifact_is_missing(monkeypatch) -> None:
    monkeypatch.setattr("vre.api.app.get_sbom_document", lambda report_id: None)
    response = client.get("/v1/reports/404/sbom")
    assert response.status_code == 404




def test_kubernetes_inventory_api_requires_cluster_id_and_imports_snapshot() -> None:
    from vre.storage import create_engagement, create_project, list_asset_relationships

    project = create_project("Kubernetes inventory API")
    engagement = create_engagement(project.project_id, "Cluster assessment")
    raw = json.dumps({"apiVersion": "v1", "kind": "List", "items": [{
        "apiVersion": "v1", "kind": "Namespace", "metadata": {
            "uid": "00000000-0000-0000-0000-000000000011", "name": "default"
        },
    }]})
    missing_cluster = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-inventory",
        json={"raw_text": raw},
    )
    assert missing_cluster.status_code == 422
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-inventory",
        json={"raw_text": raw, "cluster_id": "cluster-test"},
    )
    assert response.status_code == 200
    assert response.json()["cluster_id"] == "cluster-test"
    assert response.json()["object_count"] == 1
    relationships = list_asset_relationships(engagement.engagement_id)
    assert [item.relationship_type for item in relationships] == ["contains_namespace"]


def test_kubernetes_inventory_api_rejects_malformed_and_closed_engagement() -> None:
    from vre.storage import create_engagement, create_project, set_engagement_status

    project = create_project("Kubernetes invalid inventory API")
    engagement = create_engagement(project.project_id, "Cluster assessment")
    malformed = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-inventory",
        json={"raw_text": "{not-json", "cluster_id": "cluster-test"},
    )
    assert malformed.status_code == 422
    set_engagement_status(engagement.engagement_id, "closed")
    closed = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-inventory",
        json={"raw_text": json.dumps({"apiVersion": "v1", "kind": "Namespace",
              "metadata": {"uid": "00000000-0000-0000-0000-000000000012", "name": "default"}}),
              "cluster_id": "cluster-test"},
    )
    assert closed.status_code == 409




def test_kubernetes_api_returns_candidate_paths_without_persisting_them_as_graph_edges() -> None:
    from vre.storage import create_engagement, create_project, list_asset_relationships

    project = create_project("Kubernetes RBAC analysis API")
    engagement = create_engagement(project.project_id, "RBAC assessment")
    objects = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000201",
                "name": "team-a",
            },
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000202",
                "name": "pod-builder",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods"],
                "verbs": ["create"],
            }],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000203",
                "name": "pod-builder-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "pod-builder",
            },
            "subjects": [{
                "kind": "ServiceAccount",
                "name": "builder",
                "namespace": "team-a",
            }],
        },
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000204",
                "name": "builder",
                "namespace": "team-a",
            },
        },
    ]
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-inventory",
        json={
            "raw_text": json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}),
            "cluster_id": "cluster-rbac-api",
        },
    )

    assert response.status_code == 200
    body = response.json()
    analysis = body["rbac_analysis"]
    assert analysis["grant_count"] == 1
    assert analysis["privilege_path_count"] == 1
    path = analysis["privilege_paths"][0]
    assert path["path_kind"] == "pod_creation_with_service_account"
    assert path["status"] == "potential"
    assert path["binding_uid"] == objects[2]["metadata"]["uid"]
    assert path["role_uid"] == objects[1]["metadata"]["uid"]
    assert analysis["analysis_kind"] == "static_inventory_rbac"
    assert analysis["evidence_level"] == "configuration_derived"
    assert analysis["confirmation_status"] == "not_confirmed"
    assert analysis["planner_integration"] == "not_connected"
    assert analysis["graph_persistence"] == "inventory_relationships_only"
    assert analysis["hypotheses_persisted_as_attack_graph_edges"] is False

    relationships = list_asset_relationships(engagement.engagement_id)
    relationship_types = [item.relationship_type for item in relationships]
    assert body["relationships_created"] == len(relationships) == 6
    assert relationship_types.count("contains_namespace") == 1
    assert relationship_types.count("contains_resource") == 3
    assert relationship_types.count("grants_role") == 1
    assert relationship_types.count("binds_subject") == 1
    assert not any("privilege" in item or "escalation" in item for item in relationship_types)


def test_kubernetes_api_exposes_ephemeral_container_candidate_without_graph_edge() -> None:
    from vre.storage import create_engagement, create_project, list_asset_relationships

    project = create_project("Kubernetes ephemeral container API")
    engagement = create_engagement(project.project_id, "Ephemeral container assessment")
    objects = [
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000321",
                "name": "debugger",
                "namespace": "team-a",
            },
            "rules": [{
                "apiGroups": [""],
                "resources": ["pods/ephemeralcontainers"],
                "verbs": ["patch"],
            }],
        },
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000322",
                "name": "debugger-binding",
                "namespace": "team-a",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "debugger",
            },
            "subjects": [{"kind": "User", "name": "operator"}],
        },
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000323",
                "name": "api-0",
                "namespace": "team-a",
            },
            "spec": {},
        },
    ]
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-inventory",
        json={
            "raw_text": json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}),
            "cluster_id": "cluster-ephemeral-api",
        },
    )

    assert response.status_code == 200
    analysis = response.json()["rbac_analysis"]
    candidates = [
        path for path in analysis["privilege_paths"]
        if path["path_kind"] == "pod_ephemeral_container_injection"
    ]
    assert len(candidates) == 1
    assert candidates[0]["target_name"] == "api-0"
    assert candidates[0]["target_namespace"] == "team-a"
    assert candidates[0]["status"] == "potential"
    assert analysis["confirmation_status"] == "not_confirmed"
    relationships = list_asset_relationships(engagement.engagement_id)
    assert "grants_role" in [item.relationship_type for item in relationships]
    assert not any(
        "ephemeral" in item.relationship_type or "privilege" in item.relationship_type
        for item in relationships
    )

def test_kubernetes_unified_analysis_api_combines_inventory_rbac_and_audit_evidence() -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("Unified Kubernetes analysis API")
    engagement = create_engagement(project.project_id, "Temporal cluster assessment")
    deployment_uid = "00000000-0000-0000-0000-000000000701"
    pod_uid = "00000000-0000-0000-0000-000000000702"

    def snapshot(image: str, include_pod: bool) -> str:
        objects = [{
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "uid": deployment_uid, "name": "web", "namespace": "apps",
            },
            "spec": {"template": {"spec": {
                "containers": [{"name": "web", "image": image}],
            }}},
        }, {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000703",
                "name": "secret-reader", "namespace": "apps",
            },
            "rules": [{
                "apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
            }],
        }, {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000704",
                "name": "secret-reader-binding", "namespace": "apps",
            },
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role", "name": "secret-reader",
            },
            "subjects": [{"kind": "User", "name": "analyst"}],
        }]
        if include_pod:
            objects.append({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "uid": pod_uid, "name": "web-new", "namespace": "apps",
                    "ownerReferences": [{
                        "uid": deployment_uid, "kind": "Deployment",
                        "name": "web", "controller": True,
                    }],
                },
                "spec": {"containers": [{"name": "web", "image": image}]},
            })
        return json.dumps({"apiVersion": "v1", "kind": "List", "items": objects})

    audit = [{
        "apiVersion": "audit.k8s.io/v1", "kind": "Event",
        "auditID": "deployment-patch", "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z", "verb": "patch",
        "user": {"username": "operator"},
        "objectRef": {
            "apiGroup": "apps", "resource": "deployments",
            "namespace": "apps", "name": "web", "uid": deployment_uid,
        },
        "responseStatus": {"code": 200},
    }, {
        "apiVersion": "audit.k8s.io/v1", "kind": "Event",
        "auditID": "pod-create", "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:01Z", "verb": "create",
        "user": {"username": "system:serviceaccount:kube-system:replicaset-controller"},
        "objectRef": {
            "apiGroup": "", "resource": "pods",
            "namespace": "apps", "name": "web-new", "uid": pod_uid,
        },
        "responseStatus": {"code": 201},
    }]
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-analysis",
        json={
            "cluster_id": "cluster-unified-api",
            "previous_raw_text": snapshot("web:v1", False),
            "current_raw_text": snapshot("web:v2", True),
            "audit_events_raw_text": json.dumps(audit),
            "previous_captured_at": "2026-12-06T05:00:00Z",
            "current_captured_at": "2026-12-06T06:00:00Z",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis_type"] == "kubernetes_inventory_rbac_temporal"
    assert body["engagement_id"] == engagement.engagement_id
    assert body["inventory"]["current"]["object_counts_by_kind"] == {
        "Deployment": 1, "Pod": 1, "Role": 1, "RoleBinding": 1,
    }
    assert body["rbac_analysis"]["analysis_kind"] == "static_inventory_rbac"
    assert body["rbac_analysis"]["snapshot_delta"]["analysis_kind"] == "rbac_snapshot_delta"
    assert body["workload_changes"]["count"] == 1
    assert body["workload_service_account_analysis"]["workload_count"] == 1
    assert body["workload_service_account_analysis"]["findings_created"] is False
    assert body["audit_analysis"]["correlation_count"] == 1
    assert body["runtime_analysis"]["correlation_count"] == 1
    assert body["controller_analysis"]["chain_count"] == 1
    ownership = body["controller_ownership_analysis"]["current"]
    assert ownership["resolved_controller_count"] == 1
    assert ownership["ambiguous_controller_count"] == 0
    chain = body["controller_analysis"]["chains"][0]
    assert chain["audit_event_ids"] == ["deployment-patch", "pod-create"]
    assert chain["controller_identity_verified"] is False
    assert chain["causal_link_established"] is False
    assert body["findings_created"] is False
    assert body["attack_graph_edges_created"] is False
    import hashlib

    assert body["analysis_id"]
    assert body["provenance"]["previous_source_sha256"] == hashlib.sha256(
        snapshot("web:v1", False).encode("utf-8")
    ).hexdigest()
    assert body["provenance"]["audit_source_sha256"] == hashlib.sha256(
        json.dumps(audit).encode("utf-8")
    ).hexdigest()
    assert body["provenance"]["analyzer_version"] == "1.5"
    assert body["analysis"]["planner_analysis"]["planner_version"] == "1.2"
    assert len(body["provenance"]["analysis_sha256"]) == 64
    history = client.get(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-analyses"
    )
    assert history.status_code == 200
    assert len(history.json()["analyses"]) == 1
    assert "analysis" not in history.json()["analyses"][0]
    detail = client.get(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-analyses/"
        f"{body['analysis_id']}"
    )
    assert detail.status_code == 200
    assert detail.json()["analysis"]["analysis_type"] == body["analysis_type"]
    assert detail.json()["analysis"]["findings_created"] is False

    planner = body["planner_analysis"]
    assert planner["evidence_gaps"]
    assert planner["coverage"]["overall_status"] == "assessed_with_gaps"
    assert planner["ownership_gap_count"] == 0
    assert "kubernetes_controller_ownership" in planner["coverage"]["assessed_domains"]
    assert all(
        item["evidence_gap_id"] in {
            gap["gap_id"] for gap in planner["evidence_gaps"]
        }
        for item in planner["recommendations"]
    )
    gaps_response = client.get(
        f"/v1/engagements/{engagement.engagement_id}/evidence-gaps?limit=1"
    )
    assert gaps_response.status_code == 200
    gaps_body = gaps_response.json()
    assert gaps_body["cluster_count"] == 1
    assert gaps_body["gap_count"] >= gaps_body["returned_count"] == 1
    assert gaps_body["truncated_count"] == gaps_body["gap_count"] - 1
    assert len(gaps_body["gaps"]) == gaps_body["returned_count"]
    assert gaps_body["gaps"][0]["analysis_id"] == body["analysis_id"]
    assert gaps_body["gaps"][0]["confirmation_status"] == "not_confirmed"
    coverage_response = client.get(
        f"/v1/engagements/{engagement.engagement_id}/coverage"
    )
    assert coverage_response.status_code == 200
    coverage_body = coverage_response.json()
    assert coverage_body["overall_status"] == "assessed_with_gaps"
    assert "kubernetes_rbac" in {
        item["domain"] for item in coverage_body["dimensions"]
    }


def test_evidence_gap_task_bridge_uses_normal_task_policy(monkeypatch) -> None:
    project = client.post("/v1/projects", json={"name": "Evidence gap task bridge"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Evidence gap task bridge",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    gap = {
        "gap_id": "gap-k8s-001",
        "domain": "kubernetes_rbac",
        "source_ref": "kubernetes://cluster-a/assessment",
        "cluster_id": "cluster-a",
        "path_kind": "read_secrets",
        "actor": "system:serviceaccount:apps:worker",
        "target": "secrets",
        "target_namespace": "apps",
        "evidence_refs": {"binding_uids": ["binding-uid-1"]},
        "missing_evidence": [
            "independent authorization decision",
            "runtime ServiceAccount identity",
        ],
        "conditions": ["static RBAC configuration only"],
        "status": "unresolved",
        "confirmation_status": "not_confirmed",
    }
    monkeypatch.setattr(
        "vre.api.app._latest_kubernetes_assessment_records",
        lambda engagement_id, cluster_id=None: [{
            "analysis": {"planner_analysis": {"evidence_gaps": [gap]}},
            "analysis_id": "analysis-001",
            "analysis_sha256": "a" * 64,
            "cluster_id": "cluster-a",
        }],
    )
    projected = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps"
    )
    assert projected.status_code == 200
    canonical_gap = next(
        item for item in projected.json()["gaps"]
        if item["gap_id"] == "gap-k8s-001"
    )
    assert canonical_gap["required_evidence"] == gap["missing_evidence"]
    assert canonical_gap["provenance"]["cluster_id"] == "cluster-a"
    assert canonical_gap["provenance"]["path_kind"] == "read_secrets"
    assert canonical_gap["provenance"]["evidence_refs"] == gap["evidence_refs"]

    payload = {
        "task_type": "kubernetes_evidence_collection",
        "target": "198.51.100.55",
        "action": "active_scanning",
        "tool_id": "kubectl",
        "idempotency_key": "gap-task-001",
        "created_by": "api-test-operator",
        "input_data": {"requested_evidence": ["authorization decision"]},
    }
    response = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        "gap-k8s-001/tasks",
        json=payload,
    )
    assert response.status_code == 200
    body = response.json()
    task = body["task"]
    assert task["status"] == "awaiting_operator"
    assert task["scope_decision_id"]
    assert task["input"]["aptt_evidence_gap"] == {
        "gap_id": "gap-k8s-001",
        "domain": "kubernetes_rbac",
        "source_ref": "kubernetes://cluster-a/assessment",
        "source_record_type": "kubernetes_assessment_analysis",
        "source_record_id": "analysis-001",
        "source_record_sha256": "a" * 64,
        "source_digest_kind": "analysis_result",
        "subject_refs": [],
        "operator_target": "198.51.100.55",
        "confirmation_status": "not_confirmed",
    }
    assert body["evidence_gap"]["status"] == "unresolved"
    assert "does not resolve" in body["interpretation"]


def test_evidence_gap_task_bridge_rejects_missing_or_reserved_provenance(
    monkeypatch,
) -> None:
    project = client.post("/v1/projects", json={"name": "Missing evidence gap"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Missing evidence gap",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    monkeypatch.setattr(
        "vre.api.app._latest_kubernetes_assessment_records",
        lambda engagement_id, cluster_id=None: [],
    )
    payload = {
        "task_type": "kubernetes_evidence_collection",
        "target": "198.51.100.56",
        "action": "active_scanning",
        "tool_id": "kubectl",
        "idempotency_key": "gap-task-002",
        "created_by": "api-test-operator",
    }
    missing = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        "unknown-gap/tasks",
        json=payload,
    )
    assert missing.status_code == 404

    monkeypatch.setattr(
        "vre.api.app._latest_kubernetes_assessment_records",
        lambda engagement_id, cluster_id=None: [{
            "analysis": {"planner_analysis": {"evidence_gaps": [{
                "gap_id": "gap-k8s-002",
                "domain": "kubernetes_rbac",
                "source_ref": "kubernetes://cluster-a/assessment",
                "status": "unresolved",
                "confirmation_status": "not_confirmed",
            }]}},
            "analysis_id": "analysis-002",
            "analysis_sha256": "b" * 64,
            "cluster_id": "cluster-a",
        }],
    )
    reserved = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        "gap-k8s-002/tasks",
        json={
            **payload,
            "idempotency_key": "gap-task-003",
            "input_data": {"aptt_evidence_gap": {"gap_id": "forged"}},
        },
    )
    assert reserved.status_code == 422


def test_evidence_gap_accepts_only_integrity_checked_same_engagement_artifacts() -> None:
    from vre.storage import save_task_artifact

    project = client.post("/v1/projects", json={"name": "Gap artifact evidence"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Gap artifact evidence",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    engagement_id = engagement["engagement_id"]
    client.post(
        "/v1/analyze",
        json={
            "engagement_id": engagement_id,
            "enrich": False,
            "store": True,
            "raw_text": (
                "Nmap scan report for 192.0.2.88\nHost is up.\n"
                "PORT   STATE SERVICE\n8080/tcp open http"
            ),
        },
    )
    gap_body = client.get(f"/v1/engagements/{engagement_id}/evidence-gaps").json()
    gap_id = gap_body["gaps"][0]["gap_id"]
    task = client.post(
        f"/v1/engagements/{engagement_id}/tasks",
        json={
            "task_type": "network_evidence_collection",
            "target": "192.0.2.88",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "gap-artifact-evidence-001",
            "created_by": "api-test-operator",
        },
    ).json()
    content = b"independent scan evidence"
    artifact = save_task_artifact(
        task["task_id"],
        name="evidence.txt",
        media_type="text/plain",
        content=content,
        actor="api-test-worker",
    )
    response = client.post(
        f"/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/evidence",
        json={
            "task_id": task["task_id"],
            "artifact_id": artifact["artifact_id"],
            "actor": "api-test-operator",
            "note": "Attach worker output for analyst review.",
        },
    )
    assert response.status_code == 200
    attachment = response.json()["attachment"]
    assert attachment["sha256"] == hashlib.sha256(content).hexdigest()
    assert attachment["already_attached"] is False
    assert attachment["confirmation_status"] == "not_confirmed"
    repeated = client.post(
        f"/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/evidence",
        json={
            "task_id": task["task_id"],
            "artifact_id": artifact["artifact_id"],
            "actor": "another-operator",
            "note": "A retry must not duplicate the original attachment event.",
        },
    )
    assert repeated.status_code == 200
    repeated_attachment = repeated.json()["attachment"]
    assert repeated_attachment["already_attached"] is True
    assert repeated_attachment["event_id"] == attachment["event_id"]
    current = client.get(
        f"/v1/engagements/{engagement_id}/evidence-gaps"
    ).json()
    gap = next(item for item in current["gaps"] if item["gap_id"] == gap_id)
    assert gap["status"] == "unresolved"
    events = client.get(
        f"/v1/engagements/{engagement_id}/evidence-gaps/{gap_id}/events"
    ).json()["events"]
    assert any(
        item["event_type"] == "evidence_attached"
        and item["source_record_type"] == "task_artifact"
        and item["source_record_sha256"] == attachment["sha256"]
        for item in events
    )




def test_campaign_discovery_api_persists_and_reads_immutable_snapshot_history() -> None:
    project = client.post(
        "/v1/projects", json={"name": "API Discovery snapshots"}
    ).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "API Discovery persistence", "scope_mode": "unscoped"},
    ).json()
    engagement_id = engagement["engagement_id"]
    base = f"/v1/engagements/{engagement_id}/discovery"

    refreshed = client.post(f"{base}/refresh")
    assert refreshed.status_code == 200
    first = refreshed.json()
    assert first["revision"] == 1
    assert first["duplicate"] is False
    assert first["snapshot"]["engagement_id"] == engagement_id
    assert first["automatic_task_creation"] is False
    assert first["automatic_execution"] is False

    current = client.get(base)
    assert current.status_code == 200
    assert current.json()["snapshot_id"] == first["snapshot_id"]
    assert current.json()["snapshot_sha256"] == first["snapshot_sha256"]

    history = client.get(f"{base}/snapshots?limit=10")
    assert history.status_code == 200
    assert [item["revision"] for item in history.json()["snapshots"]] == [1]

    detail = client.get(f"{base}/snapshots/{first['snapshot_id']}")
    assert detail.status_code == 200
    assert detail.json()["snapshot"] == first["snapshot"]

    repeated = client.post(f"{base}/refresh").json()
    assert repeated["snapshot_id"] == first["snapshot_id"]
    assert repeated["duplicate"] is True

    assert client.get(f"{base}/snapshots?limit=0").status_code == 422

    from vre.storage import save_campaign_discovery_snapshot

    changed_snapshot = {
        **first["snapshot"],
        "attack_surface": {
            **first["snapshot"]["attack_surface"],
            "edges": [{
                "relationship_id": "relationship-api-1",
                "source_asset_id": "asset-api-1",
                "target_asset_id": "asset-api-2",
                "status": "hypothesized",
            }],
        },
        "stage_progress": [
            {
                **item,
                "status": "in_progress",
            }
            if item["stage_id"] == "external_reconnaissance" else item
            for item in first["snapshot"]["stage_progress"]
        ],
        "summary": {
            **first["snapshot"]["summary"],
            "asset_count": first["snapshot"]["summary"]["asset_count"] + 1,
        },
    }
    second = save_campaign_discovery_snapshot(
        engagement_id, changed_snapshot, created_by="api-test"
    )
    assert second["revision"] == 2

    diff = client.get(
        f"{base}/diff?from_revision=1&to_revision=2"
    )
    assert diff.status_code == 200
    assert diff.json()["has_changes"] is True
    assert diff.json()["from_revision"] == 1
    assert diff.json()["to_revision"] == 2
    assert "asset_count" in diff.json()["summary_changes"]
    assert diff.json()["sections"]["relationships"]["added"][0]["relationship_id"] == (
        "relationship-api-1"
    )
    assert diff.json()["sections"]["stage_progress"]["changed"][0]["after"]["stage_id"] == (
        "external_reconnaissance"
    )
    assert diff.json()["automatic_task_creation"] is False
    assert client.get(
        f"{base}/diff?from_revision=1&to_revision=1"
    ).status_code == 422


def test_campaign_discovery_api_does_not_refresh_closed_engagement() -> None:
    from vre.storage import create_project, set_engagement_status

    project = create_project("Closed API Discovery")
    created = client.post(
        f"/v1/projects/{project.project_id}/engagements",
        json={"name": "Closed Discovery"},
    )
    engagement_id = created.json()["engagement_id"]
    set_engagement_status(engagement_id, "closed")

    response = client.post(
        f"/v1/engagements/{engagement_id}/discovery/refresh"
    )
    assert response.status_code == 409

def test_core_operation_registry_and_arbitrary_entry_point_api() -> None:
    registry = client.get("/v1/core/operations")
    assert registry.status_code == 200
    operations = registry.json()["operations"]
    assert any(item["operation_id"] == "kubernetes.rbac_path_review" for item in operations)

    project = client.post("/v1/projects", json={"name": "Arbitrary entry point"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Kubernetes evidence review",
            "assessment_profile": "gray_box",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    plan = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_inventory",
            "inputs": {"cluster_id": "cluster-api"},
            "evidence": [
                "kubernetes.inventory",
                "kubernetes.rbac_bindings",
                "kubernetes.audit_events",
            ],
        },
    )
    assert plan.status_code == 200
    assert plan.json()["status"] == "needs_prerequisites"
    assert {item["key"] for item in plan.json()["unverified_evidence_claims"]} == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
    }
    assert plan.json()["selected_phase"] == "internal_reconnaissance"
    assert plan.json()["execution_gate"]["automatic_task_creation"] is False


def test_core_operation_plan_api_returns_parallel_and_forward_branches() -> None:
    project = client.post("/v1/projects", json={"name": "Planner branches"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Kubernetes branch planning",
            "assessment_profile": "gray_box",
            "operating_mode": "assisted",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}/operation-plan"
    backward = client.post(
        base,
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_cluster",
            "inputs": {"cluster_id": "cluster-api"},
        },
    )
    assert backward.status_code == 200
    assert {item["branch_type"] for item in backward.json()["suggested_branches"]} == {
        "parallel"
    }
    forward = client.post(
        base,
        json={
            "operation_id": "kubernetes.inventory_import",
            "entry_point": "kubernetes_cluster",
            "inputs": {
                "cluster_id": "cluster-api",
                "inventory_source": "operator-supplied inventory.json",
            },
        },
    )
    assert forward.status_code == 200
    assert {item["operation_id"] for item in forward.json()["forward_candidates"]} >= {
        "kubernetes.rbac_path_review",
        "kubernetes.workload_change_review",
    }



def test_engagement_follow_up_plan_unifies_kubernetes_gap_and_preserves_task_gates(
    monkeypatch,
) -> None:
    project = client.post("/v1/projects", json={"name": "Unified follow-up plan"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Unified follow-up plan",
            "assessment_profile": "gray_box",
            "operating_mode": "assisted",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    gap = {
        "gap_id": "gap-core-k8s-001",
        "domain": "kubernetes_rbac",
        "source_type": "kubernetes_assessment",
        "source_ref": "kubernetes://cluster-core/assessment",
        "gap_type": "kubernetes_privilege_path_validation",
        "cluster_id": "cluster-core",
        "path_kind": "read_secrets",
        "actor": "system:serviceaccount:apps:worker",
        "target": "secrets",
        "target_namespace": "apps",
        "evidence_refs": {"binding_uids": ["binding-core-1"]},
        "missing_evidence": ["independent authorization decision"],
        "conditions": ["static RBAC configuration only"],
        "subject_refs": ["binding-core-1"],
        "status": "unresolved",
        "confirmation_status": "not_confirmed",
    }
    recommendation = {
        "recommendation_id": "gap-core-k8s-001",
        "evidence_gap_id": "gap-core-k8s-001",
        "source_domain": "kubernetes_rbac",
        "source_ref": "kubernetes://cluster-core/assessment",
        "reason": "Validate the candidate using independent evidence.",
        "target": "kubernetes://cluster-core/secrets in namespace apps",
        "missing_data": ["independent authorization decision"],
        "objective": "Validate Kubernetes RBAC evidence",
        "tool": "kubernetes-evidence-review",
        "command": "No command generated.",
        "tool_executable": False,
        "expected_evidence": "Observed authorization decision",
        "priority": "high",
        "status": "suggested",
        "next_action": "Collect an independent authorization decision.",
    }
    monkeypatch.setattr(
        "vre.api.app._latest_kubernetes_assessment_records",
        lambda engagement_id, cluster_id=None: [{
            "analysis": {"planner_analysis": {
                "evidence_gaps": [gap],
                "recommendations": [recommendation],
            }},
            "analysis_id": "analysis-core-001",
            "analysis_sha256": "c" * 64,
            "cluster_id": "cluster-core",
        }],
    )
    response = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/follow-up-plan"
    )
    assert response.status_code == 200
    plan = response.json()
    assert plan["entry_point"] == "evidence_gaps"
    assert plan["engagement_context"]["assessment_profile"] == "gray_box"
    assert plan["engagement_context"]["operating_mode"] == "assisted"
    assert plan["summary"]["gap_count"] == 1
    assert plan["summary"]["actionable_gap_count"] == 1
    action = plan["actions"][0]
    assert action["gap_id"] == gap["gap_id"]
    assert action["required_evidence"] == gap["missing_evidence"]
    assert action["recommendation"]["tool"] == "kubernetes-evidence-review"
    assert action["next_action"] == recommendation["next_action"]
    assert action["task_handoff"]["available"] is True
    assert action["task_handoff"]["automatic_task_creation"] is False
    assert action["task_handoff"]["automatic_execution"] is False
    assert action["confirmation_status"] == "not_confirmed"


def test_engagement_follow_up_plan_includes_post_access_core_candidates(
    monkeypatch,
) -> None:
    from types import SimpleNamespace
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord, AssetRelationshipRecord
    from vre.storage import create_engagement, create_project

    project = create_project("Post-access planner")
    engagement = create_engagement(
        project.project_id,
        "Post-access planner",
        assessment_profile="hybrid",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    engagement_id = engagement.engagement_id
    project_id = project.project_id
    host_id = str(uuid4())
    service_id = str(uuid4())
    evidence_id = str(uuid4())
    context = AccessContextRecord(
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="operator-user",
        method="ssh",
        privilege="user",
        state="validated",
        source="operator_observation",
        actor="api-test",
        evidence_record_ids=(evidence_id,),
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
    evidence = SimpleNamespace(
        record_id=evidence_id,
        engagement_id=engagement_id,
        subject_kind="asset",
        subject_id=host_id,
        evidence_kind="validation",
        outcome="validated",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="e" * 64,
        supersedes_id=None,
    )
    evidence_limits = []
    monkeypatch.setattr(
        "vre.api.app.list_engagement_evidence_records",
        lambda _id, *, limit=500: (
            evidence_limits.append(limit) or [evidence]
        ),
    )
    monkeypatch.setattr("vre.api.app.list_access_contexts", lambda _id: [context])
    monkeypatch.setattr(
        "vre.api.app.list_assets",
        lambda _id: [
            {"asset": host, "observation_count": 1},
            {"asset": service, "observation_count": 1},
        ],
    )
    monkeypatch.setattr(
        "vre.api.app.list_asset_relationships", lambda _id: [relationship]
    )

    response = client.get(
        f"/v1/engagements/{engagement_id}/follow-up-plan"
    )

    assert response.status_code == 200
    plan = response.json()
    assert plan["summary"]["post_access_hypothesis_count"] == 2
    assert plan["summary"]["post_access_operation_candidate_count"] == 2
    assert {
        item["operation_id"] for item in plan["post_access_operation_candidates"]
    } == {
        "internal.environment_review",
        "privilege_escalation.path_review",
    }
    assert evidence_limits == [None]
    assert {
        item["operation_id"]: item["status"]
        for item in plan["post_access_operation_candidates"]
    } == {
        "internal.environment_review": "ready_for_analysis",
        "privilege_escalation.path_review": "needs_prerequisites",
    }
    assert all(
        item["automatic_task_creation"] is False
        and item["automatic_execution"] is False
        for item in plan["post_access_operation_candidates"]
    )
    environment_candidate = next(
        item for item in plan["post_access_operation_candidates"]
        if item["operation_id"] == "internal.environment_review"
    )
    session_evidence = next(
        item for item in environment_candidate["verified_evidence"]
        if item["key"] == "access.session_observations"
    )
    assert session_evidence["sources"][0]["record_id"] == evidence_id
    assert session_evidence["sources"][0]["artifact_sha256"] == "e" * 64
    assert all(
        item["confidence"] == "unverified"
        for item in plan["post_access_hypotheses"]
    )


def test_engagement_follow_up_plan_returns_404_for_unknown_engagement() -> None:
    response = client.get(
        "/v1/engagements/00000000-0000-0000-0000-000000000000/follow-up-plan"
    )
    assert response.status_code == 404


def test_network_evidence_gaps_are_projected_and_can_create_tasks() -> None:
    project = client.post("/v1/projects", json={"name": "Network evidence gaps"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Network evidence gaps",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    analyzed = client.post(
        "/v1/analyze",
        json={
            "engagement_id": engagement["engagement_id"],
            "enrich": False,
            "store": True,
            "raw_text": (
                "Nmap scan report for 192.0.2.77\n"
                "Host is up.\n"
                "PORT   STATE SERVICE\n"
                "8080/tcp open http"
            ),
        },
    )
    assert analyzed.status_code == 200
    report = analyzed.json()
    assert report["report_id"] is not None
    assert report["evidence_gaps"]
    gap = report["evidence_gaps"][0]
    assert gap["domain"] == "network"
    assert gap["confirmation_status"] == "not_confirmed"
    assert report["recommendations"][0]["evidence_gap_id"] in {
        item["gap_id"] for item in report["evidence_gaps"]
    }

    gaps_response = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps"
    )
    assert gaps_response.status_code == 200
    gap_body = gaps_response.json()
    network_gap = next(
        item for item in gap_body["gaps"] if item["gap_id"] == gap["gap_id"]
    )
    assert network_gap["source_record_type"] == "scan_report"
    assert network_gap["report_id"] == report["report_id"]

    coverage = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/coverage"
    ).json()
    network_dimension = next(
        item for item in coverage["dimensions"] if item["domain"] == "network"
    )
    assert network_dimension["unresolved_gap_count"] > 0
    assert "scan_report" in network_dimension["source_types"]

    task_response = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        f"{gap['gap_id']}/tasks",
        json={
            "task_type": "network_evidence_collection",
            "target": "192.0.2.77",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "network-gap-task-001",
            "created_by": "api-test-operator",
        },
    )
    assert task_response.status_code == 200
    task_gap = task_response.json()["task"]["input"]["aptt_evidence_gap"]
    assert task_gap["source_record_type"] == "scan_report"
    assert task_gap["source_record_id"] == str(report["report_id"])
    assert task_gap["source_digest_kind"] == "source_artifact"
    assert task_gap["operator_target"] == "192.0.2.77"
    assert task_gap["gap_id"] == gap["gap_id"]

    status_response = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        f"{gap['gap_id']}/status",
        json={
            "status": "in_progress",
            "actor": "api-test-analyst",
            "note": "Collecting the requested service evidence.",
        },
    )
    assert status_response.status_code == 200
    assert status_response.json()["gap"]["status"] == "in_progress"
    assert status_response.json()["gap"]["confirmation_status"] == "not_confirmed"
    assert len(status_response.json()["events"]) == 2

    # Reading the same source record again must not create duplicate observation events.
    refreshed = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps"
    ).json()
    refreshed_gap = next(
        item for item in refreshed["gaps"] if item["gap_id"] == gap["gap_id"]
    )
    assert refreshed_gap["status"] == "in_progress"
    assert refreshed_gap["occurrence_count"] == 1
    events = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        f"{gap['gap_id']}/events"
    )
    assert events.status_code == 200
    assert len(events.json()["events"]) == 2

    inconclusive = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        f"{gap['gap_id']}/status",
        json={
            "status": "inconclusive",
            "actor": "api-test-analyst",
            "note": "The requested evidence is not currently obtainable.",
        },
    )
    assert inconclusive.status_code == 200
    assert inconclusive.json()["gap"]["status"] == "inconclusive"
    coverage_after_review = client.get(
        f"/v1/engagements/{engagement['engagement_id']}/coverage"
    ).json()
    network_after_review = next(
        item for item in coverage_after_review["dimensions"]
        if item["domain"] == "network"
    )
    # Only the selected gap was moved to inconclusive; other independently
    # observed gaps must remain visible in engagement coverage.
    assert network_after_review["unresolved_gap_count"] == (
        network_dimension["unresolved_gap_count"] - 1
    )

    cannot_resolve = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/evidence-gaps/"
        f"{gap['gap_id']}/status",
        json={
            "status": "resolved",
            "actor": "api-test-analyst",
            "note": "Attempt to resolve without attached evidence.",
        },
    )
    assert cannot_resolve.status_code == 422


def test_kubernetes_unified_analysis_api_rejects_naive_capture_times() -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("Invalid unified Kubernetes analysis API")
    engagement = create_engagement(project.project_id, "Invalid temporal assessment")
    raw = json.dumps({
        "apiVersion": "v1", "kind": "Namespace",
        "metadata": {"uid": "00000000-0000-0000-0000-000000000703", "name": "apps"},
    })
    audit = json.dumps([{
        "apiVersion": "audit.k8s.io/v1", "kind": "Event",
        "auditID": "unrelated", "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z", "verb": "get",
        "objectRef": {"resource": "namespaces", "name": "apps"},
        "responseStatus": {"code": 200},
    }])
    payload = {
        "cluster_id": "cluster-invalid",
        "previous_raw_text": raw,
        "current_raw_text": raw,
        "audit_events_raw_text": audit,
        "previous_captured_at": "2026-12-06T05:00:00",
        "current_captured_at": "2026-12-06T06:00:00Z",
    }
    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/kubernetes-analysis",
        json=payload,
    )
    assert response.status_code == 409



def test_core_operation_plan_resolves_engagement_scoped_kubernetes_analysis(monkeypatch) -> None:
    project = client.post("/v1/projects", json={"name": "Verified Core evidence"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Verified Kubernetes evidence",
            "assessment_profile": "gray_box",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    analysis_id = "analysis-core-evidence-001"
    record = {
        "analysis_id": analysis_id,
        "engagement_id": engagement["engagement_id"],
        "cluster_id": "cluster-core-evidence",
        "analysis_sha256": "a" * 64,
        "previous_source_sha256": "b" * 64,
        "current_source_sha256": "c" * 64,
        "audit_source_sha256": "d" * 64,
        "analyzer_version": "1.0",
        "analysis": {
            "analysis_type": "kubernetes_inventory_rbac_temporal",
            "inventory": {"previous": {}, "current": {}},
            "rbac_analysis": {},
            "audit_analysis": {},
            "workload_changes": {},
            "findings_created": False,
            "attack_graph_edges_created": False,
        },
    }
    monkeypatch.setattr(
        "vre.api.app.get_kubernetes_assessment_analysis",
        lambda engagement_id, requested_id: (
            record if engagement_id == record["engagement_id"]
            and requested_id == analysis_id else None
        ),
    )
    response = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_cluster",
            "inputs": {"cluster_id": "cluster-core-evidence"},
            "evidence_sources": [{
                "source_type": "kubernetes_assessment_analysis",
                "source_id": analysis_id,
            }],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready_for_analysis"
    assert body["missing_prerequisites"] == []
    assert {item["key"] for item in body["verified_evidence"]} == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
        "kubernetes.workload_snapshots",
    }
    assert all(
        item["sources"][0]["analysis_integrity_verified"] is True
        for item in body["verified_evidence"]
    )


def test_core_operation_plan_rejects_cross_engagement_evidence_source(monkeypatch) -> None:
    project = client.post("/v1/projects", json={"name": "Foreign evidence"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "Evidence isolation", "scope_mode": "unscoped"},
    ).json()
    monkeypatch.setattr(
        "vre.api.app.get_kubernetes_assessment_analysis",
        lambda _engagement_id, _analysis_id: None,
    )
    response = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_cluster",
            "inputs": {"cluster_id": "foreign-cluster"},
            "evidence_sources": [{
                "source_type": "kubernetes_assessment_analysis",
                "source_id": "foreign-analysis",
            }],
        },
    )
    assert response.status_code == 422


def test_core_operation_plans_are_persisted_and_retrievable() -> None:
    project = client.post("/v1/projects", json={"name": "Core plan history"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "Persistent plans", "scope_mode": "unscoped"},
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    response = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.inventory_import",
            "entry_point": "kubernetes_cluster",
            "inputs": {
                "cluster_id": "history-cluster",
                "inventory_source": "operator inventory",
            },
        },
    )
    assert response.status_code == 200
    plan = response.json()
    assert plan["plan_id"]
    assert len(plan["plan_sha256"]) == 64
    history = client.get(f"{base}/operation-plans")
    assert history.status_code == 200
    assert [item["plan_id"] for item in history.json()["plans"]] == [plan["plan_id"]]
    detail = client.get(f"{base}/operation-plans/{plan['plan_id']}")
    assert detail.status_code == 200
    assert detail.json()["plan"]["selected_operation"] == "kubernetes.inventory_import"
    assert detail.json()["request"]["entry_point"] == "kubernetes_cluster"



def test_post_access_api_core_plan_resolves_linked_validated_session_evidence(
    monkeypatch,
) -> None:
    from types import SimpleNamespace
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord
    from vre.storage import create_engagement, create_project

    project = create_project("Post-access API planning")
    engagement = create_engagement(
        project.project_id,
        "Post-access API planning",
        assessment_profile="hybrid",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    engagement_id = engagement.engagement_id
    asset_id = str(uuid4())
    evidence_id = str(uuid4())
    context = AccessContextRecord(
        engagement_id=engagement_id,
        asset_id=asset_id,
        principal="reviewed-user",
        method="ssh",
        privilege="administrator",
        state="validated",
        source="operator_observation",
        actor="api-planner",
        evidence_record_ids=(evidence_id,),
    )
    asset = AssetRecord(
        asset_id=asset_id,
        project_id=project.project_id,
        asset_type="host",
        canonical_value="host.internal",
    )
    evidence = SimpleNamespace(
        record_id=evidence_id,
        engagement_id=engagement_id,
        subject_kind="asset",
        subject_id=asset_id,
        evidence_kind="validation",
        outcome="validated",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="e" * 64,
        supersedes_id=None,
    )
    monkeypatch.setattr(
        "vre.api.app.list_access_contexts", lambda _engagement_id: [context]
    )
    monkeypatch.setattr(
        "vre.api.app.list_engagement_evidence_records",
        lambda _engagement_id, *, limit=500: [evidence],
    )
    monkeypatch.setattr(
        "vre.api.app.list_assets",
        lambda _engagement_id: [{"asset": asset, "observation_count": 1}],
    )
    monkeypatch.setattr("vre.api.app.list_asset_relationships", lambda _id: [])

    response = client.post(
        f"/v1/engagements/{engagement_id}/operation-plan",
        json={
            "operation_id": "internal.environment_review",
            "entry_point": "post_access_context",
            "inputs": {"session_ref": context.session_id},
        },
    )

    assert response.status_code == 200
    plan = response.json()
    assert plan["entry_point"] == "post_access_context"
    source = next(
        item for item in plan["verified_evidence"]
        if item["key"] == "access.session_observations"
    )["sources"][0]
    assert source["record_id"] == evidence_id
    assert source["session_ref"] == context.session_id
    assert source["artifact_id"] == evidence.artifact_id
    assert source["artifact_sha256"] == evidence.artifact_sha256

def test_core_operation_plan_api_resolves_worker_feedback_source(
    monkeypatch,
) -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("API Worker feedback source")
    engagement = create_engagement(
        project.project_id,
        "API Worker feedback source",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    task_id = "00000000-0000-0000-0000-000000000101"
    event = {
        "event_id": 1,
        "task_id": task_id,
        "task_type": "core_operation",
        "task_status": "succeeded",
        "task_attempt": 2,
        "event_type": "core_operation_candidates_refreshed",
        "payload": {
            "engagement_id": engagement.engagement_id,
            "source_task_id": task_id,
            "source_attempt": 2,
            "source_plan_id": "00000000-0000-0000-0000-000000000201",
            "source_plan_sha256": "c" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "candidate-api-1",
                "operation_id": "network.service_inventory",
                "entry_point": "network_target",
            }],
        },
    }
    monkeypatch.setattr(
        "vre.api.app.list_all_engagement_core_operation_refreshes",
        lambda _engagement_id, max_events=10_000: [event],
    )

    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "network_target",
            "inputs": {"target": "192.0.2.40"},
            "source_feedback": {
                "source_task_id": task_id,
                "source_attempt": 2,
                "candidate_key": "candidate-api-1",
            },
        },
    )

    assert response.status_code == 200
    plan = response.json()
    stored = client.get(
        f"/v1/engagements/{engagement.engagement_id}/operation-plans/{plan['plan_id']}"
    )
    assert stored.status_code == 200
    assert stored.json()["request"]["source_feedback"] == {
        "source_task_id": task_id,
        "source_attempt": 2,
        "source_plan_id": "00000000-0000-0000-0000-000000000201",
        "source_plan_sha256": "c" * 64,
        "candidate_key": "candidate-api-1",
    }

    stale = client.post(
        f"/v1/engagements/{engagement.engagement_id}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "network_target",
            "inputs": {"target": "192.0.2.40"},
            "source_feedback": {
                "source_task_id": task_id,
                "source_attempt": 2,
                "candidate_key": "stale-candidate",
            },
        },
    )
    assert stale.status_code == 422
    assert "latest snapshot" in stale.json()["detail"]


def test_core_operation_plan_handoff_creates_policy_checked_task() -> None:
    project = client.post("/v1/projects", json={"name": "Core task handoff"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Core handoff engagement",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.inventory_import",
            "entry_point": "kubernetes_cluster",
            "inputs": {
                "cluster_id": "handoff-cluster",
                "inventory_source": "operator-provided inventory export",
            },
        },
    )
    assert planned.status_code == 200
    plan = planned.json()
    assert plan["status"] == "ready_for_analysis"

    payload = {
        "target": "198.51.100.57",
        "tool_id": "kubectl",
        "idempotency_key": "core-plan-handoff-001",
        "created_by": "handoff-operator",
    }
    response = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json=payload,
    )
    assert response.status_code == 200
    body = response.json()
    task = body["task"]
    assert task["status"] == "awaiting_operator"
    assert task["action"] == "passive_collection"
    assert task["scope_decision_id"]
    assert task["input"]["aptt_core_operation"] == {
        "plan_id": plan["plan_id"],
        "plan_sha256": plan["plan_sha256"],
        "operation_id": "kubernetes.inventory_import",
        "entry_point": "kubernetes_cluster",
    }
    assert task["input"]["operator_inputs"] == {
        "cluster_id": "handoff-cluster",
        "inventory_source": "operator-provided inventory export",
    }
    assert body["handoff"] == {
        "scope_advisory_recorded": True,
        "impact_profile_recorded": True,
        "operating_mode_applied": True,
        "automatic_execution": False,
    }

    assert body["lifecycle"]["task_id"] == task["task_id"]
    assert body["lifecycle"]["plan_id"] == plan["plan_id"]
    assert body["lifecycle"]["automatic_execution"] is False

    repeated_payload = {**payload, "idempotency_key": "core-plan-handoff-002"}
    repeated = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json=repeated_payload,
    )
    assert repeated.status_code == 200
    assert repeated.json()["task"]["task_id"] == task["task_id"]
    assert repeated.json()["lifecycle"]["handoff_id"] == body["lifecycle"]["handoff_id"]

    history = client.get(f"{base}/operation-handoffs")
    assert history.status_code == 200
    assert len(history.json()["handoffs"]) == 1
    assert history.json()["handoffs"][0]["task_status"] == "awaiting_operator"
    assert history.json()["automatic_execution"] is False
    assert history.json()["has_more"] is False
    assert history.json()["next_cursor"] is None
    invalid_cursor = client.get(
        f"{base}/operation-handoffs",
        params={"before_handoff_id": body["lifecycle"]["handoff_id"]},
    )
    assert invalid_cursor.status_code == 422
    naive_cursor = client.get(
        f"{base}/operation-handoffs",
        params={
            "before_created_at": "2026-12-24T00:00:00",
            "before_handoff_id": body["lifecycle"]["handoff_id"],
        },
    )
    assert naive_cursor.status_code == 422



def test_post_access_api_handoff_reloads_current_context_and_full_evidence_history(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    from vre.storage import create_engagement, create_project

    project = create_project("Post-access API handoff")
    engagement = create_engagement(
        project.project_id,
        "Post-access API handoff",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    engagement_id = engagement.engagement_id
    stored_plan = {
        "plan_id": "plan-post-access-api",
        "engagement_id": engagement_id,
        "entry_point": "post_access_context",
    }
    contexts = [SimpleNamespace(session_id="session-api")]
    evidence_records = [SimpleNamespace(record_id="evidence-api")]
    captured: dict[str, object] = {}

    monkeypatch.setattr(
        "vre.api.app.get_core_operation_plan",
        lambda _engagement_id, _plan_id: stored_plan,
    )
    monkeypatch.setattr(
        "vre.api.app.list_access_contexts",
        lambda requested_engagement_id: (
            captured.update(access_engagement_id=requested_engagement_id)
            or contexts
        ),
    )
    monkeypatch.setattr(
        "vre.api.app.list_engagement_evidence_records",
        lambda requested_engagement_id, *, limit=500: (
            captured.update(
                evidence_engagement_id=requested_engagement_id,
                evidence_limit=limit,
            )
            or evidence_records
        ),
    )
    monkeypatch.setattr(
        "vre.api.app.handoff_core_operation_plan",
        lambda **kwargs: (
            captured.update(handoff=kwargs)
            or {
                "task": {"task_id": "task-post-access-api"},
                "handoff": {"automatic_execution": False},
            }
        ),
    )

    response = client.post(
        f"/v1/engagements/{engagement_id}/operation-plans/"
        "plan-post-access-api/tasks",
        json={
            "target": "session-api",
            "tool_id": "operator-review",
            "idempotency_key": "post-access-api-handoff-1",
            "created_by": "api-operator",
        },
    )

    assert response.status_code == 200
    assert captured["access_engagement_id"] == engagement_id
    assert captured["evidence_engagement_id"] == engagement_id
    assert captured["evidence_limit"] is None
    assert captured["handoff"]["access_contexts"] == contexts
    assert captured["handoff"]["evidence_records"] == evidence_records
    assert response.json()["handoff"]["automatic_execution"] is False

def test_core_operation_plan_exposes_persisted_task_results_and_verified_artifacts() -> None:
    from sqlalchemy.exc import DBAPIError

    from vre.storage import (
        _connect,
        list_task_events,
        resolve_core_task_artifact_evidence,
        save_task_artifact,
    )

    project = client.post("/v1/projects", json={"name": "Core result provenance"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Core result provenance",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.inventory_import",
            "entry_point": "kubernetes_cluster",
            "inputs": {
                "cluster_id": "result-cluster",
                "inventory_source": "operator-supplied inventory export",
            },
        },
    )
    assert planned.status_code == 200
    plan = planned.json()
    handoff = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={
            "target": "198.51.100.58",
            "tool_id": "kubectl",
            "idempotency_key": "core-result-handoff-001",
            "created_by": "result-operator",
        },
    )
    assert handoff.status_code == 200
    task_id = handoff.json()["task"]["task_id"]

    for action in ("operator_start", "dispatch"):
        transitioned = client.post(
            f"/v1/tasks/{task_id}/transition",
            json={"action": action, "actor": "result-worker"},
        )
        assert transitioned.status_code == 200
    stale_artifact = save_task_artifact(
        task_id,
        name="inventory-attempt-1.partial.json",
        media_type="application/json",
        content=b'{"kind":"List","items":[{"partial":true}]}',
        actor="result-worker",
    )
    failed = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={"action": "fail", "actor": "result-worker", "error": "worker interrupted"},
    )
    assert failed.status_code == 200
    assert failed.json()["status"] == "failed"
    retried = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={
            "action": "retry", "actor": "result-operator",
            "acknowledge_uncertain": True,
            "retry_reason": "Reviewed incomplete inventory and approved a new attempt.",
        },
    )
    assert retried.status_code == 200
    assert retried.json()["status"] == "queued"
    transitioned = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={"action": "dispatch", "actor": "result-worker"},
    )
    assert transitioned.status_code == 200

    artifact_bytes = b'{"kind":"List","items":[]}'
    artifact = save_task_artifact(
        task_id,
        name="inventory.json",
        media_type="application/json",
        content=artifact_bytes,
        actor="result-worker",
    )
    completed = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={
            "action": "complete",
            "actor": "result-worker",
            "result": {"objects_parsed": 12, "warnings": []},
        },
    )
    assert completed.status_code == 200
    assert completed.json()["status"] == "succeeded"

    events_before_replay = list_task_events(task_id)
    replayed_handoff = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={
            "target": "198.51.100.58",
            "tool_id": "kubectl",
            "idempotency_key": "core-result-handoff-001",
            "created_by": "result-operator",
        },
    )
    assert replayed_handoff.status_code == 200
    assert replayed_handoff.json()["task"]["task_id"] == task_id
    assert replayed_handoff.json()["task"]["status"] == "succeeded"
    assert list_task_events(task_id) == events_before_replay

    conflicting_handoff = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={
            "target": "198.51.100.59",
            "tool_id": "kubectl",
            "idempotency_key": "core-result-handoff-001",
            "created_by": "result-operator",
        },
    )
    assert conflicting_handoff.status_code == 409
    assert "already associated with different parameters" in (
        conflicting_handoff.json()["detail"]
    )

    response = client.get(
        f"{base}/operation-plans/{plan['plan_id']}/task-results"
    )
    assert response.status_code == 200
    body = response.json()
    assert body["evidence_promotion"] == "requires_semantic_review"
    assert len(body["task_results"]) == 1
    result = body["task_results"][0]
    assert result["task_id"] == task_id
    assert result["status"] == "succeeded"
    assert result["result"] == {"objects_parsed": 12, "warnings": []}
    assert result["result_provenance_status"] == (
        "task_lifecycle_persisted_not_independently_signed"
    )
    assert result["plan_lineage"] == {
        "plan_id": plan["plan_id"],
        "plan_sha256": plan["plan_sha256"],
        "operation_id": "kubernetes.inventory_import",
        "entry_point": "kubernetes_cluster",
    }
    assert len(result["artifacts"]) == 2
    stale_result_artifact = next(
        item for item in result["artifacts"]
        if item["artifact_id"] == stale_artifact["artifact_id"]
    )
    current_result_artifact = next(
        item for item in result["artifacts"]
        if item["artifact_id"] == artifact["artifact_id"]
    )
    assert stale_result_artifact["attempt"] == 1
    assert stale_result_artifact["current_attempt"] is False
    assert current_result_artifact == {
        "artifact_id": artifact["artifact_id"],
        "name": "inventory.json",
        "media_type": "application/json",
        "sha256": artifact["sha256"],
        "size_bytes": len(artifact_bytes),
        "attempt": 2,
        "current_attempt": True,
        "created_at": artifact["created_at"].isoformat(),
        "created_by": "result-worker",
        "integrity_verified": True,
        "semantic_review_status": "not_reviewed",
    }
    assert result["evidence_eligible"] is False
    original_task_input = handoff.json()["task"]["input"]
    assert result["verified_evidence_lineage"] == original_task_input["verified_evidence"]
    assert result["expected_evidence"] == original_task_input["expected_evidence"]

    # A Task cannot retain a matching plan ID/SHA while silently replacing
    # the evidence lineage that was snapshotted from that plan.
    tampered_evidence_input = json.loads(json.dumps(original_task_input))
    tampered_evidence_input["verified_evidence"] = [{"key": "forged.evidence"}]
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET input_json = CAST(? AS JSONB) WHERE task_id = ?",
            (json.dumps(tampered_evidence_input), task_id),
        )
    rejected_lineage = client.get(
        f"{base}/operation-plans/{plan['plan_id']}/task-results"
    )
    assert rejected_lineage.status_code == 409
    assert "evidence lineage differs" in rejected_lineage.json()["detail"]
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET input_json = CAST(? AS JSONB) WHERE task_id = ?",
            (json.dumps(original_task_input), task_id),
        )

    stale_review = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/artifacts/{stale_artifact['artifact_id']}/review",
        json={
            "decision": "accepted",
            "evidence_category": "kubernetes.inventory",
            "actor": "review-operator",
            "rationale": "A partial artifact from a failed attempt must not be promoted.",
        },
    )
    assert stale_review.status_code == 409
    assert "successful current attempt" in stale_review.json()["detail"]

    invalid_category = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/artifacts/{artifact['artifact_id']}/review",
        json={
            "decision": "accepted",
            "evidence_category": "kubernetes.audit_events",
            "actor": "review-operator",
            "rationale": "This category is not produced by the selected inventory operation.",
        },
    )
    assert invalid_category.status_code == 409
    assert "evidence category produced by this operation" in (
        invalid_category.json()["detail"]
    )

    accepted = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/artifacts/{artifact['artifact_id']}/review",
        json={
            "decision": "accepted",
            "evidence_category": "kubernetes.inventory",
            "actor": "review-operator",
            "rationale": "Artifact contents and source context were manually checked.",
        },
    )
    assert accepted.status_code == 200
    assert accepted.json()["integrity_verified"] is True
    assert accepted.json()["decision"] == "accepted"
    assert accepted.json()["attempt"] == 2
    assert accepted.json()["current_attempt"] is True

    resolved_evidence = resolve_core_task_artifact_evidence(engagement["engagement_id"])
    assert resolved_evidence["kubernetes.inventory"]["sources"][0]["target"] == (
        "198.51.100.58"
    )

    # A reviewed artifact must stop satisfying prerequisites if its Task
    # lineage is later found to differ from the immutable plan snapshot.
    original_task_input = handoff.json()["task"]["input"]

    tampered_context_input = json.loads(json.dumps(original_task_input))
    tampered_context_input["operator_inputs"]["cluster_id"] = "different-cluster"
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET input_json = CAST(? AS JSONB) WHERE task_id = ?",
            (json.dumps(tampered_context_input), task_id),
        )
    assert resolve_core_task_artifact_evidence(engagement["engagement_id"]) == {}
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET input_json = CAST(? AS JSONB) WHERE task_id = ?",
            (json.dumps(original_task_input), task_id),
        )

    tampered_task_input = json.loads(json.dumps(original_task_input))
    tampered_task_input["aptt_core_operation"]["plan_sha256"] = "0" * 64
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET input_json = CAST(? AS JSONB) WHERE task_id = ?",
            (json.dumps(tampered_task_input), task_id),
        )
    assert resolve_core_task_artifact_evidence(engagement["engagement_id"]) == {}
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET input_json = CAST(? AS JSONB) WHERE task_id = ?",
            (json.dumps(original_task_input), task_id),
        )

    with pytest.raises(
        DBAPIError,
        match="Core Task artifact review history is append-only",
    ):
        with _connect() as connection:
            connection.execute(
                "UPDATE core_task_artifact_reviews SET rationale = ? WHERE review_id = ?",
                ("tampered", accepted.json()["review_id"]),
            )
    with pytest.raises(
        DBAPIError,
        match="Core Task artifact review history is append-only",
    ):
        with _connect() as connection:
            connection.execute(
                "DELETE FROM core_task_artifact_reviews WHERE review_id = ?",
                (accepted.json()["review_id"],),
            )

    reviews = client.get(
        f"{base}/operation-plans/{plan['plan_id']}/artifact-reviews"
    )
    assert reviews.status_code == 200
    assert len(reviews.json()["history"]) == 1
    review_history = reviews.json()["history"][0]
    assert review_history["artifact_attempt"] == 2
    assert review_history["task_attempt"] == 2
    assert review_history["current_attempt"] is True
    grant = reviews.json()["current_evidence_grants"][0]
    assert grant["evidence_category"] == "kubernetes.inventory"
    assert grant["attempt"] == 2
    assert grant["current_attempt"] is True

    replanned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_inventory",
            "inputs": {"cluster_id": "result-cluster"},
        },
    )
    assert replanned.status_code == 200
    missing_keys = {
        item["key"] for item in replanned.json()["missing_prerequisites"]
    }
    assert "kubernetes.inventory" not in missing_keys
    assert "kubernetes.rbac_bindings" in missing_keys
    assert "kubernetes.audit_events" in missing_keys

    rejected = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/artifacts/{artifact['artifact_id']}/review",
        json={
            "decision": "rejected",
            "actor": "second-reviewer",
            "rationale": "A later review found the supplied inventory incomplete.",
        },
    )
    assert rejected.status_code == 200
    assert rejected.json()["decision"] == "rejected"
    after_rejection = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_inventory",
            "inputs": {"cluster_id": "result-cluster"},
        },
    )
    assert after_rejection.status_code == 200
    rejected_missing = {
        item["key"] for item in after_rejection.json()["missing_prerequisites"]
    }
    assert "kubernetes.inventory" in rejected_missing


def test_core_operation_plan_explicit_asset_binding_is_engagement_scoped() -> None:
    project = client.post("/v1/projects", json={"name": "Explicit asset binding"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Explicit asset binding",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    other_engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "Other asset boundary", "scope_mode": "unscoped"},
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    asset = client.post(
        f"{base}/assets",
        json={"asset_type": "ip_address", "value": "192.0.2.44"},
    ).json()["asset"]
    foreign_asset = client.post(
        f"/v1/engagements/{other_engagement['engagement_id']}/assets",
        json={"asset_type": "ip_address", "value": "192.0.2.45"},
    ).json()["asset"]
    url_asset = client.post(
        f"{base}/assets",
        json={"asset_type": "url", "value": "https://app.example.test/api"},
    ).json()["asset"]

    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "asset_id": asset["asset_id"],
        },
    )
    assert planned.status_code == 200
    plan = planned.json()
    assert plan["status"] == "ready_for_analysis"
    assert plan["asset_binding"] == {
        "asset_id": asset["asset_id"],
        "asset_type": "ip_address",
        "canonical_value": "192.0.2.44",
        "input_key": "target",
        "binding_mode": "operator_selected",
    }
    assert plan["plan_id"]
    history = client.get(f"{base}/operation-plans/{plan['plan_id']}").json()
    assert history["request"]["asset_id"] == asset["asset_id"]
    assert history["request"]["inputs"]["target"] == "192.0.2.44"

    web_plan = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "web.endpoint_inventory",
            "entry_point": "web_url",
            "asset_id": url_asset["asset_id"],
        },
    )
    assert web_plan.status_code == 200
    assert web_plan.json()["asset_binding"]["input_key"] == "base_url"
    web_history = client.get(
        f"{base}/operation-plans/{web_plan.json()['plan_id']}"
    ).json()
    assert web_history["request"]["inputs"]["base_url"] == (
        "https://app.example.test/api"
    )

    cluster_asset = client.post(
        f"{base}/assets",
        json={"asset_type": "k8s_cluster", "value": "cluster-prod"},
    ).json()["asset"]
    cluster_plan = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_cluster",
            "asset_id": cluster_asset["asset_id"],
        },
    )
    assert cluster_plan.status_code == 200
    assert cluster_plan.json()["asset_binding"]["input_key"] == "cluster_id"
    cluster_history = client.get(
        f"{base}/operation-plans/{cluster_plan.json()['plan_id']}"
    ).json()
    assert cluster_history["request"]["inputs"]["cluster_id"] == "cluster-prod"

    host_asset = client.post(
        f"{base}/assets",
        json={"asset_type": "host", "value": "app-node-01"},
    ).json()["asset"]
    host_plan = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "persistence.research_review",
            "entry_point": "host_context",
            "asset_id": host_asset["asset_id"],
        },
    )
    assert host_plan.status_code == 200
    assert host_plan.json()["asset_binding"]["input_key"] == "host_ref"
    host_history = client.get(
        f"{base}/operation-plans/{host_plan.json()['plan_id']}"
    ).json()
    assert host_history["request"]["inputs"]["host_ref"] == "app-node-01"

    sbom_asset = client.post(
        f"{base}/assets",
        json={"asset_type": "sbom_document", "value": "artifacts/sbom.json"},
    ).json()["asset"]
    sbom_plan = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "source.sbom_import",
            "entry_point": "sbom",
            "asset_id": sbom_asset["asset_id"],
        },
    )
    assert sbom_plan.status_code == 200
    sbom_history = client.get(
        f"{base}/operation-plans/{sbom_plan.json()['plan_id']}"
    ).json()
    assert sbom_history["request"]["inputs"]["source_ref"] == "artifacts/sbom.json"

    unsupported = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "source.code_review",
            "entry_point": "source_repository",
            "asset_id": asset["asset_id"],
        },
    )
    assert unsupported.status_code == 422
    assert "does not accept explicit asset binding" in unsupported.json()["detail"]

    handoff = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={
            "target": "192.0.2.44",
            "tool_id": "nmap",
            "idempotency_key": "explicit-asset-binding-001",
            "created_by": "asset-operator",
        },
    )
    assert handoff.status_code == 200
    assert handoff.json()["task"]["target"] == "192.0.2.44"
    assert handoff.json()["handoff"]["scope_advisory_recorded"] is True
    assert handoff.json()["handoff"]["impact_profile_recorded"] is True

    wrong_type = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "asset_id": url_asset["asset_id"],
        },
    )
    assert wrong_type.status_code == 422
    assert "cannot populate 'target'" in wrong_type.json()["detail"]

    foreign = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "asset_id": foreign_asset["asset_id"],
        },
    )
    assert foreign.status_code == 404

    conflict = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "asset_id": asset["asset_id"],
            "inputs": {"target": "192.0.2.99"},
        },
    )
    assert conflict.status_code == 422
    assert "conflicts with the explicitly selected asset" in conflict.json()["detail"]


def test_core_operation_handoff_binds_network_task_target_to_plan_context() -> None:
    project = client.post("/v1/projects", json={"name": "Network target binding"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Network target binding",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "inputs": {"target": "192.0.2.11"},
        },
    )
    assert planned.status_code == 200
    plan = planned.json()
    assert plan["status"] == "ready_for_analysis"

    payload = {
        "tool_id": "nmap",
        "idempotency_key": "network-context-handoff-001",
        "created_by": "context-operator",
    }
    mismatched = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={**payload, "target": "192.0.2.10"},
    )
    assert mismatched.status_code == 409
    assert "Task target must exactly match" in mismatched.json()["detail"]

    matched = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={**payload, "target": "192.0.2.11"},
    )
    assert matched.status_code == 200
    assert matched.json()["task"]["target"] == "192.0.2.11"


def test_core_operation_plan_handoff_rejects_unready_plan() -> None:
    project = client.post("/v1/projects", json={"name": "Unready Core handoff"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Missing prerequisites",
            "scope_mode": "unscoped",
            "assessment_profile": "gray_box",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "kubernetes.rbac_path_review",
            "entry_point": "kubernetes_inventory",
            "inputs": {"cluster_id": "missing-evidence-cluster"},
        },
    )
    assert planned.status_code == 200
    assert planned.json()["status"] == "needs_prerequisites"
    response = client.post(
        f"{base}/operation-plans/{planned.json()['plan_id']}/tasks",
        json={
            "target": "kubernetes://missing-evidence-cluster",
            "tool_id": "kubectl",
            "idempotency_key": "unready-plan-handoff-001",
            "created_by": "handoff-operator",
        },
    )
    assert response.status_code == 409
    assert "complete required inputs/evidence" in response.json()["detail"]


def test_core_operation_plan_history_is_engagement_scoped() -> None:
    project = client.post("/v1/projects", json={"name": "Plan isolation"}).json()
    first = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "First plan scope", "scope_mode": "unscoped"},
    ).json()
    second = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "Second plan scope", "scope_mode": "unscoped"},
    ).json()
    plan = client.post(
        f"/v1/engagements/{first['engagement_id']}/operation-plan",
        json={
            "operation_id": "kubernetes.inventory_import",
            "entry_point": "kubernetes_cluster",
            "inputs": {"cluster_id": "scope-test"},
        },
    ).json()
    foreign = client.get(
        f"/v1/engagements/{second['engagement_id']}/operation-plans/{plan['plan_id']}"
    )
    assert foreign.status_code == 404


def test_core_network_artifact_evidence_rejects_task_target_tampering() -> None:
    from vre.storage import _connect, resolve_core_task_artifact_evidence, save_task_artifact

    project = client.post("/v1/projects", json={"name": "Network evidence target binding"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Network target binding",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.service_inventory",
            "entry_point": "network_target",
            "inputs": {"target": "198.51.100.59"},
        },
    )
    assert planned.status_code == 200
    plan = planned.json()
    assert plan["status"] == "ready_for_analysis"

    handoff = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/tasks",
        json={
            "target": "198.51.100.59",
            "tool_id": "nmap",
            "idempotency_key": "network-target-evidence-001",
            "created_by": "network-reviewer",
        },
    )
    assert handoff.status_code == 200
    task_id = handoff.json()["task"]["task_id"]
    for action in ("operator_start", "dispatch"):
        transitioned = client.post(
            f"/v1/tasks/{task_id}/transition",
            json={"action": action, "actor": "network-worker"},
        )
        assert transitioned.status_code == 200
    completed = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={
            "action": "complete",
            "actor": "network-worker",
            "result": {"hosts": 1, "services": 1},
        },
    )
    assert completed.status_code == 200

    artifact = save_task_artifact(
        task_id,
        name="network-inventory.json",
        media_type="application/json",
        content=b'{"hosts":[{"address":"198.51.100.59"}]}',
        actor="network-worker",
    )
    accepted = client.post(
        f"{base}/operation-plans/{plan['plan_id']}/artifacts/{artifact['artifact_id']}/review",
        json={
            "decision": "accepted",
            "evidence_category": "network.services",
            "actor": "network-reviewer",
            "rationale": "The inventory artifact was checked against the requested target.",
        },
    )
    assert accepted.status_code == 200
    resolved = resolve_core_task_artifact_evidence(engagement["engagement_id"])
    assert resolved["network.services"]["sources"][0]["target"] == "198.51.100.59"

    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET target = ? WHERE task_id = ?",
            ("198.51.100.60", task_id),
        )
    assert resolve_core_task_artifact_evidence(engagement["engagement_id"]) == {}
    with _connect() as connection:
        connection.execute(
            "UPDATE tasks SET target = ? WHERE task_id = ?",
            ("198.51.100.59", task_id),
        )
    assert resolve_core_task_artifact_evidence(engagement["engagement_id"]) == resolved


def test_core_planner_resolves_sbom_only_within_owning_engagement() -> None:
    import json

    from vre.storage import _connect, get_engagement_sbom_document

    project = client.post(
        "/v1/projects", json={"name": "Engagement-scoped SBOM evidence"}
    ).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "SBOM evidence owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    other_project = client.post(
        "/v1/projects", json={"name": "Foreign SBOM evidence"}
    ).json()
    other_engagement = client.post(
        f"/v1/projects/{other_project['project_id']}/engagements",
        json={
            "name": "Different SBOM owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        }],
    }
    imported = client.post(
        "/v1/analyze",
        json={
            "raw_text": json.dumps(document),
            "format": "auto",
            "source_name": "requirements.cdx.json",
            "enrich": False,
            "store": True,
            "engagement_id": engagement["engagement_id"],
        },
    )
    assert imported.status_code == 200
    report_id = imported.json()["report_id"]

    accepted = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/operation-plan",
        json={
            "operation_id": "source.dependency_review",
            "entry_point": "sbom",
            "inputs": {"source_ref": f"report:{report_id}"},
            "evidence_sources": [{
                "source_type": "sbom_report_artifact",
                "source_id": str(report_id),
            }],
        },
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "ready_for_analysis"
    verified = next(
        item for item in accepted.json()["verified_evidence"]
        if item["key"] == "source.components"
    )
    assert verified["sources"][0]["artifact_sha256"] == imported.json()["source_sha256"]
    assert verified["sources"][0]["component_count"] == 1
    assert verified["sources"][0]["components"][0]["name"] == "requests"
    assert verified["sources"][0]["components"][0]["version"] == "2.31.0"
    assert verified["sources"][0]["components"][0]["purl"] == (
        "pkg:pypi/requests@2.31.0"
    )

    rejected = client.post(
        f"/v1/engagements/{other_engagement['engagement_id']}/operation-plan",
        json={
            "operation_id": "source.dependency_review",
            "entry_point": "sbom",
            "inputs": {"source_ref": f"report:{report_id}"},
            "evidence_sources": [{
                "source_type": "sbom_report_artifact",
                "source_id": str(report_id),
            }],
        },
    )
    assert rejected.status_code == 422

    original = get_engagement_sbom_document(engagement["engagement_id"], report_id)
    assert original is not None
    with _connect() as connection:
        stored = connection.execute(
            "SELECT report_json FROM reports WHERE id = ?", (report_id,)
        ).fetchone()
        original_report = stored["report_json"]
        tampered_report = dict(original_report)
        tampered_report["components"] = []
        connection.execute(
            "UPDATE reports SET report_json = CAST(? AS JSONB) WHERE id = ?",
            (json.dumps(tampered_report), report_id),
        )
    try:
        with pytest.raises(RuntimeError, match="normalized metadata integrity"):
            get_engagement_sbom_document(engagement["engagement_id"], report_id)
    finally:
        with _connect() as connection:
            connection.execute(
                "UPDATE reports SET report_json = CAST(? AS JSONB) WHERE id = ?",
                (json.dumps(original_report), report_id),
            )

    with _connect() as connection:
        stored_document = connection.execute(
            "SELECT document_json FROM sbom_report_artifacts WHERE report_id = ?",
            (report_id,),
        ).fetchone()
        original_document = stored_document["document_json"]
        tampered_document = dict(original_document)
        tampered_document["name"] = "tampered-metadata"
        connection.execute(
            "UPDATE sbom_report_artifacts SET document_json = CAST(? AS JSONB) "
            "WHERE report_id = ?",
            (json.dumps(tampered_document), report_id),
        )
    try:
        with pytest.raises(RuntimeError, match="normalized metadata integrity"):
            get_engagement_sbom_document(engagement["engagement_id"], report_id)
    finally:
        with _connect() as connection:
            connection.execute(
                "UPDATE sbom_report_artifacts SET document_json = CAST(? AS JSONB) "
                "WHERE report_id = ?",
                (json.dumps(original_document), report_id),
            )


def test_core_planner_resolves_network_report_only_for_matching_engagement_and_target() -> None:
    from vre.storage import _connect, get_engagement_network_report

    project = client.post(
        "/v1/projects", json={"name": "Engagement-scoped network evidence"}
    ).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Network report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    other_project = client.post(
        "/v1/projects", json={"name": "Foreign network evidence"}
    ).json()
    other_engagement = client.post(
        f"/v1/projects/{other_project['project_id']}/engagements",
        json={
            "name": "Different network report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    raw_report = (
        "Nmap scan report for 192.0.2.44\n"
        "Host is up.\n"
        "PORT   STATE SERVICE VERSION\n"
        "443/tcp open https nginx 1.24.0"
    )
    imported = client.post(
        "/v1/analyze",
        json={
            "raw_text": raw_report,
            "format": "nmap",
            "source_name": "network-inventory.nmap",
            "enrich": False,
            "store": True,
            "engagement_id": engagement["engagement_id"],
        },
    )
    assert imported.status_code == 200, imported.text
    report_id = imported.json()["report_id"]
    assert isinstance(report_id, int)

    def plan(engagement_id: str, target: str):
        return client.post(
            f"/v1/engagements/{engagement_id}/operation-plan",
            json={
                "operation_id": "network.service_inventory",
                "entry_point": "network_target",
                "inputs": {"target": target},
                "evidence_sources": [{
                    "source_type": "network_report_artifact",
                    "source_id": str(report_id),
                }],
            },
        )

    accepted = plan(engagement["engagement_id"], "192.0.2.44")
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "ready_for_analysis"
    verified = {item["key"]: item for item in accepted.json()["verified_evidence"]}
    assert verified["network.hosts"]["sources"][0]["artifact_sha256"] == (
        imported.json()["source_sha256"]
    )
    assert verified["network.services"]["sources"][0]["target"] == "192.0.2.44"
    assert verified["network.services"]["sources"][0]["target_binding_verified"] is True

    wrong_target = plan(engagement["engagement_id"], "192.0.2.45")
    assert wrong_target.status_code == 422
    foreign = plan(other_engagement["engagement_id"], "192.0.2.44")
    assert foreign.status_code == 422

    original = get_engagement_network_report(engagement["engagement_id"], report_id)
    assert original is not None
    tampered_report = dict(original["report"])
    tampered_report["services"] = []
    with _connect() as connection:
        connection.execute(
            "UPDATE reports SET report_json = CAST(? AS JSONB) WHERE id = ?",
            (json.dumps(tampered_report), report_id),
        )
    try:
        try:
            get_engagement_network_report(engagement["engagement_id"], report_id)
        except RuntimeError as exc:
            assert "normalized metadata" in str(exc)
        else:
            raise AssertionError(
                "Tampered normalized report metadata must fail integrity validation."
            )
    finally:
        with _connect() as connection:
            connection.execute(
                "UPDATE reports SET report_json = CAST(? AS JSONB) WHERE id = ?",
                (json.dumps(original["report"]), report_id),
            )
    tampered = original["content"].replace(b"Nmap", b"Xmap", 1)
    with _connect() as connection:
        connection.execute(
            "UPDATE report_source_artifacts SET content = ? WHERE report_id = ?",
            (tampered, report_id),
        )
    try:
        try:
            get_engagement_network_report(engagement["engagement_id"], report_id)
        except RuntimeError as exc:
            assert "SHA-256" in str(exc)
        else:
            raise AssertionError("Tampered network source bytes must fail integrity validation.")
    finally:
        with _connect() as connection:
            connection.execute(
                "UPDATE report_source_artifacts SET content = ? WHERE report_id = ?",
                (original["content"], report_id),
            )
    restored = plan(engagement["engagement_id"], "192.0.2.44")
    assert restored.status_code == 200, restored.text




def test_core_planner_resolves_web_report_only_within_engagement_and_origin() -> None:
    from vre.storage import _connect, get_engagement_network_report

    project = client.post(
        "/v1/projects", json={"name": "Engagement-scoped web evidence"}
    ).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Web report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "low_impact",
        },
    ).json()
    other_project = client.post(
        "/v1/projects", json={"name": "Foreign web evidence"}
    ).json()
    other_engagement = client.post(
        f"/v1/projects/{other_project['project_id']}/engagements",
        json={
            "name": "Different web report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    raw_report = """<OWASPZAPReport>
      <site name="https://app.example.test">
        <alerts>
          <alertitem>
            <pluginid>100</pluginid>
            <alert>Exposed API endpoint</alert>
            <riskcode>2</riskcode>
            <desc>API endpoint observed during authorized scan.</desc>
            <instances>
              <instance>
                <uri>https://app.example.test/api/v1/users</uri>
              </instance>
            </instances>
          </alertitem>
        </alerts>
      </site>
    </OWASPZAPReport>"""
    imported = client.post(
        "/v1/analyze",
        json={
            "raw_text": raw_report,
            "format": "zap_xml",
            "source_name": "zap-report.xml",
            "enrich": False,
            "store": True,
            "engagement_id": engagement["engagement_id"],
        },
    )
    assert imported.status_code == 200, imported.text
    report_id = imported.json()["report_id"]
    assert isinstance(report_id, int)

    def plan(engagement_id: str, base_url: str):
        return client.post(
            f"/v1/engagements/{engagement_id}/operation-plan",
            json={
                "operation_id": "web.endpoint_inventory",
                "entry_point": "web_url",
                "inputs": {"base_url": base_url},
                "evidence_sources": [{
                    "source_type": "web_report_artifact",
                    "source_id": str(report_id),
                }],
            },
        )

    accepted = plan(engagement["engagement_id"], "https://app.example.test")
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "ready_for_analysis"
    verified = {item["key"]: item for item in accepted.json()["verified_evidence"]}
    endpoint_source = verified["web.endpoints"]["sources"][0]
    assert endpoint_source["artifact_sha256"] == imported.json()["source_sha256"]
    assert endpoint_source["base_url"] == "https://app.example.test"
    assert endpoint_source["base_url_binding_verified"] is True
    assert endpoint_source["endpoint_count"] == 1
    api_source = verified["web.api_surface"]["sources"][0]
    assert api_source["endpoints"][0]["path"] == "/api/v1/users"

    wrong_origin = plan(engagement["engagement_id"], "https://other.example.test")
    assert wrong_origin.status_code == 422
    foreign = plan(other_engagement["engagement_id"], "https://app.example.test")
    assert foreign.status_code == 422

    original = get_engagement_network_report(engagement["engagement_id"], report_id)
    assert original is not None
    tampered = original["content"].replace(b"OWASPZAPReport", b"XWASPZAPReport", 1)
    with _connect() as connection:
        connection.execute(
            "UPDATE report_source_artifacts SET content = ? WHERE report_id = ?",
            (tampered, report_id),
        )
    try:
        try:
            get_engagement_network_report(engagement["engagement_id"], report_id)
        except RuntimeError as exc:
            assert "SHA-256" in str(exc)
        else:
            raise AssertionError("Tampered web source bytes must fail integrity validation.")
    finally:
        with _connect() as connection:
            connection.execute(
                "UPDATE report_source_artifacts SET content = ? WHERE report_id = ?",
                (original["content"], report_id),
            )
    restored = plan(engagement["engagement_id"], "https://app.example.test")
    assert restored.status_code == 200, restored.text


def test_core_planner_resolves_source_code_report_only_within_engagement() -> None:
    from vre.storage import _connect, get_engagement_report_source

    project = client.post(
        "/v1/projects", json={"name": "Engagement-scoped source-code evidence"}
    ).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Source-code report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    other_project = client.post(
        "/v1/projects", json={"name": "Foreign source-code evidence"}
    ).json()
    other_engagement = client.post(
        f"/v1/projects/{other_project['project_id']}/engagements",
        json={
            "name": "Different source-code report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    raw_source = (
        "def view(request):\n"
        "    command = request.GET.get('cmd')\n"
        "    subprocess.run(command, shell=True)\n"
    )
    imported = client.post(
        "/v1/analyze",
        json={
            "raw_text": raw_source,
            "format": "source_code",
            "source_name": "views.py",
            "enrich": False,
            "store": True,
            "engagement_id": engagement["engagement_id"],
        },
    )
    assert imported.status_code == 200, imported.text
    report_id = imported.json()["report_id"]
    assert imported.json()["parser"] == "source_code"
    assert imported.json()["findings"][0]["cwe_ids"] == ["CWE-78"]

    def plan(engagement_id: str, source_ref: str):
        return client.post(
            f"/v1/engagements/{engagement_id}/operation-plan",
            json={
                "operation_id": "source.code_review",
                "entry_point": "source_file",
                "inputs": {"source_ref": source_ref},
                "evidence_sources": [{
                    "source_type": "source_code_report_artifact",
                    "source_id": str(report_id),
                }],
            },
        )

    accepted = plan(engagement["engagement_id"], f"report:{report_id}")
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "ready_for_analysis"
    verified = {
        item["key"]: item for item in accepted.json()["verified_evidence"]
    }
    source = verified["source.findings"]["sources"][0]
    assert source["artifact_sha256"] == imported.json()["source_sha256"]
    assert source["source_ref_binding_verified"] is True
    assert source["confirmation_status"] == "not_confirmed"
    assert source["finding_count"] == 1
    assert source["cwe_ids"] == ["CWE-78"]
    assert source["findings"][0]["location"] == {
        "file": "views.py",
        "line": 3,
        "column": 4,
    }

    wrong_reference = plan(engagement["engagement_id"], "report:999999")
    assert wrong_reference.status_code == 422
    foreign = plan(other_engagement["engagement_id"], f"report:{report_id}")
    assert foreign.status_code == 422

    original = get_engagement_report_source(engagement["engagement_id"], report_id)
    assert original is not None
    tampered_report = dict(original["report"])
    tampered_report["findings"] = []
    with _connect() as connection:
        connection.execute(
            "UPDATE reports SET report_json = CAST(? AS JSONB) WHERE id = ?",
            (json.dumps(tampered_report), report_id),
        )
    try:
        with pytest.raises(RuntimeError, match="normalized metadata integrity"):
            get_engagement_report_source(engagement["engagement_id"], report_id)
    finally:
        with _connect() as connection:
            connection.execute(
                "UPDATE reports SET report_json = CAST(? AS JSONB) WHERE id = ?",
                (json.dumps(original["report"]), report_id),
            )


def test_core_planner_resolves_sarif_source_code_report() -> None:
    raw_sarif = json.dumps({
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Semgrep",
                "rules": [{
                    "id": "python.lang.security.audit.sql-injection",
                    "shortDescription": {"text": "Potential SQL injection"},
                    "properties": {
                        "tags": ["security", "external/cwe/cwe-89"],
                        "security-severity": "8.1",
                    },
                }],
            }},
            "results": [{
                "ruleId": "python.lang.security.audit.sql-injection",
                "level": "error",
                "message": {"text": "Untrusted request data reaches a SQL query."},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/views.py"},
                        "region": {
                            "startLine": 41,
                            "startColumn": 9,
                            "snippet": {"text": "cursor.execute(query)"},
                        },
                    },
                }],
            }],
        }],
    })
    project = client.post(
        "/v1/projects", json={"name": "SARIF source evidence"}
    ).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "SARIF source report owner",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
        },
    ).json()
    imported = client.post(
        "/v1/analyze",
        json={
            "raw_text": raw_sarif,
            "format": "sarif",
            "source_name": "semgrep.sarif",
            "enrich": False,
            "store": True,
            "engagement_id": engagement["engagement_id"],
        },
    )
    assert imported.status_code == 200, imported.text
    report_id = imported.json()["report_id"]
    assert imported.json()["parser"] == "sarif"
    assert imported.json()["findings"][0]["cwe_ids"] == ["CWE-89"]

    accepted = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/operation-plan",
        json={
            "operation_id": "source.code_review",
            "entry_point": "source_file",
            "inputs": {"source_ref": f"report:{report_id}"},
            "evidence_sources": [{
                "source_type": "source_code_report_artifact",
                "source_id": str(report_id),
            }],
        },
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "ready_for_analysis"
    verified = {
        item["key"]: item for item in accepted.json()["verified_evidence"]
    }
    source = verified["source.findings"]["sources"][0]
    assert source["parser"] == "sarif"
    assert source["tools"] == ["semgrep"]
    assert source["cwe_ids"] == ["CWE-89"]
    assert source["findings"][0]["location"] == {
        "file": "src/views.py",
        "line": 41,
        "column": 8,
        "column_base": "zero",
        "snippet": "cursor.execute(query)",
    }
    assert source["confirmation_status"] == "not_confirmed"


def test_web_report_resolver_rejects_mixed_origins_and_relative_urls() -> None:
    import hashlib

    from vre.core.evidence_resolver import resolve_core_evidence_sources

    content = b"immutable-web-report"
    digest = hashlib.sha256(content).hexdigest()
    record = {
        "report_id": 7,
        "engagement_id": "engagement-1",
        "sha256": digest,
        "content": content,
        "size_bytes": len(content),
        "report": {
            "source_sha256": digest,
            "parser": "nuclei_json",
            "findings": [
                {
                    "matched_at": "https://app.example.test/api/users",
                    "raw": {},
                    "title": "first",
                },
                {
                    "matched_at": "https://evil.example.test/api/admin",
                    "raw": {},
                    "title": "second",
                },
            ],
        },
    }

    def resolve():
        return resolve_core_evidence_sources(
            "engagement-1",
            [{"source_type": "web_report_artifact", "source_id": "7",
              "base_url": "https://app.example.test"}],
            load_kubernetes_analysis=lambda *_: None,
            load_web_report=lambda *_: record,
        )

    try:
        resolve()
    except ValueError as exc:
        assert "outside the selected base URL origin" in str(exc)
    else:
        raise AssertionError("Mixed-origin findings must never become trusted evidence.")

    record["report"]["findings"] = [{
        "matched_at": "/api/users",
        "raw": {},
        "title": "relative endpoint",
    }]
    try:
        resolve()
    except ValueError as exc:
        assert "absolute endpoint URL" in str(exc)
    else:
        raise AssertionError("Relative endpoints must not become trusted evidence.")



def test_sbom_import_persists_document_to_component_membership_without_image_digest() -> None:
    import json

    from vre.storage import _connect, create_engagement, create_project

    project = create_project("SBOM membership graph")
    engagement = create_engagement(project.project_id, "SBOM component inventory")
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "type": "library",
            "bom-ref": "pkg:pypi/requests@2.31.0",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
        }],
    }
    response = client.post(
        "/v1/analyze",
        json={
            "raw_text": json.dumps(document),
            "format": "cyclonedx_json",
            "source_name": "membership.cdx.json",
            "enrich": False,
            "store": True,
            "engagement_id": engagement.engagement_id,
        },
    )
    assert response.status_code == 200
    report_id = response.json()["report_id"]
    source_sha256 = response.json()["source_sha256"]

    with _connect() as connection:
        sbom_asset = connection.execute(
            """
            SELECT a.asset_id
            FROM assets AS a
            JOIN engagement_assets AS ea ON ea.asset_id = a.asset_id
            WHERE ea.engagement_id = ? AND a.asset_type = 'sbom_document'
              AND a.canonical_value = ?
            """,
            (engagement.engagement_id, f"sbom:sha256:{source_sha256}"),
        ).fetchone()
        assert sbom_asset is not None
        relationship = connection.execute(
            """
            SELECT ar.source_ref, ar.confidence, ar.evidence_json,
                   source.asset_type AS source_type, target.asset_type AS target_type,
                   target.display_name AS component_name
            FROM asset_relationships AS ar
            JOIN assets AS source ON source.asset_id = ar.source_asset_id
            JOIN assets AS target ON target.asset_id = ar.target_asset_id
            WHERE ar.engagement_id = ? AND ar.source_asset_id = ?
              AND ar.relationship_type = 'contains_component'
            """,
            (engagement.engagement_id, sbom_asset["asset_id"]),
        ).fetchone()

    assert relationship is not None
    assert relationship["source_ref"] == f"report:{report_id}"
    assert relationship["confidence"] == "high"
    assert relationship["source_type"] == "sbom_document"
    assert relationship["target_type"] == "software_component"
    assert relationship["component_name"] == "requests"
    assert relationship["evidence_json"]["sbom_source_sha256"] == source_sha256
    assert relationship["evidence_json"]["relationship_semantics"] == (
        "declared_sbom_membership"
    )
    assert relationship["evidence_json"]["inference"] is False


def test_engagement_cwe_correlations_are_asset_scoped_and_never_validate() -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import create_engagement, create_project, save_report

    project = create_project("Cross-source CWE correlation")
    engagement = create_engagement(
        project.project_id, "Multi-source assessment", scope_mode="unscoped"
    )
    save_report(ResearchReport(
        parser="nuclei_json",
        engagement_id=engagement.engagement_id,
        services=[],
        findings=[Finding(
            source="nuclei_json",
            finding_id="nuclei-sqli-1",
            title="SQL injection detected",
            host="192.0.2.160",
            port=443,
            matched_at="https://192.0.2.160:443/api/items",
        )],
    ))
    save_report(ResearchReport(
        parser="burp_xml",
        engagement_id=engagement.engagement_id,
        services=[],
        findings=[Finding(
            source="burp_xml",
            finding_id="burp-sqli-1",
            title="SQL injection in parameter",
            host="192.0.2.160",
            port=443,
            matched_at="https://192.0.2.160/api/items",
        )],
    ))

    response = client.get(
        f"/v1/engagements/{engagement.engagement_id}/cwe-correlations"
    )

    assert response.status_code == 200
    payload = response.json()
    assert len(payload["correlations"]) == 1
    correlation = payload["correlations"][0]
    assert correlation["cwe_id"] == "CWE-89"
    assert correlation["asset_key"] == "192.0.2.160:443/api/items"
    assert correlation["sources"] == ["burp", "nuclei"]
    assert correlation["independent_source_count"] == 2
    assert correlation["independently_corroborated"] is True
    assert "never confirms" in payload["confirmation_policy"]
    assert all(
        item["status"] == "new"
        for item in client.get(
            f"/v1/engagements/{engagement.engagement_id}/findings"
        ).json()["findings"]
    )

    registered_asset = client.post(
        f"/v1/engagements/{engagement.engagement_id}/assets",
        json={
            "asset_type": "ip_address",
            "value": "192.0.2.160",
            "display_name": "API host",
            "source": "manual",
        },
    )
    assert registered_asset.status_code == 200

    follow_up = client.get(
        f"/v1/engagements/{engagement.engagement_id}/follow-up-plan"
    )
    assert follow_up.status_code == 200
    cwe_action = follow_up.json()["cwe_follow_up_actions"][0]
    assert cwe_action["cwe_id"] == "CWE-89"
    assert cwe_action["independent_source_count"] == 2
    assert cwe_action["confirmation_status"] == "not_confirmed"
    assert cwe_action["asset_resolution"]["status"] == "resolved"
    assert cwe_action["asset_resolution"]["asset"]["canonical_value"] == "192.0.2.160"
    assert cwe_action["asset_resolution"]["target_binding"] is False
    assert cwe_action["scope_context"]["rechecked_by_normal_task_lifecycle"] is True
    assert [
        item["operation_id"] for item in cwe_action["operation_candidates"]
    ] == ["web.endpoint_inventory", "vulnerability.finding_review"]
    assert cwe_action["operation_candidates"][0]["status"] == "needs_prerequisites"
    operation_context = cwe_action["operation_candidates"][0]["source_context"]
    assert operation_context["cwe_id"] == "CWE-89"
    assert operation_context["finding_ids"] == cwe_action["finding_ids"]
    assert operation_context["source_families"] == ["burp", "nuclei"]
    assert operation_context["independent_source_count"] == 2
    assert operation_context["target_binding"] is False
    assert cwe_action["operation_candidates"][0]["target_binding_required"] is True



def test_engagement_follow_up_plan_includes_httpx_asset_relationship_context(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        create_engagement,
        create_project,
    )

    project = create_project("HTTPX Planner relationship integration")
    engagement = create_engagement(
        project.project_id,
        "HTTPX Planner relationship integration",
        scope_mode="unscoped",
    )
    ip_asset, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.160",
        source="httpx",
        source_ref="httpx-task-artifact",
        confidence="unverified",
        created_by="api-test",
    )
    url_asset, _ = add_asset_observation(
        engagement.engagement_id,
        "url",
        "https://api.example.test/v1/items",
        source="httpx",
        source_ref="httpx-task-artifact",
        confidence="unverified",
        created_by="api-test",
    )
    add_asset_relationship(
        engagement.engagement_id,
        ip_asset.asset_id,
        url_asset.asset_id,
        "serves_application",
        source="httpx",
        source_ref="httpx-task-artifact",
        confidence="unverified",
        evidence={
            "endpoint_ip": "192.0.2.160",
            "requested_url": "https://api.example.test/v1/items",
            "http_status": 200,
            "inference": False,
        },
        created_by="api-test",
    )
    monkeypatch.setattr(
        "vre.api.app.correlate_cwe_evidence",
        lambda findings: [SimpleNamespace(
            cwe_id="CWE-89",
            asset_key="api.example.test:443/v1/items",
            finding_ids=["finding-httpx-context"],
            sources=["nuclei"],
            independent_source_count=1,
        )],
    )

    response = client.get(
        f"/v1/engagements/{engagement.engagement_id}/follow-up-plan"
    )
    assert response.status_code == 200
    action = response.json()["cwe_follow_up_actions"][0]
    resolution = action["asset_resolution"]
    assert resolution["status"] == "resolved"
    assert resolution["asset"]["asset_id"] == url_asset.asset_id
    assert resolution["target_binding"] is False
    assert resolution["related_assets"] == [{
        "asset_id": ip_asset.asset_id,
        "asset_type": "ip_address",
        "canonical_value": "192.0.2.160",
        "role": "serving_endpoint",
        "relationship_type": "serves_application",
        "confidence": "unverified",
        "source": "httpx",
        "source_ref": "httpx-task-artifact",
        "evidence": {
            "endpoint_ip": "192.0.2.160",
            "requested_url": "https://api.example.test/v1/items",
            "http_status": 200,
            "inference": False,
        },
    }]
    assert action["confirmation_status"] == "not_confirmed"



def test_attack_path_claim_and_evidence_api_surfaces_are_engagement_scoped() -> None:
    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        create_engagement,
        create_project,
    )

    project = create_project("API Attack Path Claim contract")
    engagement = create_engagement(project.project_id, "API path assessment")
    other_engagement = create_engagement(project.project_id, "Foreign API path assessment")
    source, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.210",
        source="api-test",
        source_ref="path:source",
    )
    terminal, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.211",
        source="api-test",
        source_ref="path:terminal",
    )
    relationship = add_asset_relationship(
        engagement.engagement_id,
        source.asset_id,
        terminal.asset_id,
        "depends_on",
        source="api-test",
        source_ref="path:transition",
        confidence="unverified",
    )

    created = client.post(
        f"/v1/engagements/{engagement.engagement_id}/attack-path-claims",
        json={
            "source_asset_id": source.asset_id,
            "terminal_asset_id": terminal.asset_id,
            "relationship_ids": [relationship.relationship_id],
            "impact_objective": "Demonstrate access to protected application data.",
            "created_by": "api-test",
        },
    )
    assert created.status_code == 200
    claim = created.json()
    assert claim["relationship_ids"] == [relationship.relationship_id]

    listed = client.get(
        f"/v1/engagements/{engagement.engagement_id}/attack-path-claims"
    )
    assert listed.status_code == 200
    assert [item["claim_id"] for item in listed.json()["claims"]] == [claim["claim_id"]]

    retrieved = client.get(
        f"/v1/engagements/{engagement.engagement_id}/attack-path-claims/{claim['claim_id']}"
    )
    assert retrieved.status_code == 200
    assert retrieved.json()["impact_objective"] == claim["impact_objective"]

    evaluation_url = (
        f"/v1/engagements/{engagement.engagement_id}/attack-path-claims/"
        f"{claim['claim_id']}/evaluation"
    )
    initial_evaluation = client.get(evaluation_url)
    assert initial_evaluation.status_code == 200
    assert initial_evaluation.json()["state"] == "hypothesized"
    assert initial_evaluation.json()["edges"][0]["state"] == "missing"

    observed = client.post(
        f"/v1/engagements/{engagement.engagement_id}/evidence-records",
        json={
            "subject_kind": "relationship",
            "subject_id": relationship.relationship_id,
            "evidence_kind": "observation",
            "outcome": "observed",
            "source": "dnsx",
            "actor": "api-test",
            "context": {"record_type": "A"},
        },
    )
    assert observed.status_code == 200
    record = observed.json()
    assert record["engagement_id"] == engagement.engagement_id
    assert record["subject_id"] == relationship.relationship_id

    history = client.get(
        f"/v1/engagements/{engagement.engagement_id}/evidence-records",
        params={
            "subject_kind": "relationship",
            "subject_id": relationship.relationship_id,
        },
    )
    assert history.status_code == 200
    assert [item["record_id"] for item in history.json()["records"]] == [
        record["record_id"]
    ]
    observed_evaluation = client.get(evaluation_url)
    assert observed_evaluation.status_code == 200
    assert observed_evaluation.json()["state"] == "hypothesized"
    assert observed_evaluation.json()["edges"][0]["state"] == "observed"

    wrong_impact = client.post(
        f"/v1/engagements/{engagement.engagement_id}/evidence-records",
        json={
            "subject_kind": "path_claim",
            "subject_id": claim["claim_id"],
            "evidence_kind": "validation",
            "outcome": "validated",
            "source": "manual-validation",
            "actor": "api-test",
            "context": {"impact_objective": "A different impact."},
        },
    )
    assert wrong_impact.status_code == 409
    assert "impact objective" in wrong_impact.json()["detail"]

    foreign_claim = client.post(
        f"/v1/engagements/{other_engagement.engagement_id}/attack-path-claims",
        json={
            "source_asset_id": source.asset_id,
            "terminal_asset_id": terminal.asset_id,
            "relationship_ids": [relationship.relationship_id],
            "impact_objective": "Cross-engagement path.",
        },
    )
    assert foreign_claim.status_code == 409
    assert "same engagement" in foreign_claim.json()["detail"]

    missing = client.get(
        f"/v1/engagements/{engagement.engagement_id}/attack-path-claims/{'0' * 36}"
    )
    assert missing.status_code == 404


def test_attack_graph_api_projects_engagement_scoped_evidence_state() -> None:
    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        create_engagement,
        create_project,
    )

    project = create_project("API Attack Graph projection")
    engagement = create_engagement(project.project_id, "Graph assessment")
    foreign = create_engagement(project.project_id, "Foreign graph assessment")
    source, _ = add_asset_observation(
        engagement.engagement_id,
        "hostname",
        "graph.example.test",
        source="api-test",
        source_ref="graph:source",
    )
    target, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.240",
        source="api-test",
        source_ref="graph:target",
    )
    relationship = add_asset_relationship(
        engagement.engagement_id,
        source.asset_id,
        target.asset_id,
        "resolves_to",
        source="dnsx",
        source_ref="graph:dns",
        confidence="unverified",
    )
    foreign_source, _ = add_asset_observation(
        foreign.engagement_id,
        "hostname",
        "foreign.example.test",
        source="api-test",
        source_ref="graph:foreign",
    )
    foreign_target, _ = add_asset_observation(
        foreign.engagement_id,
        "ip_address",
        "192.0.2.241",
        source="api-test",
        source_ref="graph:foreign-target",
    )
    add_asset_relationship(
        foreign.engagement_id,
        foreign_source.asset_id,
        foreign_target.asset_id,
        "depends_on",
        source="api-test",
        source_ref="graph:foreign-edge",
    )

    asset_evidence_response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/evidence-records",
        json={
            "subject_kind": "asset",
            "subject_id": source.asset_id,
            "evidence_kind": "observation",
            "outcome": "observed",
            "source": "api-test",
            "actor": "test",
            "context": {"port": 443},
        },
    )
    assert asset_evidence_response.status_code == 200
    claim_response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/attack-path-claims",
        json={
            "source_asset_id": source.asset_id,
            "terminal_asset_id": target.asset_id,
            "relationship_ids": [relationship.relationship_id],
            "impact_objective": "Demonstrate access to protected records.",
        },
    )
    assert claim_response.status_code == 200
    evidence_response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/evidence-records",
        json={
            "subject_kind": "path_claim",
            "subject_id": claim_response.json()["claim_id"],
            "evidence_kind": "observation",
            "outcome": "observed",
            "source": "api-test",
            "actor": "test",
            "context": {"note": "impact is not validated"},
        },
    )
    assert evidence_response.status_code == 200
    response = client.get(
        f"/v1/engagements/{engagement.engagement_id}/attack-graph"
    )
    assert response.status_code == 200
    graph = response.json()
    assert graph["counts"]["nodes"] == 2
    assert graph["counts"]["edges"] == 1
    assert graph["edges"][0]["relationship_id"] == relationship.relationship_id
    assert graph["edges"][0]["state"] == "observed"
    assert graph["counts"]["confirmed_paths"] == 0
    assert graph["counts"]["paths"] == 1
    assert graph["paths"][0]["evaluation"]["state"] == "hypothesized"
    assert graph["paths"][0]["claim"]["claim_id"] == claim_response.json()["claim_id"]
    projected_evidence = {
        item["record_id"]: item for item in graph["evidence_records"]
    }
    assert set(projected_evidence) == {
        evidence_response.json()["record_id"],
        asset_evidence_response.json()["record_id"],
    }
    assert projected_evidence[asset_evidence_response.json()["record_id"]][
        "subject_kind"
    ] == "asset"
    assert projected_evidence[evidence_response.json()["record_id"]][
        "subject_kind"
    ] == "path_claim"
    assert client.get(
        f"/v1/engagements/{engagement.engagement_id}/attack-graph",
        params={"limit": 0},
    ).status_code == 422
    assert client.get(
        f"/v1/engagements/{'0' * 36}/attack-graph"
    ).status_code == 404



def test_engagement_report_api_composes_read_only_graph_and_report_history() -> None:
    from vre.storage import create_project

    project = create_project("API engagement report")
    created = client.post(
        f"/v1/projects/{project.project_id}/engagements",
        json={"name": "Evidence-linked report"},
    )
    assert created.status_code == 200
    engagement_id = created.json()["engagement_id"]

    response = client.get(f"/v1/engagements/{engagement_id}/report")
    assert response.status_code == 200
    body = response.json()
    assert body["report_type"] == "engagement_assessment"
    assert body["engagement"]["engagement_id"] == engagement_id
    assert body["summary"]["path_counts"] == {
        "confirmed": 0, "partially_confirmed": 0, "hypothesized": 0,
        "rejected": 0, "inconclusive": 0,
    }
    assert body["attack_graph"]["edges"] == {
        "observed": [], "validated": [], "contradicted": [], "inconclusive": []
    }
    assert "Observed relationships are not validated transitions" in body["interpretation"]

    invalid_limit = client.get(
        f"/v1/engagements/{engagement_id}/report?graph_limit=0"
    )
    assert invalid_limit.status_code == 422
    missing = client.get(f"/v1/engagements/{'0' * 36}/report")
    assert missing.status_code == 404



def test_engagement_report_api_exposes_persisted_source_totals() -> None:
    from vre.core.models import ResearchReport
    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        create_attack_path_claim,
        create_engagement,
        create_project,
        save_report,
    )

    project = create_project("API report completeness counters")
    engagement = create_engagement(project.project_id, "Report completeness")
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
            source="api-test-inventory",
            source_ref=f"api-counter-node:{index}",
        )[0]
        for index, address in enumerate(("192.0.2.41", "192.0.2.42"), start=1)
    ]
    relationship = add_asset_relationship(
        engagement.engagement_id,
        assets[0].asset_id,
        assets[1].asset_id,
        "depends_on",
        source="api-test",
        source_ref="api-counter-edge:1",
        confidence="unverified",
    )
    create_attack_path_claim(
        engagement.engagement_id,
        source_asset_id=assets[0].asset_id,
        terminal_asset_id=assets[1].asset_id,
        relationship_ids=[relationship.relationship_id],
        impact_objective="Verify persisted report completeness metadata.",
        created_by="api-test",
    )

    response = client.get(
        f"/v1/engagements/{engagement.engagement_id}/report"
    )

    assert response.status_code == 200
    completeness = response.json()["completeness"]
    assert completeness["status"] == "complete"
    assert completeness["complete"] is True
    assert completeness["sections"]["scan_reports"] == {
        "included_count": 1,
        "total_count": 1,
        "limit": 200,
        "truncated": False,
    }
    assert completeness["sections"]["path_claims"] == {
        "included_count": 1,
        "total_count": 1,
        "limit": 1000,
        "truncated": False,
    }



def test_network_dns_task_artifact_retains_domain_context_for_core_evidence():
    from vre.storage import resolve_core_task_artifact_evidence, save_task_artifact

    project = client.post("/v1/projects", json={"name": "DNS evidence context"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "DNS evidence context",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "low_impact",
        },
    ).json()
    base = f"/v1/engagements/{engagement['engagement_id']}"
    planned = client.post(
        f"{base}/operation-plan",
        json={
            "operation_id": "network.dns_resolution",
            "entry_point": "domain",
            "inputs": {"domain": "example.test"},
        },
    )
    assert planned.status_code == 200
    assert planned.json()["status"] == "ready_for_analysis"
    plan_id = planned.json()["plan_id"]
    handoff = client.post(
        f"{base}/operation-plans/{plan_id}/tasks",
        json={
            "target": "example.test",
            "tool_id": "dnsx",
            "idempotency_key": "dns-domain-evidence-001",
            "created_by": "dns-operator",
        },
    )
    assert handoff.status_code == 200
    task_id = handoff.json()["task"]["task_id"]
    for action in ("operator_start", "dispatch"):
        response = client.post(
            f"/v1/tasks/{task_id}/transition",
            json={"action": action, "actor": "dns-worker"},
        )
        assert response.status_code == 200
    artifact = save_task_artifact(
        task_id,
        name="dns.jsonl",
        media_type="application/x-ndjson",
        content=b'{"host":"example.test","a":["192.0.2.10"]}\\n',
        actor="dns-worker",
    )
    completed = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={"action": "complete", "actor": "dns-worker", "result": {"records": 1}},
    )
    assert completed.status_code == 200
    reviewed = client.post(
        f"{base}/operation-plans/{plan_id}/artifacts/{artifact['artifact_id']}/review",
        json={
            "decision": "accepted",
            "evidence_category": "network.dns_records",
            "actor": "dns-reviewer",
            "rationale": "The artifact was checked against the selected DNS domain.",
        },
    )
    assert reviewed.status_code == 200
    resolved = resolve_core_task_artifact_evidence(engagement["engagement_id"])
    source = resolved["network.dns_records"]["sources"][0]
    assert source["target"] == "example.test"
    assert source["domain"] == "example.test"



def test_tool_profile_api_roundtrips_profiles_and_named_presets(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(tmp_path / "tool-profiles.json"))

    initial = client.get("/v1/tools/nmap/profile")
    assert initial.status_code == 200
    assert initial.json()["capability"]["tool_id"] == "nmap"
    assert initial.json()["profile"] == {}

    saved = client.put(
        "/v1/tools/nmap/profile",
        json={"options": {"profile": "syn_tcp", "timing": "T4", "retries": 5}},
    )
    assert saved.status_code == 200
    assert saved.json()["profile"]["profile"] == "syn_tcp"

    preset = client.post(
        "/v1/tools/nmap/presets",
        json={
            "name": "internal-audit",
            "options": {"profile": "top_tcp", "timing": "T3"},
        },
    )
    assert preset.status_code == 200
    assert "internal-audit" in preset.json()["presets"]

    activated = client.post(
        "/v1/tools/nmap/presets/internal-audit/activate"
    )
    assert activated.status_code == 200
    assert activated.json()["profile"]["profile"] == "top_tcp"

    deleted = client.delete("/v1/tools/nmap/presets/internal-audit")
    assert deleted.status_code == 200
    assert "internal-audit" not in deleted.json()["presets"]
    assert "quick_tcp" in deleted.json()["presets"]

    invalid = client.put(
        "/v1/tools/nmap/profile",
        json={"options": {"additional_args": '["-iL","targets.txt"]'}},
    )
    assert invalid.status_code == 422



def test_structured_scanner_metadata_persists_engagement_cwe_hypothesis() -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("Structured CWE evidence ingestion")
    engagement = create_engagement(
        project.project_id,
        "Cloud configuration assessment",
        scope_mode="unscoped",
    )
    imported = client.post(
        "/v1/analyze",
        json={
            "raw_text": json.dumps({
                "template-id": "cloud-storage-policy",
                "info": {
                    "name": "Cloud storage policy metadata",
                    "severity": "medium",
                    "metadata": {
                        "public_access": True,
                        "credential": "must-not-be-retained",
                    },
                },
                "host": "storage.example.test",
                "matched-at": "https://storage.example.test/",
            }),
            "format": "nuclei_json",
            "enrich": False,
            "store": True,
            "engagement_id": engagement.engagement_id,
        },
    )
    assert imported.status_code == 200, imported.text
    assert imported.json()["findings"][0]["raw"]["structured_security_metadata"] == {
        "template_metadata": {"public_access": True},
    }

    listing = client.get(
        f"/v1/engagements/{engagement.engagement_id}/cwe-hypotheses"
    )
    assert listing.status_code == 200, listing.text
    hypotheses = listing.json()["hypotheses"]
    candidate = next(item for item in hypotheses if item["cwe_id"] == "CWE-732")
    assert candidate["mapping_source"] == "deterministic"
    assert candidate["status"] == "proposed"
    assert candidate["confidence"] == "low"
    assert candidate["domain"] == "cloud"
    assert candidate["affected_assets"] == [
        "host:storage.example.test",
        "location:https://storage.example.test/",
    ]
    assert candidate["alternative_explanations"]
    assert candidate["missing_evidence"]
    assert "public_access" in candidate["rationale"]
    assert "must-not-be-retained" not in candidate["rationale"]

    follow_up = client.get(
        f"/v1/engagements/{engagement.engagement_id}/follow-up-plan"
    )
    assert follow_up.status_code == 200, follow_up.text
    action = next(
        item for item in follow_up.json()["cwe_follow_up_actions"]
        if item["cwe_id"] == "CWE-732"
    )
    assert action["domains"] == ["cloud"]
    assert action["related_hypotheses"]
    assert action["related_hypotheses"][0]["domain"] == "cloud"
    candidates = {
        item["operation_id"]: item for item in action["operation_candidates"]
    }
    assert "vulnerability.finding_review" in candidates
    assert candidates["vulnerability.finding_review"]["automatic_execution"] is False
    candidate_context = candidates["vulnerability.finding_review"]["source_context"]
    assert candidate_context["cwe_id"] == "CWE-732"
    assert candidate_context["asset_key"] == action["asset_key"]
    assert candidate_context["finding_ids"]
    assert candidate_context["related_hypotheses"][0]["hypothesis_id"] == (
        action["related_hypotheses"][0]["hypothesis_id"]
    )
    assert candidate_context["missing_evidence"]
    assert candidate_context["asset_resolution"]["status"] == "resolved"
    assert candidate_context["asset_resolution"]["asset"]["canonical_value"] == (
        "storage.example.test"
    )
    assert candidate_context["target_binding"] is False
    assert candidate_context["scope_recheck_required"] is True
    assert candidates["vulnerability.finding_review"]["target_binding_required"] is True
    assert action["automatic_task_creation"] is False

    selected_candidate = candidates["vulnerability.finding_review"]
    planned = client.post(
        f"/v1/engagements/{engagement.engagement_id}/operation-plan",
        json={
            "operation_id": selected_candidate["operation_id"],
            "entry_point": selected_candidate["entry_point"],
            "source_cwe_action_id": action["action_id"],
        },
    )
    assert planned.status_code == 200, planned.text
    plan_source = planned.json()["source_cwe"]
    assert plan_source["action_id"] == action["action_id"]
    assert plan_source["cwe_id"] == "CWE-732"
    assert plan_source["finding_ids"] == action["finding_ids"]
    assert plan_source["operation_id"] == selected_candidate["operation_id"]
    assert plan_source["target_binding"] is False
    assert plan_source["scope_recheck_required"] is True

    stale_source = client.post(
        f"/v1/engagements/{engagement.engagement_id}/operation-plan",
        json={
            "operation_id": selected_candidate["operation_id"],
            "entry_point": selected_candidate["entry_point"],
            "source_cwe_action_id": "stale-cwe-action",
        },
    )
    assert stale_source.status_code == 422
    mismatched_operation = client.post(
        f"/v1/engagements/{engagement.engagement_id}/operation-plan",
        json={
            "operation_id": "web.endpoint_inventory",
            "entry_point": selected_candidate["entry_point"],
            "source_cwe_action_id": action["action_id"],
        },
    )
    assert mismatched_operation.status_code == 422

    from vre.storage import get_scope_policy, list_assets, list_engagement_asset_observations

    inventory = list_assets(engagement.engagement_id)
    observed = next(
        item for item in inventory
        if item["asset"].canonical_value == "storage.example.test"
    )
    observations = list_engagement_asset_observations(engagement.engagement_id)
    scanner_observation = next(
        item for item in observations if item.asset_id == observed["asset"].asset_id
    )
    assert scanner_observation.source == "nuclei_json"
    assert scanner_observation.source_ref.startswith("report:")
    assert scanner_observation.details["discovery_semantics"] == (
        "observed_from_scanner_report"
    )
    assert scanner_observation.details["scope_authorization"] == "not_assessed"
    assert scanner_observation.details["findings"][0]["finding_id"] in (
        candidate_context["finding_ids"]
    )
    assert get_scope_policy(engagement.engagement_id) is None


def test_core_operation_handoff_integrity_conflict_returns_http_409(monkeypatch) -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("Core handoff integrity conflict")
    engagement = create_engagement(
        project.project_id,
        "Core handoff integrity conflict",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    plan_id = "missing-task-plan"
    monkeypatch.setattr(
        "vre.api.app.get_core_operation_plan",
        lambda _engagement_id, _plan_id: {
            "plan_id": plan_id,
            "engagement_id": engagement.engagement_id,
            "entry_point": "network_target",
        },
    )
    monkeypatch.setattr(
        "vre.api.app.handoff_core_operation_plan",
        lambda **_kwargs: (_ for _ in ()).throw(
            RuntimeError("Persisted Core handoff references a missing Task.")
        ),
    )

    response = client.post(
        f"/v1/engagements/{engagement.engagement_id}/operation-plans/"
        f"{plan_id}/tasks",
        json={
            "target": "192.0.2.10",
            "tool_id": "nmap",
            "idempotency_key": "missing-task-handoff",
            "created_by": "api-operator",
        },
    )

    assert response.status_code == 409
    assert "missing Task" in response.json()["detail"]


def test_task_retry_api_requires_review_acknowledgement_and_reason() -> None:
    project = client.post("/v1/projects", json={"name": "Reviewed retry API"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={
            "name": "Retry lifecycle",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "active",
        },
    ).json()
    created = client.post(
        f"/v1/engagements/{engagement['engagement_id']}/tasks",
        json={
            "task_type": "network_discovery",
            "target": "198.51.100.92",
            "action": "active_scanning",
            "tool_id": "nmap",
            "idempotency_key": "api-reviewed-retry-001",
            "created_by": "api-test-operator",
            "third_party": False,
        },
    )
    task_id = created.json()["task_id"]
    for action in ("operator_start", "dispatch", "fail"):
        response = client.post(
            f"/v1/tasks/{task_id}/transition",
            json={"action": action, "actor": "api-test-operator", "error": "timeout"},
        )
        assert response.status_code == 200

    missing_ack = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={"action": "retry", "actor": "api-test-operator"},
    )
    assert missing_ack.status_code == 409
    missing_reason = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={
            "action": "retry",
            "actor": "api-test-operator",
            "acknowledge_uncertain": True,
        },
    )
    assert missing_reason.status_code == 409

    retried = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={
            "action": "retry",
            "actor": "api-test-operator",
            "acknowledge_uncertain": True,
            "retry_reason": "Reviewed partial output and deliberately approved a retry.",
        },
    )
    assert retried.status_code == 200
    assert retried.json()["status"] == "queued"
    assert retried.json()["started_at"] is None
    events = client.get(f"/v1/tasks/{task_id}/events").json()["events"]
    retry_event = events[-1]
    assert retry_event["payload"]["acknowledge_uncertain"] is True
    assert retry_event["payload"]["previous_attempt"] == 1

    cancelled = client.post(
        f"/v1/tasks/{task_id}/transition",
        json={"action": "cancel", "actor": "api-test-operator"},
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"


def test_operation_plan_dag_api_is_engagement_scoped_and_uses_immutable_plans(
    monkeypatch,
) -> None:

    project = client.post("/v1/projects", json={"name": "DAG API project"}).json()
    engagement = client.post(
        f"/v1/projects/{project['project_id']}/engagements",
        json={"name": "DAG API engagement", "scope_mode": "unscoped"},
    ).json()
    engagement_id = engagement["engagement_id"]
    provider = {
        "engagement_id": engagement_id,
        "plan_id": "plan-provider",
        "operation_id": "source.sbom_import",
        "plan": {
            "engagement_id": engagement_id,
            "selected_operation": "source.sbom_import",
            "entry_point": "source_repository",
            "status": "ready_for_analysis",
            "missing_prerequisites": [],
        },
    }
    consumer_plan = {
        "engagement_id": engagement_id,
        "selected_operation": "source.dependency_review",
        "entry_point": "source_repository",
        "status": "needs_prerequisites",
        "missing_prerequisites": [
            {"kind": "evidence", "key": "source.components"}
        ],
    }
    consumer = {
        "engagement_id": engagement_id,
        "plan_id": "plan-consumer",
        "operation_id": "source.dependency_review",
        "plan": consumer_plan,
    }
    for stored in (provider, consumer):
        stored["plan_sha256"] = hashlib.sha256(
            json.dumps(
                stored["plan"],
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        ).hexdigest()
    plans = {item["plan_id"]: item for item in (provider, consumer)}
    monkeypatch.setattr(
        "vre.api.app.get_core_operation_plan",
        lambda owner, plan_id: plans.get(plan_id) if owner == engagement_id else None,
    )
    response = client.post(
        f"/v1/engagements/{engagement_id}/operation-plan-dag",
        json={"plan_ids": ["plan-consumer", "plan-provider"]},
    )
    assert response.status_code == 200
    assert response.json()["topological_order"] == [
        "source.sbom_import", "source.dependency_review"
    ]
    assert response.json()["summary"]["task_creation_performed"] is False

    foreign = client.post(
        f"/v1/engagements/{engagement_id}/operation-plan-dag",
        json={"plan_ids": ["missing-plan"]},
    )
    assert foreign.status_code == 404




def test_core_operation_dag_batch_handoff_publishes_only_after_all_edges(
    monkeypatch,
) -> None:
    from vre.core.scope import ScopeAction
    from vre.core.tasks import TaskAction
    from vre.storage import (
        claim_next_task,
        create_engagement,
        create_project,
        create_task,
        get_task,
        transition_task_record,
    )

    project = create_project("Atomic DAG batch handoff")
    engagement = create_engagement(
        project.project_id,
        "Atomic DAG batch handoff",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    engagement_id = engagement.engagement_id
    stored = {
        "provider-plan": {
            "engagement_id": engagement_id,
            "plan_id": "provider-plan",
            "operation_id": "source.sbom_import",
            "entry_point": "source_repository",
            "plan": {"status": "ready_for_analysis"},
        },
        "consumer-plan": {
            "engagement_id": engagement_id,
            "plan_id": "consumer-plan",
            "operation_id": "source.dependency_review",
            "entry_point": "source_repository",
            "plan": {"status": "needs_prerequisites"},
        },
    }
    monkeypatch.setattr(
        "vre.api.app.get_core_operation_plan",
        lambda owner, plan_id: stored.get(plan_id) if owner == engagement_id else None,
    )
    monkeypatch.setattr(
        "vre.api.app.build_core_operation_plan_dag",
        lambda **_kwargs: {
            "engagement_id": engagement_id,
            "nodes": [
                {
                    "plan_id": "consumer-plan",
                    "operation_id": "source.dependency_review",
                    "external_prerequisites": [],
                    "unresolved_provider_choices": [],
                },
                {
                    "plan_id": "provider-plan",
                    "operation_id": "source.sbom_import",
                    "external_prerequisites": [],
                    "unresolved_provider_choices": [],
                },
            ],
            "edges": [{
                "depends_on_operation_id": "source.sbom_import",
                "operation_id": "source.dependency_review",
                "evidence_key": "source.components",
            }],
            "topological_order": [
                "source.sbom_import", "source.dependency_review"
            ],
            "summary": {"cycle_free": True},
        },
    )

    def staged_handoff(**kwargs):
        task = create_task(
            engagement_id=engagement_id,
            task_type="core_operation",
            target=kwargs["target"],
            action=ScopeAction.PASSIVE_COLLECTION,
            tool_id=kwargs["tool_id"],
            idempotency_key=kwargs["idempotency_key"],
            created_by=kwargs["created_by"],
            defer_dispatch=kwargs["defer_dispatch"],
        )
        return {
            "task": task.model_dump(mode="json"),
            "plan": {"plan_id": kwargs["stored_plan"]["plan_id"]},
            "handoff": {"automatic_execution": False},
        }

    monkeypatch.setattr("vre.api.app.handoff_core_operation_plan", staged_handoff)
    response = client.post(
        f"/v1/engagements/{engagement_id}/operation-plan-dag/tasks",
        json={
            "created_by": "batch-operator",
            "tasks": [
                {
                    "plan_id": "consumer-plan",
                    "target": "source-review",
                    "tool_id": "operator-review",
                    "idempotency_key": "batch-consumer",
                },
                {
                    "plan_id": "provider-plan",
                    "target": "source-sbom",
                    "tool_id": "operator-import",
                    "idempotency_key": "batch-provider",
                },
            ],
        },
    )
    assert response.status_code == 200
    body = response.json()
    by_operation = {item["operation_id"]: item for item in body["published"]}
    provider_id = by_operation["source.sbom_import"]["task_id"]
    consumer_id = by_operation["source.dependency_review"]["task_id"]
    assert by_operation["source.sbom_import"]["status"] == "queued"
    assert by_operation["source.dependency_review"]["status"] == "queued"
    assert body["dependencies_persisted_before_publication"] is True

    first = claim_next_task(
        worker_id="batch-worker",
        actor="batch-worker",
        engagement_id=engagement_id,
    )
    assert first is not None and first.task_id == provider_id
    assert claim_next_task(
        worker_id="batch-worker",
        actor="batch-worker",
        engagement_id=engagement_id,
    ) is None
    completed = transition_task_record(
        provider_id,
        TaskAction.COMPLETE,
        actor="batch-worker",
        worker_id="batch-worker",
        expected_attempt=first.attempt,
        result={"components": 4},
    )
    assert completed.status.value == "succeeded"
    second = claim_next_task(
        worker_id="batch-worker",
        actor="batch-worker",
        engagement_id=engagement_id,
    )
    assert second is not None and second.task_id == consumer_id
    assert get_task(consumer_id).status.value == "running"


def test_interrupted_core_operation_dag_batch_remains_unclaimable(
    monkeypatch,
) -> None:
    from vre.core.scope import ScopeAction
    from vre.storage import add_task_dependencies as persist_task_dependencies
    from vre.storage import (
        claim_next_task,
        create_engagement,
        create_project,
        create_task,
        list_task_dependencies,
        list_tasks,
    )

    project = create_project("Interrupted DAG batch handoff")
    engagement = create_engagement(
        project.project_id,
        "Interrupted DAG batch handoff",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    engagement_id = engagement.engagement_id
    stored = {
        plan_id: {
            "engagement_id": engagement_id,
            "plan_id": plan_id,
            "operation_id": operation_id,
            "entry_point": "source_repository",
            "plan": {"status": "ready_for_analysis"},
        }
        for plan_id, operation_id in (
            ("provider-plan", "source.sbom_import"),
            ("consumer-plan", "source.dependency_review"),
        )
    }
    monkeypatch.setattr(
        "vre.api.app.get_core_operation_plan",
        lambda owner, plan_id: stored.get(plan_id) if owner == engagement_id else None,
    )
    monkeypatch.setattr(
        "vre.api.app.build_core_operation_plan_dag",
        lambda **_kwargs: {
            "engagement_id": engagement_id,
            "nodes": [
                {
                    "plan_id": "provider-plan",
                    "operation_id": "source.sbom_import",
                    "external_prerequisites": [],
                    "unresolved_provider_choices": [],
                },
                {
                    "plan_id": "consumer-plan",
                    "operation_id": "source.dependency_review",
                    "external_prerequisites": [],
                    "unresolved_provider_choices": [],
                },
            ],
            "edges": [{
                "depends_on_operation_id": "source.sbom_import",
                "operation_id": "source.dependency_review",
                "evidence_key": "source.components",
            }],
            "topological_order": [
                "source.sbom_import", "source.dependency_review"
            ],
            "summary": {"cycle_free": True},
        },
    )

    def staged_handoff(**kwargs):
        task = create_task(
            engagement_id=engagement_id,
            task_type="core_operation",
            target=kwargs["target"],
            action=ScopeAction.PASSIVE_COLLECTION,
            tool_id=kwargs["tool_id"],
            idempotency_key=kwargs["idempotency_key"],
            created_by=kwargs["created_by"],
            defer_dispatch=kwargs["defer_dispatch"],
        )
        return {"task": task.model_dump(mode="json")}

    monkeypatch.setattr("vre.api.app.handoff_core_operation_plan", staged_handoff)
    monkeypatch.setattr(
        "vre.api.app.add_task_dependencies",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            ValueError("simulated dependency persistence failure")
        ),
    )
    response = client.post(
        f"/v1/engagements/{engagement_id}/operation-plan-dag/tasks",
        json={
            "created_by": "batch-operator",
            "tasks": [
                {
                    "plan_id": "provider-plan",
                    "target": "source-sbom",
                    "tool_id": "operator-import",
                    "idempotency_key": "interrupted-provider",
                },
                {
                    "plan_id": "consumer-plan",
                    "target": "source-review",
                    "tool_id": "operator-review",
                    "idempotency_key": "interrupted-consumer",
                },
            ],
        },
    )
    assert response.status_code == 409
    staged = list_tasks(engagement_id)
    assert len(staged) == 2
    assert {task.status.value for task in staged} == {"awaiting_operator"}
    assert claim_next_task(
        worker_id="interrupted-worker",
        actor="interrupted-worker",
        engagement_id=engagement_id,
    ) is None

    monkeypatch.setattr("vre.api.app.add_task_dependencies", persist_task_dependencies)
    retried = client.post(
        f"/v1/engagements/{engagement_id}/operation-plan-dag/tasks",
        json={
            "created_by": "batch-operator",
            "tasks": [
                {
                    "plan_id": "provider-plan",
                    "target": "source-sbom",
                    "tool_id": "operator-import",
                    "idempotency_key": "interrupted-provider",
                },
                {
                    "plan_id": "consumer-plan",
                    "target": "source-review",
                    "tool_id": "operator-review",
                    "idempotency_key": "interrupted-consumer",
                },
            ],
        },
    )
    assert retried.status_code == 200
    retried_body = retried.json()
    assert retried_body["dag"]["summary"]["batch_handoff_performed"] is True
    assert retried_body["dag"]["summary"]["task_creation_performed"] is True
    retried_tasks = {
        item["operation_id"]: item["task_id"] for item in retried_body["published"]
    }
    assert len(list_tasks(engagement_id)) == 2
    assert list_task_dependencies(
        retried_tasks["source.dependency_review"]
    )[0]["task_id"] == retried_tasks["source.sbom_import"]



def test_task_event_feed_returns_output_events_and_cursor() -> None:
    from vre import storage
    from vre.core.scope import ScopeAction
    from vre.storage import create_engagement, create_project, create_task

    project = create_project("Task event feed API")
    engagement = create_engagement(
        project.project_id, "Task event feed API", operating_mode="manual",
        scope_mode="unscoped", execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id, task_type="manual_review",
        target="event-feed.example.test", action=ScopeAction.PASSIVE_COLLECTION.value,
        tool_id="operator-review", idempotency_key="task-event-feed-api-001",
        created_by="api-test", input_data={}, third_party=False,
    )
    with storage._connect() as connection:
        connection.execute(
            "INSERT INTO task_events (task_id, event_type, from_status, to_status, "
            "actor, payload_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                task.task_id, "poc_output", "running", "running", "api-test",
                json.dumps({"stream": "stdout", "chunk": "live-output\n", "attempt": 1}),
                "2026-12-28T00:00:00+00:00",
            ),
        )
    response = client.get(f"/v1/tasks/{task.task_id}/events")
    assert response.status_code == 200
    body = response.json()
    assert body["events"][0]["event_type"] == "created"
    output_event = next(
        event for event in body["events"] if event["event_type"] == "poc_output"
    )
    assert output_event["payload"]["chunk"] == "live-output\n"
    assert body["next_event_id"] == output_event["event_id"]
    incremental = client.get(
        f"/v1/tasks/{task.task_id}/events",
        params={"after_event_id": body["events"][0]["event_id"], "limit": 1},
    )
    assert incremental.status_code == 200
    assert incremental.json()["events"][0]["event_id"] == output_event["event_id"]
    exhausted = client.get(
        f"/v1/tasks/{task.task_id}/events",
        params={"after_event_id": body["next_event_id"]},
    )
    assert exhausted.status_code == 200
    assert exhausted.json()["events"] == []
    invalid = client.get(
        f"/v1/tasks/{task.task_id}/events", params={"limit": 0}
    )
    assert invalid.status_code == 422


def test_task_event_stream_emits_sse_and_stops_after_terminal_task(monkeypatch) -> None:
    from types import SimpleNamespace

    import vre.api.app as api_app
    from vre.core.tasks import TaskStatus

    task_id = "task-event-stream-test"
    event = SimpleNamespace(
        event_id=41,
        model_dump=lambda mode="json": {
            "event_id": 41,
            "event_type": "poc_output",
            "from_status": "running",
            "to_status": "running",
            "actor": "worker-test",
            "payload": {"stream": "stdout", "chunk": "live\n"},
            "created_at": "2026-12-29T00:00:00+00:00",
        },
    )
    cursors: list[int] = []
    monkeypatch.setattr(
        api_app, "get_task",
        lambda _task_id: SimpleNamespace(status=TaskStatus.SUCCEEDED),
    )

    def read_events(_task_id, *, limit, after_event_id):
        cursors.append(after_event_id)
        return [event] if after_event_id < 41 else []

    monkeypatch.setattr(api_app, "list_task_events", read_events)
    response = client.get(f"/v1/tasks/{task_id}/events/stream")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "id: 41\nevent: task\ndata:" in response.text
    assert '"chunk": "live\\n"' in response.text
