from __future__ import annotations

import hashlib
import json

from fastapi.testclient import TestClient

from vre.api.app import app

client = TestClient(app, client=("127.0.0.1", 50123))


def test_poc_api_creates_revision_and_persists_non_executing_validation() -> None:
    created = client.post(
        "/v1/pocs",
        json={
            "title": "API diagnostic probe",
            "purpose": "Validate response metadata without changing state.",
            "origin": "user_authored",
            "language": "python",
            "source_code": "def check(response):\n    return response.status_code == 200\n",
            "author": "api-test",
        },
    )
    assert created.status_code == 200
    payload = created.json()
    poc_id = payload["poc"]["poc_id"]
    assert payload["revision"]["revision_number"] == 1

    validation = client.post(f"/v1/pocs/{poc_id}/validate")
    assert validation.status_code == 200
    assert validation.json()["status"] == "passed"
    assert any(
        check["check_id"] == "python_syntax" and check["status"] == "passed"
        for check in validation.json()["checks"]
    )

    details = client.get(f"/v1/pocs/{poc_id}")
    assert details.status_code == 200
    assert len(details.json()["revisions"]) == 1
    assert len(details.json()["validations"]) == 1



def test_poc_api_requires_risk_acknowledgement_and_exposes_attempt_history() -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("PoC execution API")
    engagement = create_engagement(
        project.project_id,
        "PoC execution API",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    created = client.post(
        "/v1/pocs",
        json={
            "title": "Diagnostic API check",
            "purpose": "Record an acknowledged diagnostic test lifecycle.",
            "origin": "user_authored",
            "poc_type": "diagnostic",
            "language": "python",
            "source_code": "def check():\n    return True\n",
            "author": "api-test",
            "engagement_id": engagement.engagement_id,
        },
    )
    assert created.status_code == 200
    poc_id = created.json()["poc"]["poc_id"]
    assert created.json()["poc"]["poc_type"] == "diagnostic"

    validation = client.post(f"/v1/pocs/{poc_id}/validate")
    assert validation.status_code == 200
    rejected = client.post(
        f"/v1/pocs/{poc_id}/execution-attempts",
        json={
            "actor": "api-operator",
            "idempotency_key": "poc-api-no-ack",
            "risk_acknowledged": False,
            "acknowledgement_reason": "No approval.",
        },
    )
    assert rejected.status_code == 409

    started = client.post(
        f"/v1/pocs/{poc_id}/execution-attempts",
        json={
            "actor": "api-operator",
            "idempotency_key": "poc-api-acknowledged",
            "risk_acknowledged": True,
            "acknowledgement_reason": "Approved for the isolated assessment target.",
        },
    )
    assert started.status_code == 200
    attempt = started.json()["attempt"]
    assert attempt["status"] == "running"
    assert started.json()["source_execution_performed"] is False
    assert started.json()["operator_execution_required"] is True

    result = client.post(
        f"/v1/pocs/{poc_id}/execution-attempts/{attempt['attempt_id']}/result",
        json={
            "outcome": "succeeded",
            "summary": "The expected diagnostic condition was observed.",
            "actor": "api-operator",
        },
    )
    assert result.status_code == 200
    assert result.json()["attempt"]["status"] == "succeeded"
    assert [item["event_type"] for item in result.json()["events"]] == [
        "execution_started",
        "execution_result_recorded",
    ]
    detail = client.get(f"/v1/pocs/{poc_id}")
    assert detail.status_code == 200
    assert detail.json()["execution_attempts"][0]["attempt_id"] == attempt["attempt_id"]
    assert [
        event["event_type"]
        for event in detail.json()["execution_history"][0]["events"]
    ] == ["execution_started", "execution_result_recorded"]


def test_poc_api_runs_exact_revision_and_persists_process_result(monkeypatch) -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement_findings,
        save_report,
    )

    project = create_project("PoC API direct execution")
    engagement = create_engagement(
        project.project_id, "PoC API direct execution", scope_mode="unscoped"
    )
    save_report(
        ResearchReport(
            parser="nuclei_jsonl",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="API execution evidence",
                    host="api-run-target.example.test",
                    matched_at="https://api-run-target.example.test/check",
                )
            ],
            vulnerabilities=[],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    created = client.post(
        "/v1/pocs",
        json={
            "title": "API runnable diagnostic",
            "purpose": "Exercise the integrated API execution lifecycle.",
            "origin": "user_authored",
            "poc_type": "diagnostic",
            "language": "python",
            "source_code": "print('revision one')",
            "author": "api-test",
            "engagement_id": engagement.engagement_id,
            "finding_id": finding.finding_id,
        },
    )
    assert created.status_code == 200
    poc_id = created.json()["poc"]["poc_id"]
    revision = client.post(
        f"/v1/pocs/{poc_id}/revisions",
        json={
            "source_code": "print('revision two')",
            "author": "api-test",
            "rationale": "Verify exact-revision execution.",
        },
    )
    assert revision.status_code == 200

    captured = {}
    execution_calls = []

    def execute(**kwargs):
        execution_calls.append(kwargs)
        captured.update(kwargs)
        return {
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": ["--mode", "test"],
            "exit_code": 0,
            "error": None,
            "stdout": "revision two\\n",
            "stderr": "",
        }

    monkeypatch.setattr("vre.api.app.execute_poc_source", execute)
    response = client.post(
        f"/v1/pocs/{poc_id}/run",
        json={
            "actor": "api-operator",
            "idempotency_key": "poc-api-direct-run",
            "risk_acknowledged": True,
            "acknowledgement_reason": "Approved API execution lifecycle test.",
            "revision_number": 2,
            "arguments": ["--mode", "test"],
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["attempt"]["status"] == "succeeded"
    assert payload["attempt"]["revision_number"] == 2
    assert len(payload["attempt"]["evidence_record_ids"]) == 1
    assert payload["process"]["stdout"] == "revision two\\n"
    assert captured["source_code"] == "print('revision two')"
    assert captured["arguments"] == ["--mode", "test"]
    assert [item["event_type"] for item in payload["events"]] == [
        "execution_started",
        "execution_process_started",
        "execution_result_recorded",
    ]
    duplicate = client.post(
        f"/v1/pocs/{poc_id}/run",
        json={
            "actor": "api-operator",
            "idempotency_key": "poc-api-direct-run",
            "risk_acknowledged": True,
            "acknowledgement_reason": "Approved API execution lifecycle test.",
            "revision_number": 2,
            "arguments": ["--mode", "test"],
        },
    )
    assert duplicate.status_code == 409
    assert len(execution_calls) == 1


def test_api_runs_standalone_poc_without_campaign_or_engagement(monkeypatch) -> None:
    created = client.post(
        "/v1/pocs",
        json={
            "title": "Standalone API PoC",
            "purpose": "Verify direct execution without a campaign.",
            "origin": "user_authored",
            "poc_type": "written",
            "language": "python",
            "source_code": "print('standalone api')",
            "author": "api-test",
        },
    )
    assert created.status_code == 200
    poc_id = created.json()["poc"]["poc_id"]
    captured = {}

    def execute(**kwargs):
        captured.update(kwargs)
        return {
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": [],
            "exit_code": 0,
            "error": None,
            "stdout": "standalone api output",
            "stderr": "",
        }

    monkeypatch.setattr("vre.api.app.execute_poc_source", execute)
    response = client.post(
        f"/v1/pocs/{poc_id}/run",
        json={
            "actor": "api-operator",
            "idempotency_key": "standalone-api-run",
            "risk_acknowledged": True,
            "acknowledgement_reason": "Operator selected standalone PoC execution.",
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["attempt"]["engagement_id"] is None
    assert payload["attempt"]["task_id"] is None
    assert payload["attempt"]["status"] == "succeeded"
    assert payload["attempt"]["evidence_record_ids"] == []
    assert payload["process"]["stdout"] == "standalone api output"
    assert payload["attempt"]["result"]["process"]["stdout"] == "standalone api output"
    assert captured["source_code"] == "print('standalone api')"


def test_poc_execution_is_not_blocked_by_static_validation_or_written_label() -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("PoC execution validation advisory")
    engagement = create_engagement(
        project.project_id,
        "PoC execution validation advisory",
        operating_mode="manual",
        scope_mode="unscoped",
    )
    created = client.post(
        "/v1/pocs",
        json={
            "title": "Operator-authored PoC",
            "purpose": "Verify that static findings remain advisory.",
            "origin": "user_authored",
            "poc_type": "written",
            "language": "python",
            "source_code": "def broken(:\n    pass",
            "author": "api-test",
            "engagement_id": engagement.engagement_id,
        },
    )
    assert created.status_code == 200
    poc_id = created.json()["poc"]["poc_id"]

    validation = client.post(f"/v1/pocs/{poc_id}/validate")
    assert validation.status_code == 200
    assert validation.json()["status"] == "failed"

    started = client.post(
        f"/v1/pocs/{poc_id}/execution-attempts",
        json={
            "actor": "api-operator",
            "idempotency_key": "poc-static-advisory",
            "risk_acknowledged": True,
            "acknowledgement_reason": "Operator chose to proceed after reviewing validation.",
        },
    )
    assert started.status_code == 200
    assert started.json()["attempt"]["status"] == "running"
    assert started.json()["attempt"]["validation_id"] == validation.json()["validation_id"]


def test_poc_diagnostic_generation_accepts_operator_selected_long_timeout() -> None:
    response = client.post(
        "/v1/pocs/generate/diagnostic",
        json={
            "template": "http_status",
            "title": "Long-running diagnostic",
            "purpose": "Operator-selected timeout is preserved.",
            "author": "api-test",
            "timeout_seconds": 900,
        },
    )
    assert response.status_code == 200
    assert response.json()["generation"]["parameters"]["timeout_seconds"] == 900


def test_poc_api_creates_and_finalizes_finding_linked_operator_task() -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement_findings,
        get_task,
        save_report,
    )

    project = create_project("PoC operator Task API")
    engagement = create_engagement(
        project.project_id,
        "PoC operator Task API",
        operating_mode="manual",
        scope_mode="unscoped",
    )
    save_report(
        ResearchReport(
            parser="nuclei_jsonl",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="API-linked diagnostic condition",
                    host="api-poc-target.example.test",
                    matched_at="https://api-poc-target.example.test/check",
                )
            ],
            vulnerabilities=[],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    created = client.post(
        "/v1/pocs",
        json={
            "title": "Finding-linked API diagnostic",
            "purpose": "Verify the API exposes the operator Task lifecycle.",
            "origin": "user_authored",
            "poc_type": "diagnostic",
            "language": "python",
            "source_code": "def check(): return True",
            "author": "api-test",
            "engagement_id": engagement.engagement_id,
            "finding_id": finding.finding_id,
        },
    )
    assert created.status_code == 200
    poc_id = created.json()["poc"]["poc_id"]
    validation = client.post(f"/v1/pocs/{poc_id}/validate")
    assert validation.status_code == 200

    started = client.post(
        f"/v1/pocs/{poc_id}/execution-attempts",
        json={
            "actor": "api-operator",
            "idempotency_key": "poc-api-linked-task",
            "risk_acknowledged": True,
            "acknowledgement_reason": "Approved API-linked operator workflow.",
        },
    )
    assert started.status_code == 200
    attempt = started.json()["attempt"]
    assert attempt["task_id"] is not None
    operator_task = get_task(attempt["task_id"])
    assert operator_task is not None
    assert operator_task.status.value == "awaiting_operator"
    assert operator_task.tool_id == "poc_operator"

    result = client.post(
        f"/v1/pocs/{poc_id}/execution-attempts/{attempt['attempt_id']}/result",
        json={
            "outcome": "succeeded",
            "summary": "The operator confirmed the diagnostic condition.",
            "actor": "api-operator",
        },
    )
    assert result.status_code == 200
    assert result.json()["attempt"]["task_id"] == attempt["task_id"]
    assert get_task(attempt["task_id"]).status.value == "succeeded"


def test_api_generates_and_persists_diagnostic_poc_without_network_execution() -> None:
    response = client.post(
        "/v1/pocs/generate/diagnostic",
        json={
            "template": "http_status",
            "title": "HTTP status diagnostic",
            "purpose": "Check a documented response status.",
            "author": "api-test",
            "expected_status": 204,
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["poc"]["origin"] == "generated_diagnostic"
    assert payload["poc"]["poc_type"] == "diagnostic"
    assert payload["revision"]["source_sha256"]
    assert payload["generation"]["generator"] == "aptt-diagnostic-http"
    assert payload["generation"]["usage_guide"]["dependencies"] == [
        "Python standard library only; no package installation required."
    ]
    assert payload["execution_performed"] is False
    assert payload["network_requests_performed"] == 0
    assert "opener.open" in payload["revision"]["source_code"]
    assert payload["revision"]["source_reference"]["validation_contract"]["timeout_seconds"] == 10
    validation = client.post(f"/v1/pocs/{payload['poc']['poc_id']}/validate")
    assert validation.status_code == 200
    assert validation.json()["status"] == "warning"
    assert any(
        check["check_id"] == "static_indicators" and check["status"] == "warning"
        for check in validation.json()["checks"]
    )


def test_api_rejects_invalid_generated_diagnostic_contract_parameters() -> None:
    response = client.post(
        "/v1/pocs/generate/diagnostic",
        json={
            "template": "http_header",
            "title": "Invalid header diagnostic",
            "purpose": "Exercise request validation.",
            "author": "api-test",
        },
    )
    assert response.status_code == 409


def test_poc_context_api_returns_independent_generation_evidence_requirements() -> None:
    response = client.post(
        "/v1/pocs/context",
        json={
            "cve_ids": ["CVE-2026-1234"],
            "cwe_ids": ["CWE-639"],
        },
    )
    assert response.status_code == 200
    payload = response.json()
    guidance = payload["generation_guidance"]
    assert guidance["status"] == "insufficient_context"
    assert [item["track"] for item in guidance["tracks"]] == ["cve", "cwe"]
    assert guidance["generation_capabilities"]["generic_diagnostic_templates"] is True
    assert guidance["generation_capabilities"]["exploit_generation"] is True
    assert guidance["generation_capabilities"]["exploit_scaffold_only"] is True
    assert "CVE-2026-1234" in guidance["unresolved_context"]["cve_ids"]
    assert "CWE-639" in guidance["unresolved_context"]["cwe_ids"]


def test_public_poc_source_inspect_and_import_api(monkeypatch) -> None:
    from vre import poc_sources

    source = b"def check(value):\n    return value == 200\n"

    def fetch(url: str, *, timeout_seconds: int, max_bytes: int) -> bytes:
        assert 1 <= timeout_seconds <= 20
        if url.startswith("https://raw.githubusercontent.com/"):
            return source
        return json.dumps({
            "path": "LICENSE",
            "html_url": "https://github.com/acme/demo/blob/main/LICENSE",
            "license": {"spdx_id": "MIT", "name": "MIT License"},
        }).encode("utf-8")

    monkeypatch.setattr(poc_sources, "_fetch_https", fetch)
    inspected = client.post(
        "/v1/pocs/sources/inspect",
        json={"source_url": "https://github.com/acme/demo/blob/main/check.py"},
    )
    assert inspected.status_code == 200
    preview = inspected.json()
    assert preview["source_code"] == source.decode()
    assert preview["review"]["source_executed"] is False
    assert preview["license"]["spdx_id"] == "MIT"

    imported = client.post(
        "/v1/pocs/sources/import",
        json={
            "source_url": "https://github.com/acme/demo/blob/main/check.py",
            "title": "Imported public diagnostic",
            "purpose": "Review an upstream diagnostic source.",
            "author": "api-test",
            "poc_type": "diagnostic",
            "source_review_acknowledged": True,
            "license_reviewed": True,
            "expected_source_sha256": hashlib.sha256(source).hexdigest(),
            "expected_license_spdx_id": "MIT",
        },
    )
    assert imported.status_code == 200
    payload = imported.json()
    assert payload["poc"]["origin"] == "imported"
    assert payload["poc"]["poc_type"] == "diagnostic"
    assert payload["revision"]["source_sha256"]
    assert payload["revision"]["source_reference"]["license"]["spdx_id"] == "MIT"
    assert payload["execution_performed"] is False


def test_public_poc_repository_search_api_returns_research_leads(monkeypatch) -> None:
    from vre import poc_sources

    def fetch(url: str, *, timeout_seconds: int, max_bytes: int) -> bytes:
        assert "search/repositories" in url
        return json.dumps({
            "items": [
                {
                    "full_name": "acme/security-poc",
                    "html_url": "https://github.com/acme/security-poc",
                    "description": "Unverified research lead",
                    "default_branch": "main",
                    "license": {"spdx_id": "MIT"},
                    "updated_at": "2026-12-01T00:00:00Z",
                    "pushed_at": "2026-12-02T00:00:00Z",
                    "stargazers_count": 12,
                }
            ]
        }).encode("utf-8")

    monkeypatch.setattr(poc_sources, "_fetch_https", fetch)
    response = client.post(
        "/v1/pocs/sources/search",
        json={"cve_ids": ["CVE-2025-1234"], "limit": 5},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["candidate_count"] == 1
    assert payload["candidates"][0]["candidate_status"] == "unreviewed_research_lead"
    assert payload["source_downloaded"] is False
    assert payload["applicability_confirmed"] is False


def test_api_generates_cwe79_reflected_marker_diagnostic() -> None:
    response = client.post(
        "/v1/pocs/generate/diagnostic",
        json={
            "template": "http_reflected_marker",
            "title": "CWE-79 reflection diagnostic",
            "purpose": "Check whether a unique query marker is reflected.",
            "author": "api-test",
            "cwe_ids": ["CWE-79"],
            "parameter_name": "search",
            "reflection_marker": "APTT_REFLECT_<tag>_END",
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["poc"]["cwe_ids"] == ["CWE-79"]
    assert payload["generation"]["template"] == "http_reflected_marker"
    assert payload["generation"]["validation_contract"]["weakness_context"]["cwe_ids"] == [
        "CWE-79"
    ]
    assert "raw_reflection_observed" in payload["revision"]["source_code"]
    assert payload["execution_performed"] is False
    assert payload["network_requests_performed"] == 0


def test_api_generates_security_diagnostics_with_required_cwe_context() -> None:
    cases = [
        ("http_security_headers", ["CWE-693"]),
        ("http_cookie_flags", ["CWE-614"]),
        ("http_cors_origin", ["CWE-942"]),
    ]
    for template, cwe_ids in cases:
        response = client.post(
            "/v1/pocs/generate/diagnostic",
            json={
                "template": template,
                "title": f"{template} diagnostic",
                "purpose": "Review a bounded HTTP security response property.",
                "author": "api-test",
                "cwe_ids": cwe_ids,
            },
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["generation"]["template"] == template
        assert (
            payload["generation"]["validation_contract"]["weakness_context"]["cwe_ids"]
            == cwe_ids
        )
        assert payload["execution_performed"] is False
        assert payload["network_requests_performed"] == 0


def test_api_generates_diagnostics_from_finding_cwe_context(monkeypatch) -> None:
    captured = {}

    def generator(**kwargs):
        captured.update(kwargs)
        return {
            "generated": [{"template": "http_security_headers"}],
            "skipped": [],
            "execution_performed": False,
            "network_requests_performed": 0,
            "source_code_executed": False,
        }

    monkeypatch.setattr(
        "vre.api.app.generate_diagnostic_pocs_for_finding", generator
    )
    response = client.post(
        "/v1/engagements/engagement-1/findings/finding-1/pocs/generate-diagnostics",
        json={"author": "api-test", "timeout_seconds": 7},
    )
    assert response.status_code == 200
    assert captured == {
        "engagement_id": "engagement-1",
        "finding_id": "finding-1",
        "author": "api-test",
        "timeout_seconds": 7,
        "parameter_name": None,
        "reflection_marker": None,
    }
    assert response.json()["execution_performed"] is False


def test_api_creates_editable_exploit_scaffold_from_finding(monkeypatch) -> None:
    captured = {}

    def generator(**kwargs):
        captured.update(kwargs)
        return {
            "poc": {"poc_id": "poc-exploit", "poc_type": "exploit"},
            "revision": {"revision_number": 1},
            "operator_editable": True,
            "execution_performed": False,
            "network_requests_performed": 0,
        }

    monkeypatch.setattr(
        "vre.api.app.generate_exploit_poc_scaffold_for_finding", generator
    )
    response = client.post(
        "/v1/engagements/engagement-1/findings/finding-1/pocs/generate-exploit-scaffold",
        json={"author": "api-test"},
    )
    assert response.status_code == 200
    assert captured == {
        "engagement_id": "engagement-1",
        "finding_id": "finding-1",
        "author": "api-test",
    }
    assert response.json()["operator_editable"] is True


def test_poc_revision_api_accepts_operator_edited_source_and_preserves_history() -> None:
    created = client.post(
        "/v1/pocs",
        json={
            "title": "Editable diagnostic",
            "purpose": "Operator edits the source after generation.",
            "origin": "generated_diagnostic",
            "poc_type": "diagnostic",
            "language": "python",
            "source_code": "def check():\n    return False\n",
            "author": "api-test",
        },
    )
    assert created.status_code == 200
    poc_id = created.json()["poc"]["poc_id"]
    revised = client.post(
        f"/v1/pocs/{poc_id}/revisions",
        json={
            "source_code": "def check():\n    return True\n",
            "author": "operator",
            "rationale": "Adjusted the proof condition after manual review.",
        },
    )
    assert revised.status_code == 200
    assert revised.json()["revision_number"] == 2
    assert revised.json()["validation"]["revision_number"] == 2
    assert revised.json()["validation"]["status"] == "warning"
    assert revised.json()["source_executed"] is False
    details = client.get(f"/v1/pocs/{poc_id}")
    assert details.status_code == 200
    revisions = details.json()["revisions"]
    assert {item["revision_number"] for item in revisions} == {1, 2}
    assert next(item for item in revisions if item["revision_number"] == 1)[
        "source_code"
    ].endswith("return False\n")
    assert next(item for item in revisions if item["revision_number"] == 2)[
        "source_code"
    ].endswith("return True\n")


def test_poc_source_applicability_api_compares_explicit_evidence() -> None:
    response = client.post(
        "/v1/pocs/sources/applicability",
        json={
            "source_claims": {"cve_ids": ["CVE-2025-12345"], "products": ["Example Server"]},
            "target_evidence": {"cve_ids": ["CVE-2025-12345"], "products": ["example server"]},
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "claims_match"
    assert payload["evidence_coverage_score"] == 100
    assert payload["applicability_confirmed"] is False
    assert payload["source_executed"] is False


def test_poc_source_applicability_api_rejects_malformed_dimensions() -> None:
    response = client.post(
        "/v1/pocs/sources/applicability",
        json={"source_claims": {"cve_ids": "CVE-2025-12345"}, "target_evidence": {}},
    )
    assert response.status_code == 422

def test_api_generates_one_template_per_finding_cwe_and_cve(monkeypatch) -> None:
    import vre.api.app as app_module

    captured = {}
    def generate(**kwargs):
        captured.update(kwargs)
        return {
            "generated_count": 2,
            "generated": [{"template": "cwe_79"}, {"template": "cve_2025_12345"}],
        }
    monkeypatch.setattr(
        app_module, "generate_vulnerability_poc_templates_for_finding", generate,
    )
    response = client.post(
        "/v1/engagements/00000000-0000-4000-8000-000000000001/"
        "findings/finding-123456789012345678901234/pocs/generate-templates",
        json={"author": "operator"},
    )
    assert response.status_code == 200
    assert response.json()["generated_count"] == 2
    assert captured == {
        "engagement_id": "00000000-0000-4000-8000-000000000001",
        "finding_id": "finding-123456789012345678901234",
        "author": "operator",
    }
