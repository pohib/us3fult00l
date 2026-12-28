import hashlib
import io
import json
from pathlib import Path

import pytest

from vre.core.models import ServiceResearch
from vre.main import _analyze, _build_parser


def _disable_external_research(monkeypatch, tmp_path: Path) -> None:
    
    monkeypatch.setattr(
        "vre.application.assessment.research_cves",
        lambda identifiers: ([], [], []),
    )
    monkeypatch.setattr(
        "vre.application.assessment.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )



def test_cli_poc_run_executes_selected_revision_and_records_result(
    monkeypatch, capsys, tmp_path
) -> None:
    import os
    import subprocess
    from types import SimpleNamespace

    from vre.main import run

    source = "print('poc-ran')\n"
    revision = SimpleNamespace(
        revision_number=3,
        source_code=source,
        source_sha256="a" * 64,
    )
    record = SimpleNamespace(
        poc_id="poc-cli-run",
        current_revision=4,
        language="python",
        runtime=None,
    )
    attempt = SimpleNamespace(
        attempt_id="attempt-cli-run",
        task_id=None,
        model_dump=lambda mode="json": {
            "attempt_id": "attempt-cli-run",
            "status": "running",
            "revision_number": 3,
        },
    )
    finalized = SimpleNamespace(
        attempt_id="attempt-cli-run",
        task_id=None,
        model_dump=lambda mode="json": {
            "attempt_id": "attempt-cli-run",
            "status": "succeeded",
            "revision_number": 3,
        },
    )
    calls = {}
    monkeypatch.setattr("vre.poc_engine.get_poc", lambda _poc_id: record)
    monkeypatch.setattr(
        "vre.poc_engine.get_poc_revision",
        lambda _poc_id, number: revision if number == 3 else None,
    )
    def start_attempt(*args, **kwargs):
        calls["start"] = kwargs
        return attempt

    monkeypatch.setattr(
        "vre.poc_engine.start_poc_execution_attempt",
        start_attempt,
    )
    monkeypatch.setattr(
        "vre.poc_engine.record_poc_execution_result",
        lambda *args, **kwargs: (calls.update(result=kwargs) or finalized),
    )
    monkeypatch.setattr(
        "vre.poc_engine.list_poc_execution_events",
        lambda _attempt_id: [{"event_type": "execution_result_recorded"}],
    )

    class FakeProcess:
        pid = 1234
        returncode = 0

        stdout = io.BytesIO(b"poc-ran\n")
        stderr = io.BytesIO()

        def wait(self, timeout=None):
            calls["timeout"] = timeout
            return self.returncode

    def fake_popen(command, **kwargs):
        calls["command"] = command
        calls["source"] = Path(command[1]).read_text(encoding="utf-8")
        calls["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    run([
        "poc", "run", "poc-cli-run",
        "--revision", "3",
        "--arg=--target=127.0.0.1",
        "--acknowledge-risk",
    ])

    output = json.loads(capsys.readouterr().out)
    assert calls["source"] == source
    assert calls["start"]["idempotency_key"]
    assert calls["command"][-1] == "--target=127.0.0.1"
    assert calls["timeout"] is None
    assert calls["kwargs"]["start_new_session"] is (os.name == "posix")
    assert calls["result"]["outcome"] == "succeeded"
    assert output["execution"]["performed"] is True
    assert output["execution"]["revision_number"] == 3
    assert output["attempt"]["status"] == "succeeded"


def test_cli_core_operation_registry_and_selected_operation_plan(capsys, monkeypatch) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    run(["operations", "list", "--domain", "kubernetes"])
    registry = json.loads(capsys.readouterr().out)
    assert any(
        item["operation_id"] == "kubernetes.rbac_path_review"
        for item in registry
    )

    project = create_project("CLI arbitrary operation")
    engagement = create_engagement(
        project.project_id,
        "CLI Kubernetes review",
        assessment_profile="gray_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    monkeypatch.setattr(
        "vre.main.resolve_core_evidence_sources",
        lambda engagement_id, sources, **loaders: {
            "kubernetes.inventory": {
                "resolver": "test",
                "sources": [{"source_id": "analysis-cli", "cluster_id": "cluster-cli"}],
            },
            "kubernetes.rbac_bindings": {
                "resolver": "test",
                "sources": [{"source_id": "analysis-cli", "cluster_id": "cluster-cli"}],
            },
            "kubernetes.audit_events": {
                "resolver": "test",
                "sources": [{"source_id": "analysis-cli", "cluster_id": "cluster-cli"}]
            },
        },
    )
    run([
        "operations", "plan",
        "--engagement-id", engagement.engagement_id,
        "--operation-id", "kubernetes.rbac_path_review",
        "--entry-point", "kubernetes_inventory",
        "--inputs-json", '{"cluster_id":"cluster-cli"}',
        "--evidence-json", "[]",
        "--evidence-sources-json",
        '[{"source_type":"kubernetes_assessment_analysis","source_id":"analysis-cli"}]',
    ])
    plan = json.loads(capsys.readouterr().out)
    assert plan["status"] == "ready_for_analysis"
    assert {item["key"] for item in plan["verified_evidence"]} == {
        "kubernetes.inventory",
        "kubernetes.rbac_bindings",
        "kubernetes.audit_events",
    }
    assert plan["selected_operation"] == "kubernetes.rbac_path_review"
    assert plan["execution_gate"]["automatic_execution"] is False
    assert plan["plan_id"]

    run([
        "operations", "handoff",
        "--engagement-id", engagement.engagement_id,
        "--plan-id", plan["plan_id"],
        "--target", "198.51.100.60",
        "--tool-id", "kubectl",
        "--idempotency-key", "cli-core-handoff-001",
        "--created-by", "cli-operator",
    ])
    handoff = json.loads(capsys.readouterr().out)
    assert handoff["task"]["status"] == "awaiting_operator"
    assert handoff["task"]["action"] == "passive_collection"
    assert handoff["task"]["input"]["aptt_core_operation"] == {
        "plan_id": plan["plan_id"],
        "plan_sha256": plan["plan_sha256"],
        "operation_id": "kubernetes.rbac_path_review",
        "entry_point": "kubernetes_inventory",
    }
    assert handoff["handoff"]["automatic_execution"] is False

    run([
        "operations", "task-results",
        "--engagement-id", engagement.engagement_id,
        "--plan-id", plan["plan_id"],
    ])
    task_results = json.loads(capsys.readouterr().out)
    assert task_results["evidence_promotion"] == "requires_semantic_review"
    assert [item["task_id"] for item in task_results["task_results"]] == [
        handoff["task"]["task_id"]
    ]

    run(["operations", "history", "--engagement-id", engagement.engagement_id])
    history = json.loads(capsys.readouterr().out)
    assert [item["plan_id"] for item in history] == [plan["plan_id"]]
    run([
        "operations", "reviews",
        "--engagement-id", engagement.engagement_id,
        "--plan-id", plan["plan_id"],
    ])
    reviews = json.loads(capsys.readouterr().out)
    assert reviews == {"history": [], "current_evidence_grants": []}

def test_cli_operations_discover_supports_manual_and_cross_domain_entry_points(
    capsys,
) -> None:
    from vre.main import run

    run([
        "operations", "discover",
        "--entry-point-type", "mobile_application",
        "--json",
    ])
    mobile = json.loads(capsys.readouterr().out)
    assert mobile["status"] == "candidates"
    assert mobile["entry_point_domain"] == "mobile"
    candidates = {item["operation_id"]: item for item in mobile["candidates"]}
    assert "mobile.evidence_intake" in candidates
    assert "mobile.application_surface_review" in candidates
    assert all(item["automatic_execution"] is False for item in candidates.values())

    run([
        "operations", "discover",
        "--entry-point-type", "domain",
        "--json",
    ])
    domain = json.loads(capsys.readouterr().out)
    assert domain["status"] == "candidates"
    assert "network.dns_resolution" in {
        item["operation_id"] for item in domain["candidates"]
    }

    run([
        "operations", "discover",
        "--entry-point-type", "container_image",
        "--assessment-profile", "gray_box",
        "--json",
    ])
    container = json.loads(capsys.readouterr().out)
    assert container["status"] == "candidates"
    assert container["entry_point_domain"] == "containers"
    container_operations = {
        item["operation_id"] for item in container["candidates"]
    }
    assert {
        "container.evidence_intake",
        "container.image_supply_chain_review",
    }.issubset(container_operations)
    assert all(
        item["operator_evidence_only"] is True
        and item["automatic_execution"] is False
        for item in container["candidates"]
    )


def test_cli_operation_refresh_accepts_multiple_contexts_per_operation(
    capsys, monkeypatch
) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI multi-context refresh")
    engagement = create_engagement(
        project.project_id,
        "CLI multi-context refresh",
        assessment_profile="hybrid",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    monkeypatch.setattr("vre.main.resolve_core_evidence_sources", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(
        "vre.main.resolve_core_task_artifact_evidence", lambda _engagement_id: {}
    )

    run([
        "operations", "refresh",
        "--engagement-id", engagement.engagement_id,
        "--inputs-by-operation-json",
        '{"network.service_inventory":['
        '{"entry_point":"ip","target":"192.0.2.10"},'
        '{"entry_point":"ip","target":"192.0.2.11"}]}',
        "--json",
    ])
    refreshed = json.loads(capsys.readouterr().out)
    candidates = [
        item for item in refreshed["candidates"]
        if item["operation_id"] == "network.service_inventory"
    ]
    assert len(candidates) == 2
    assert len({item["context_key"] for item in candidates}) == 2


def test_cli_accepting_artifact_refreshes_campaign_candidates(
    capsys, monkeypatch
) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI accepted artifact refresh")
    engagement = create_engagement(
        project.project_id,
        "CLI accepted artifact refresh",
        assessment_profile="gray_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    stored_plan = {
        "operation_id": "internal.environment_review",
        "entry_point": "session_ref",
    }
    monkeypatch.setattr("vre.main.get_core_operation_plan", lambda *_args: stored_plan)
    monkeypatch.setattr(
        "vre.main.review_core_task_artifact",
        lambda *_args, **_kwargs: {
            "review_id": "review-accepted",
            "task_id": "task-reviewed",
        },
    )
    monkeypatch.setattr("vre.main.resolve_core_evidence_sources", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(
        "vre.main.resolve_core_task_artifact_evidence",
        lambda _engagement_id: {
            "access.session_observations": {
                "resolver": "reviewed_artifact",
                "sources": [{"artifact_id": "artifact-accepted", "session_ref": "session-a"}],
            }
        },
    )

    run([
        "operations", "review-artifact",
        "--engagement-id", engagement.engagement_id,
        "--plan-id", "plan-1",
        "--artifact-id", "artifact-1",
        "--decision", "accepted",
        "--evidence-category", "access.session_observations",
        "--actor", "operator",
        "--rationale", "Reviewed session observations",
    ])

    output = json.loads(capsys.readouterr().out)
    assert output["review"]["review_id"] == "review-accepted"
    refresh = output["campaign_refresh"]
    assert refresh["automatic_task_creation"] is False
    assert refresh["automatic_execution"] is False
    candidate = next(
        item for item in refresh["candidates"]
        if item["operation_id"] == "internal.environment_review"
    )
    assert candidate["status"] == "needs_prerequisites"
    assert {
        item["key"] for item in candidate["missing_prerequisites"]
        if item["kind"] == "input"
    } == {"session_ref"}


def test_cli_campaign_operation_refresh_uses_verified_evidence(capsys, monkeypatch) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI campaign refresh")
    engagement = create_engagement(
        project.project_id,
        "CLI campaign refresh",
        assessment_profile="gray_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    resolver_arguments = {}

    def resolve_sources(engagement_id, sources, **loaders):
        resolver_arguments.update(
            engagement_id=engagement_id,
            sources=sources,
            loaders=loaders,
        )
        return {}

    monkeypatch.setattr(
        "vre.main.resolve_core_evidence_sources",
        resolve_sources,
    )
    monkeypatch.setattr(
        "vre.main.resolve_core_task_artifact_evidence",
        lambda _engagement_id: {
            "access.session_observations": {
                "resolver": "reviewed_artifact",
                "sources": [{"artifact_id": "artifact-1", "session_ref": "session-a"}],
            }
        },
    )

    run([
        "operations", "refresh",
        "--engagement-id", engagement.engagement_id,
        "--inputs-by-operation-json",
        '{"internal.environment_review":{"session_ref":"session-a"}}',
        "--evidence-json", '["access.session_observations"]',
        "--evidence-sources-json",
        '[{"source_type":"network_report_artifact","source_id":"42","target":"192.0.2.10"}]',
    ])
    refreshed = json.loads(capsys.readouterr().out)
    assert resolver_arguments["engagement_id"] == engagement.engagement_id
    assert resolver_arguments["sources"][0]["source_type"] == "network_report_artifact"
    assert callable(resolver_arguments["loaders"]["load_network_report"])
    assert callable(resolver_arguments["loaders"]["load_web_report"])
    assert callable(resolver_arguments["loaders"]["load_source_code_report"])
    assert callable(resolver_arguments["loaders"]["load_sbom_document"])
    candidate = next(
        item for item in refreshed["candidates"]
        if item["operation_id"] == "internal.environment_review"
    )
    assert candidate["status"] == "ready_for_analysis"
    assert refreshed["summary"]["operation_count"] >= 10
    assert refreshed["automatic_task_creation"] is False
    assert refreshed["automatic_execution"] is False

def test_cli_analyze_file_prints_service_summary(tmp_path: Path, capsys, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.txt"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.3p1",
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", None, False)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "192.0.2.10:22/tcp" in output
    assert "OpenSSH 9.3p1" in output
    assert f"Source: {scan_file}" in output
    assert "Input SHA-256:" in output
    assert (
        "Tool integration: command_guidance; APTT adapter: "
        "not implemented for this command profile"
    ) in output
    assert "specific command profile" in output
    assert "Saved to APTT history as report #1" in output




def test_cli_analyze_accepts_interactive_raw_text_without_stdin(
    capsys, monkeypatch, tmp_path: Path
) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    raw_text = (
        "Nmap scan report for 192.0.2.44\n"
        "PORT   STATE SERVICE VERSION\n"
        "443/tcp open https nginx 1.24.0"
    )

    exit_code = _analyze(
        "interactive paste", "auto", None, False, raw_text=raw_text
    )

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "192.0.2.44:443/tcp" in output
    assert "Source: interactive paste" in output
    assert "Saved to APTT history as report #1" in output


def test_cli_analyze_writes_json_report(tmp_path: Path, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.txt"
    report_file = tmp_path / "report.json"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "80/tcp open http Apache httpd 2.4.41",
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", str(report_file), False)

    report = json.loads(report_file.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert report["services"][0]["fingerprint"]["product"] == "Apache httpd"
    assert report["source_name"] == str(scan_file)
    assert report["source_sha256"] == hashlib.sha256(
        scan_file.read_text(encoding="utf-8").encode("utf-8")
    ).hexdigest()


def test_cli_analyze_reports_invalid_file(capsys) -> None:
    exit_code = _analyze("missing-scan-file.txt", "auto", None, False)
    assert exit_code == 2
    assert "aptt:" in capsys.readouterr().err



def test_cli_history_compare_renders_summary(tmp_path, monkeypatch, capsys) -> None:
    from vre.core.models import ResearchReport, ServiceFingerprint, ServiceResearch
    from vre.main import run
    from vre.storage import save_report

    first = ResearchReport(
        parser="nmap",
        services=[
            ServiceResearch(
                fingerprint=ServiceFingerprint(host="192.0.2.10", port=22, version="9.3")
            )
        ],
    )
    second = ResearchReport(
        parser="nmap",
        services=[
            ServiceResearch(
                fingerprint=ServiceFingerprint(host="192.0.2.10", port=22, version="9.9")
            )
        ],
    )
    first_id = save_report(first)
    second_id = save_report(second)

    try:
        run(["history", "compare", str(first_id), str(second_id)])
    except SystemExit as exc:
        assert exc.code is None

    output = capsys.readouterr().out
    assert "Services: +0 -0 ~1 =0" in output



def test_cli_interactive_paste_reads_until_end_marker(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    import io
    import sys

    _disable_external_research(monkeypatch, tmp_path)
    pasted = (
        "Starting Nmap 7.99\n"
        "Nmap scan report for 192.0.2.77\n"
        "PORT STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.9p1\n"
        ".end\n"
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(pasted))

    exit_code = _analyze("-", "auto", None, False, paste=True)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "192.0.2.77:22/tcp" in output
    assert "OpenSSH 9.9p1" in output



def test_cli_analyze_accepts_json_file_with_auto_detection(
    tmp_path: Path, monkeypatch
) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.json"
    scan_file.write_text(
        '{"services":[{"host":"192.0.2.10","port":443,'
        '"protocol":"tcp","product":"nginx","version":"1.26.0"}]}',
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", None, True)

    assert exit_code == 0



def test_cli_serve_rejects_non_loopback_bind_before_starting_server(monkeypatch) -> None:
    from vre.main import run

    def unexpected_server_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start on a non-loopback interface")

    monkeypatch.setattr("vre.main.uvicorn.run", unexpected_server_start)
    with pytest.raises(SystemExit) as exc_info:
        run(["serve", "--host", "0.0.0.0"])
    assert exc_info.value.code == 2


def test_cli_launcher_environment_forces_interactive_workspace(monkeypatch) -> None:
    from vre.main import run

    called = []
    monkeypatch.setenv("APTT_INTERACTIVE", "1")
    monkeypatch.setattr(
        "vre.cli.tui.run_textual_workspace",
        lambda: called.append(True),
    )
    monkeypatch.setattr("builtins.input", lambda _prompt: "1")

    run([])

    assert called == [True]


def test_cli_without_subcommand_displays_help_instead_of_starting_api(
    monkeypatch, capsys
) -> None:
    from vre.main import run

    def unexpected_server_start(*args, **kwargs):
        raise AssertionError("running the CLI without a command must not start the API")

    monkeypatch.setattr("vre.main.uvicorn.run", unexpected_server_start)
    run([])

    output = capsys.readouterr().out
    assert "usage: aptt" in output
    assert "analyze" in output
    assert "serve" in output


def test_loopback_host_validation_accepts_ipv4_ipv6_and_localhost() -> None:
    from vre.main import _is_loopback_host

    assert _is_loopback_host("127.0.0.1")
    assert _is_loopback_host("::1")
    assert _is_loopback_host("[::1]")
    assert _is_loopback_host("localhost")
    assert not _is_loopback_host("0.0.0.0")
    assert not _is_loopback_host("192.0.2.10")



def test_cli_analyze_reports_unwritable_output_path(tmp_path: Path, capsys, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.txt"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.3p1",
        encoding="utf-8",
    )
    output_path = tmp_path / "missing-directory" / "report.json"

    exit_code = _analyze(str(scan_file), "auto", str(output_path), False)

    assert exit_code == 2
    assert "could not write report" in capsys.readouterr().err



def test_cli_can_update_persisted_recommendation_status(tmp_path, monkeypatch, capsys) -> None:
    from vre.core.models import FollowUpRecommendation, ResearchReport
    from vre.main import run
    from vre.storage import get_recommendation_statuses, save_report

    recommendation_id = "cli-status-test"
    report = ResearchReport(
        parser="test",
        services=[],
        recommendations=[
            FollowUpRecommendation(
                recommendation_id=recommendation_id,
                reason="Test evidence gap",
                target="192.0.2.10:22/tcp",
                objective="Collect service metadata",
                tool="nmap",
                command="nmap -sV -p T:22 192.0.2.10",
                expected_evidence="Service product and version",
                next_action="Import the resulting scan",
            )
        ],
    )
    save_report(report)

    run(["recommendations", "set-status", recommendation_id, "executed"])

    assert get_recommendation_statuses([recommendation_id]) == {
        recommendation_id: "executed"
    }
    assert "status updated to executed" in capsys.readouterr().out


def test_cli_rejects_unknown_recommendation_status_target(tmp_path, monkeypatch, capsys) -> None:
    import pytest

    from vre.main import run

    with pytest.raises(SystemExit) as exc_info:
        run(["recommendations", "set-status", "missing-id", "completed"])

    assert exc_info.value.code == 2
    assert "was not found" in capsys.readouterr().err



def test_cli_rejects_input_larger_than_supported_limit(tmp_path: Path, capsys) -> None:
    from vre.core.models import MAX_SCAN_INPUT_CHARS

    scan_file = tmp_path / "oversized.txt"
    scan_file.write_text("x" * (MAX_SCAN_INPUT_CHARS + 1), encoding="utf-8")

    exit_code = _analyze(str(scan_file), "auto", None, False)

    assert exit_code == 2
    assert "character limit" in capsys.readouterr().err



def test_cli_creates_workspace_and_attaches_reports_to_engagement(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    from vre.main import run

    run(["projects", "create", "--name", "CLI workspace"])
    project = json.loads(capsys.readouterr().out)
    run(["projects", "show", project["project_id"]])
    assert json.loads(capsys.readouterr().out)["project_id"] == project["project_id"]
    run([
        "engagements", "create",
        "--project-id", project["project_id"],
        "--name", "External assessment",
        "--profile", "black_box",
        "--mode", "assisted",
        "--scope-mode", "unscoped",
        "--impact-profile", "low_impact",
        "--scope-json", '{"include":["192.0.2.10"],"exclude":[]}',
    ])
    engagement = json.loads(capsys.readouterr().out)
    assert engagement["scope_mode"] == "unscoped"
    assert engagement["execution_impact_profile"] == "low_impact"
    run(["engagements", "show", engagement["engagement_id"]])
    assert json.loads(capsys.readouterr().out)["engagement_id"] == engagement["engagement_id"]

    scan_file = tmp_path / "engagement-scan.txt"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.3p1",
        encoding="utf-8",
    )
    try:
        run([
            "analyze", str(scan_file), "--no-enrich",
            "--engagement-id", engagement["engagement_id"],
        ])
    except SystemExit as exc:
        assert exc.code == 0

    history = capsys.readouterr().out
    assert "Saved to APTT history as report #1" in history

    run(["history", "list", "--engagement-id", engagement["engagement_id"]])
    listing = capsys.readouterr().out
    assert "nmap" in listing
    assert "1" in listing

    run(["recommendations", "list", "--engagement-id", engagement["engagement_id"]])
    recommendation_history = json.loads(capsys.readouterr().out)
    assert isinstance(recommendation_history, list)



def test_cli_finding_lifecycle_list_and_update(capsys) -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.main import run
    from vre.storage import create_engagement, create_project, save_report

    project = create_project("Finding CLI workspace")
    engagement = create_engagement(project.project_id, "Finding campaign")
    save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei_json",
                    finding_id="cli-finding-001",
                    title="Exposed test endpoint",
                    host="192.0.2.91",
                )
            ],
        )
    )

    run(["findings", "list", "--engagement-id", engagement.engagement_id])
    records = json.loads(capsys.readouterr().out)
    assert len(records) == 1
    finding_id = records[0]["finding_id"]
    assert records[0]["status"] == "new"

    run([
        "findings", "set-status", finding_id, "false_positive",
        "--engagement-id", engagement.engagement_id,
        "--actor", "cli-analyst",
        "--note", "Marked as a false positive",
    ])
    assert "false_positive" in capsys.readouterr().out

    run([
        "findings", "events", finding_id,
        "--engagement-id", engagement.engagement_id,
    ])
    events = json.loads(capsys.readouterr().out)
    assert len(events) == 2
    assert events[1]["actor"] == "cli-analyst"
    assert events[1]["note"] == "Marked as a false positive"

    run(["findings", "list", "--engagement-id", engagement.engagement_id])
    refreshed = json.loads(capsys.readouterr().out)
    assert refreshed[0]["status"] == "false_positive"

    run(["timeline", "--engagement-id", engagement.engagement_id])
    timeline = json.loads(capsys.readouterr().out)
    event_types = [item["event_type"] for item in timeline]
    assert "report_saved" in event_types
    assert "finding_lifecycle" in event_types


def test_cli_asset_inventory_add_list_and_show(capsys) -> None:
    from vre.main import run

    run(["projects", "create", "--name", "Asset CLI workspace"])
    project = json.loads(capsys.readouterr().out)
    run([
        "engagements", "create",
        "--project-id", project["project_id"],
        "--name", "Asset assessment",
        "--scope-mode", "unscoped",
    ])
    engagement = json.loads(capsys.readouterr().out)

    run([
        "assets", "add",
        "--engagement-id", engagement["engagement_id"],
        "--type", "ip_address",
        "--value", "192.0.2.10",
        "--source", "manual",
        "--confidence", "high",
        "--details-json", '{"platform":"windows"}',
    ])
    added = json.loads(capsys.readouterr().out)
    asset_id = added["asset"]["asset_id"]
    assert added["asset"]["canonical_value"] == "192.0.2.10"
    assert added["observation"]["details"]["platform"] == "windows"

    run(["assets", "list", "--engagement-id", engagement["engagement_id"]])
    listing = json.loads(capsys.readouterr().out)
    assert len(listing) == 1
    assert listing[0]["asset"]["asset_id"] == asset_id

    run([
        "assets", "show", asset_id,
        "--engagement-id", engagement["engagement_id"],
    ])
    shown = json.loads(capsys.readouterr().out)
    assert shown["asset"]["asset_id"] == asset_id
    assert shown["observation_count"] == 1
    run([
        "assets", "observations", asset_id,
        "--engagement-id", engagement["engagement_id"],
    ])
    observations = json.loads(capsys.readouterr().out)
    assert len(observations) == 1
    assert observations[0]["source"] == "manual"


def test_cli_history_list_formats_database_datetime_values(capsys, monkeypatch) -> None:
    from datetime import UTC, datetime

    from vre.main import run

    monkeypatch.setattr(
        "vre.main.list_reports",
        lambda engagement_id=None: [
            {
                "id": 4,
                "created_at": datetime(2026, 12, 4, 13, 53, 4, tzinfo=UTC),
                "parser": "nmap_xml",
                "service_count": 3,
                "finding_count": 0,
                "vulnerability_count": 0,
            }
        ],
    )

    run(["history", "list"])

    output = capsys.readouterr().out
    assert "2026-12-04 13:53:04 UTC" in output
    assert "<26" not in output


def test_cli_bare_history_command_lists_reports(tmp_path, monkeypatch, capsys) -> None:
    from vre.core.models import ResearchReport
    from vre.main import run
    from vre.storage import save_report

    save_report(ResearchReport(parser="test", services=[]))

    run(["history"])

    assert "test" in capsys.readouterr().out



def test_cli_lists_tool_capabilities_as_json(capsys) -> None:
    from vre.main import run

    run(["tools", "list", "--domain", "web", "--action", "active_scan", "--json"])

    capabilities = json.loads(capsys.readouterr().out)
    tool_ids = {item["tool_id"] for item in capabilities}
    assert "nuclei" in tool_ids
    assert "owasp-zap" in tool_ids
    assert next(
        item["execution_adapter"]
        for item in capabilities
        if item["tool_id"] == "nuclei"
    ) is True
    assert all(
        item["execution_adapter"] is False
        for item in capabilities
        if item["tool_id"] != "nuclei"
    )



def test_cli_manages_persisted_scope_policies_and_decisions(
    tmp_path: Path, capsys
) -> None:
    from datetime import UTC, datetime, timedelta

    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("Scope CLI workspace")
    engagement = create_engagement(
        project.project_id,
        "Scope CLI campaign",
        execution_impact_profile="active",
    )
    now = datetime.now(UTC)
    policy_file = tmp_path / "scope.json"
    policy_file.write_text(
        json.dumps(
            {
                "inclusions": [{"kind": "cidr", "value": "192.0.2.0/24"}],
                "permitted_actions": ["active_scanning"],
                "valid_from": (now - timedelta(minutes=5)).isoformat(),
                "valid_until": (now + timedelta(minutes=30)).isoformat(),
                "authorization_reference": "ROE-CLI-001",
                "authorizing_party": "Assessment Owner",
                "responsible_operator": "CLI Operator",
                "confirmed_at": now.isoformat(),
            }
        ),
        encoding="utf-8",
    )

    run(
        [
            "scope",
            "set",
            "--engagement-id",
            engagement.engagement_id,
            "--policy-json",
            str(policy_file),
            "--created-by",
            "cli-test-operator",
            "--reason",
            "Initial authorized scope",
        ]
    )
    assert json.loads(capsys.readouterr().out)["version"] == 1

    run(["scope", "show", "--engagement-id", engagement.engagement_id])
    assert json.loads(capsys.readouterr().out)["engagement_id"] == engagement.engagement_id

    run(
        [
            "scope",
            "evaluate",
            "--engagement-id",
            engagement.engagement_id,
            "--target",
            "192.0.2.10",
            "--action",
            "active_scanning",
            "--third-party",
            "no",
            "--created-by",
            "cli-test-operator",
        ]
    )
    allowed = json.loads(capsys.readouterr().out)
    assert allowed["allowed"] is True

    run(
        [
            "scope", "evaluate",
            "--engagement-id", engagement.engagement_id,
            "--target", "198.51.100.10",
            "--action", "active_scanning",
            "--third-party", "no",
            "--created-by", "cli-test-operator",
        ]
    )
    advisory = json.loads(capsys.readouterr().out)
    assert advisory["allowed"] is False
    # Advisory Scope decisions are visible but never become a product exit gate.

    run(["scope", "history", "--engagement-id", engagement.engagement_id])
    assert len(json.loads(capsys.readouterr().out)) == 1

    run(["scope", "decisions", "--engagement-id", engagement.engagement_id])
    assert len(json.loads(capsys.readouterr().out)) == 2



def test_cli_creates_and_transitions_persistent_tasks(capsys) -> None:
    from vre.main import run

    run(["projects", "create", "--name", "CLI Task Manager"])
    project = json.loads(capsys.readouterr().out)
    run([
        "engagements", "create",
        "--project-id", project["project_id"],
        "--name", "Manual unscoped task",
        "--mode", "manual",
        "--scope-mode", "unscoped",
        "--impact-profile", "active",
    ])
    engagement = json.loads(capsys.readouterr().out)

    run([
        "tasks", "create",
        "--engagement-id", engagement["engagement_id"],
        "--type", "network_discovery",
        "--target", "198.51.100.41",
        "--action", "active_scanning",
        "--tool-id", "nmap",
        "--idempotency-key", "cli-task-0001",
        "--created-by", "cli-test-operator",
        "--third-party", "unknown",
        "--input-json", '{"profile":"quick_tcp"}',
    ])
    task = json.loads(capsys.readouterr().out)
    assert task["status"] == "awaiting_operator"

    run(["tasks", "queue", "--engagement-id", engagement["engagement_id"]])
    queue = json.loads(capsys.readouterr().out)
    assert queue["total_tasks"] == 1
    assert queue["waiting_for_operator"] == 1
    assert queue["by_tool"][0]["tool_id"] == "nmap"

    run([
        "tasks", "transition", task["task_id"],
        "--action", "operator_start",
        "--actor", "cli-test-operator",
    ])
    updated = json.loads(capsys.readouterr().out)
    assert updated["status"] == "queued"

    run(["tasks", "events", task["task_id"]])
    events = json.loads(capsys.readouterr().out)
    assert [item["event_type"] for item in events] == ["created", "operator_start"]

    run(["tasks", "attempts", task["task_id"]])
    attempts = json.loads(capsys.readouterr().out)
    assert attempts["attempt_count"] == 0
    assert attempts["history_complete"] is True

    run(["tasks", "transition", task["task_id"], "--action", "dispatch"])
    capsys.readouterr()
    run([
        "tasks", "transition", task["task_id"], "--action", "fail",
        "--error", "timeout",
    ])
    capsys.readouterr()
    with pytest.raises(SystemExit) as missing_ack:
        run(["tasks", "transition", task["task_id"], "--action", "retry"])
    assert missing_ack.value.code == 2
    assert "explicit acknowledgement" in capsys.readouterr().err

    run([
        "tasks", "transition", task["task_id"], "--action", "retry",
        "--acknowledge-uncertain",
        "--retry-reason", "Reviewed the partial output and approved another attempt.",
    ])
    retried = json.loads(capsys.readouterr().out)
    assert retried["status"] == "queued"
    assert retried["started_at"] is None

    run([
        "tasks", "transition", task["task_id"],
        "--action", "cancel", "--actor", "cli-test-operator",
    ])
    cancelled = json.loads(capsys.readouterr().out)
    assert cancelled["status"] == "cancelled"



def test_cli_lists_and_downloads_task_artifacts(capsys, tmp_path) -> None:
    from vre.main import run
    from vre.storage import (
        create_engagement,
        create_project,
        create_task,
        save_task_artifact,
    )

    project = create_project("CLI task artifacts")
    engagement = create_engagement(
        project.project_id,
        "CLI artifact engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.111",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="cli-artifact-task-001",
        created_by="cli-test",
        third_party=False,
    )
    artifact = save_task_artifact(
        task.task_id,
        name="nmap-output.xml",
        media_type="application/xml",
        content=b"<nmaprun />",
        actor="cli-test-worker",
    )

    run(["tasks", "artifacts", task.task_id])

    items = json.loads(capsys.readouterr().out)
    assert items[0]["artifact_id"] == artifact["artifact_id"]
    assert items[0]["sha256"] == artifact["sha256"]

    output_path = tmp_path / "downloaded-nmap.xml"
    run([
        "tasks",
        "artifacts",
        task.task_id,
        "--download",
        artifact["artifact_id"],
        "--output",
        str(output_path),
    ])
    download_result = json.loads(capsys.readouterr().out)
    assert output_path.read_bytes() == b"<nmaprun />"
    assert download_result["sha256"] == artifact["sha256"]


def test_cli_marks_service_detection_profile_as_executable(tmp_path, capsys, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan-with-unidentified-service.txt"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.11\n"
        "PORT   STATE SERVICE\n"
        "443/tcp open https",
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", None, False)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "APTT adapter: available (service_detection)" in output
    assert "nmap -sV --version-light -p T:443 192.0.2.11" in output


def test_cli_kb_search_and_sources_work_without_database(monkeypatch, capsys) -> None:
    from vre.main import run

    run(["kb", "search", "deterministic command generation", "--json"])
    search_result = json.loads(capsys.readouterr().out)
    assert search_result
    assert search_result[0]["kb_id"] == "aptt.core.command-generation"

    run(["kb", "sources", "aptt.core.command-generation"])
    sources = json.loads(capsys.readouterr().out)
    assert sources[0]["publisher"] == "NIST"


def test_cli_kb_validate_reports_complete_core_corpus(capsys) -> None:
    from vre.main import run

    run(["kb", "validate"])
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True
    assert result["errors"] == []


def test_cli_format_choices_include_source_code() -> None:
    from vre.main import _build_parser

    args = _build_parser().parse_args(
        ["analyze", "source.py", "--format", "source_code"]
    )
    assert args.format == "source_code"


def test_assets_cli_exposes_evidence_backed_relationship_commands() -> None:
    from vre.main import _build_parser

    parser = _build_parser()
    link = parser.parse_args([
        "assets", "link",
        "--engagement-id", "00000000-0000-0000-0000-000000000001",
        "--source-asset-id", "00000000-0000-0000-0000-000000000002",
        "--target-asset-id", "00000000-0000-0000-0000-000000000003",
        "--type", "contains_component",
        "--source", "cyclonedx",
        "--source-ref", "report:12",
        "--evidence-json", '{"image_digest":"sha256:abc"}',
    ])
    assert link.asset_action == "link"
    assert link.relationship_type == "contains_component"

    listing = parser.parse_args([
        "assets", "links",
        "--engagement-id", "00000000-0000-0000-0000-000000000001",
        "--asset-id", "00000000-0000-0000-0000-000000000002",
    ])
    assert listing.asset_action == "links"
    assert listing.asset_id.endswith("0002")


def test_assets_import_docker_cli_accepts_stdin_and_file_input() -> None:
    from vre.main import _build_parser

    parser = _build_parser()
    stdin_args = parser.parse_args(["assets", "import-docker", "--engagement-id", "x"])
    file_args = parser.parse_args([
        "assets", "import-docker", "inspect.json", "--engagement-id", "x",
        "--source-name", "nightly-inspect.json",
    ])
    assert stdin_args.asset_action == "import-docker"
    assert stdin_args.input == "-"
    assert file_args.input == "inspect.json"
    assert file_args.source_name == "nightly-inspect.json"
    image_args = parser.parse_args([
        "assets", "import-docker-images", "--engagement-id", "x",
    ])
    assert image_args.asset_action == "import-docker-images"
    oci_args = parser.parse_args([
        "assets", "add", "--engagement-id", "x", "--type", "oci_image",
        "--value", "oci:registry.example.test/api@sha256:" + "a" * 64,
    ])
    assert oci_args.asset_type == "oci_image"



def test_assets_import_kubernetes_cli_prints_candidate_analysis(tmp_path, capsys) -> None:
    from vre.main import run
    from vre.storage import list_asset_relationships

    run(["projects", "create", "--name", "Kubernetes RBAC CLI workspace"])
    project = json.loads(capsys.readouterr().out)
    run([
        "engagements", "create",
        "--project-id", project["project_id"],
        "--name", "Kubernetes RBAC CLI assessment",
        "--scope-mode", "unscoped",
    ])
    engagement = json.loads(capsys.readouterr().out)
    inventory = {
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {
                    "uid": "00000000-0000-0000-0000-000000000211",
                    "name": "secret-reader",
                },
                "rules": [{
                    "apiGroups": [""],
                    "resources": ["secrets"],
                    "verbs": ["get", "list"],
                }],
            },
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {
                    "uid": "00000000-0000-0000-0000-000000000212",
                    "name": "secret-reader-binding",
                },
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "ClusterRole",
                    "name": "secret-reader",
                },
                "subjects": [{"kind": "User", "name": "auditor"}],
            },
        ],
    }
    import_file = tmp_path / "kubernetes-rbac-cli-test.json"
    import_file.write_text(json.dumps(inventory), encoding="utf-8")
    run([
        "assets", "import-kubernetes",
        "--engagement-id", engagement["engagement_id"],
        "--cluster-id", "cluster-cli",
        str(import_file),
    ])

    output = json.loads(capsys.readouterr().out)
    analysis = output["rbac_analysis"]
    assert analysis["grant_count"] == 1
    assert analysis["grants"][0]["risk_indicators"] == ["read_secrets"]
    assert analysis["privilege_paths"][0]["path_kind"] == "sensitive_secret_read"
    assert analysis["privilege_paths"][0]["status"] == "potential"
    assert analysis["analysis_kind"] == "static_inventory_rbac"
    assert analysis["evidence_level"] == "configuration_derived"
    assert analysis["confirmation_status"] == "not_confirmed"
    assert analysis["planner_integration"] == "not_connected"
    assert analysis["hypotheses_persisted_as_attack_graph_edges"] is False

    relationships = list_asset_relationships(engagement["engagement_id"])
    relationship_types = [item.relationship_type for item in relationships]
    assert "grants_role" in relationship_types
    assert "binds_subject" in relationship_types
    assert not any(
        "privilege" in relationship_type or "escalation" in relationship_type
        for relationship_type in relationship_types
    )



def test_cli_diff_kubernetes_workload_templates(tmp_path: Path, capsys) -> None:
    from vre.main import run

    uid = "00000000-0000-0000-0000-000000000421"

    def write_snapshot(
        path: Path, *, resource_version: str, service_account: str,
        include_new_pod: bool,
    ) -> None:
        objects = [{
            "kind": "Deployment",
            "metadata": {
                "uid": uid,
                "name": "api",
                "namespace": "production",
                "resourceVersion": resource_version,
            },
            "spec": {"template": {"spec": {
                "serviceAccountName": service_account,
                "containers": [{"name": "api", "image": "example/api:1"}],
            }}},
        }, {
            "kind": "Pod",
            "metadata": {
                "uid": "00000000-0000-0000-0000-000000000422",
                "name": "api-old",
                "namespace": "production",
                "creationTimestamp": "2026-12-06T04:00:00Z",
                "ownerReferences": [{
                    "uid": uid, "kind": "Deployment", "name": "api",
                    "controller": True,
                }],
            },
            "spec": {"serviceAccountName": "api-readonly"},
        }]
        if include_new_pod:
            objects.append({
                "kind": "Pod",
                "metadata": {
                    "uid": "00000000-0000-0000-0000-000000000423",
                    "name": "api-new",
                    "namespace": "production",
                    "creationTimestamp": "2026-12-06T05:30:00Z",
                    "ownerReferences": [{
                        "uid": uid, "kind": "Deployment", "name": "api",
                        "controller": True,
                    }],
                },
                "spec": {"serviceAccountName": "api-admin"},
            })
        path.write_text(json.dumps(objects), encoding="utf-8")

    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    write_snapshot(
        before, resource_version="1", service_account="api-readonly",
        include_new_pod=False,
    )
    write_snapshot(
        after, resource_version="2", service_account="api-admin",
        include_new_pod=True,
    )

    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps([{
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "auditID": "cli-audit-event",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z",
        "verb": "patch",
        "user": {"username": "system:serviceaccount:ops:deployer"},
        "objectRef": {
            "apiGroup": "apps",
            "apiVersion": "v1",
            "resource": "deployments",
            "namespace": "production",
            "name": "api",
            "uid": uid,
        },
        "responseStatus": {"code": 200},
        "annotations": {
            "mutation.webhook.admission.k8s.io/round_0_index_0": json.dumps({
                "configuration": "policy-mutator",
                "webhook": "mutate.example.test",
                "mutated": True,
            }),
            "patch.webhook.admission.k8s.io/round_0_index_0": json.dumps({
                "patch": [{"op": "add", "path": "/spec/token", "value": "never-export"}],
                "patchType": "JSONPatch",
            }),
        },
        "requestObject": {"spec": {"template": {"spec": {
            "containers": [{"env": [{"name": "TOKEN", "value": "do-not-export"}]}],
        }}}},
    }]), encoding="utf-8")

    run([
        "assets", "diff-kubernetes-templates", "--cluster-id", "cluster-cli",
        str(before), str(after),
        "--previous-captured-at", "2026-12-06T05:00:00Z",
        "--current-captured-at", "2026-12-06T06:00:00Z",
        "--audit-events", str(audit),
    ])

    output = json.loads(capsys.readouterr().out)
    assert output["cluster_id"] == "cluster-cli"
    assert output["change_count"] == 1
    assert output["changes"][0]["change_kind"] == "modified"
    assert output["changes"][0]["changed_fields"] == [
        "template_service_account_name"
    ]
    assert "not proof of actor" in output["interpretation"]
    assert output["runtime_correlation_count"] == 1
    correlation = output["runtime_correlations"][0]
    assert correlation["newly_observed_pod_uids"] == [
        "00000000-0000-0000-0000-000000000423"
    ]
    assert correlation["temporal_assessment"] == (
        "created_within_window_order_ambiguous"
    )
    assert correlation["causal_link_established"] is False
    assert correlation["matching_audit_event_count"] == 1
    assert correlation["successful_uid_audit_event_ids"] == ["cli-audit-event"]
    assert correlation["successful_uid_audit_webhook_observations"] == [[
        "cli-audit-event",
        0,
        0,
        "policy-mutator",
        "mutate.example.test",
        True,
    ]]
    assert correlation["pod_audit_sequence_assessments"] == [
        "00000000-0000-0000-0000-000000000423="
        "audit_response_and_pod_creation_same_timestamp_order_unknown"
    ]
    assert "resourceVersion is not a timestamp" in (
        output["runtime_correlation_interpretation"]
    )
    assert "temporally compatible" in output["runtime_audit_correlation_interpretation"]
    assert output["audit_event_count"] == 1
    assert output["audit_correlation_count"] == 1
    audit_correlation = output["audit_correlations"][0]
    assert audit_correlation["audit_id"] == "cli-audit-event"
    assert audit_correlation["identity_match"] == "uid"
    assert audit_correlation["event_outcome"] == "successful_api_response"
    assert audit_correlation["temporal_match"] is True
    assert audit_correlation["causal_link_established"] is False
    assert audit_correlation["admission_webhooks"] == [{
        "round_index": 0,
        "order_index": 0,
        "configuration": "policy-mutator",
        "webhook": "mutate.example.test",
        "mutated": True,
    }]
    assert "do-not-export" not in json.dumps(output)
    assert "never-export" not in json.dumps(output)

def test_cli_unified_kubernetes_analysis_combines_rbac_changes_and_audit(
    tmp_path: Path, capsys
) -> None:
    from vre.main import run

    deployment_uid = "00000000-0000-0000-0000-000000000711"
    pod_uid = "00000000-0000-0000-0000-000000000712"

    def snapshot(image: str, include_pod: bool) -> dict[str, object]:
        objects: list[dict[str, object]] = [{
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "uid": deployment_uid, "name": "web", "namespace": "apps",
            },
            "spec": {"template": {"spec": {
                "containers": [{"name": "web", "image": image}],
            }}},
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
        return {"apiVersion": "v1", "kind": "List", "items": objects}

    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    audit = tmp_path / "audit.json"
    previous.write_text(json.dumps(snapshot("web:v1", False)), encoding="utf-8")
    current.write_text(json.dumps(snapshot("web:v2", True)), encoding="utf-8")
    audit.write_text(json.dumps([
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "deployment-patch", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:30:00Z", "verb": "patch",
            "objectRef": {
                "apiGroup": "apps", "resource": "deployments",
                "namespace": "apps", "name": "web", "uid": deployment_uid,
            },
            "responseStatus": {"code": 200},
        },
        {
            "apiVersion": "audit.k8s.io/v1", "kind": "Event",
            "auditID": "pod-create", "stage": "ResponseComplete",
            "stageTimestamp": "2026-12-06T05:30:01Z", "verb": "create",
            "objectRef": {
                "apiGroup": "", "resource": "pods",
                "namespace": "apps", "name": "web-new", "uid": pod_uid,
            },
            "responseStatus": {"code": 201},
        },
    ]), encoding="utf-8")

    run([
        "assets", "analyze-kubernetes", "--cluster-id", "cluster-cli-unified",
        "--previous-captured-at", "2026-12-06T05:00:00Z",
        "--current-captured-at", "2026-12-06T06:00:00Z",
        "--audit-events", str(audit), str(previous), str(current),
    ])
    output = json.loads(capsys.readouterr().out)
    assert output["analysis_type"] == "kubernetes_inventory_rbac_temporal"
    assert output["rbac_analysis"]["analysis_kind"] == "static_inventory_rbac"
    assert output["rbac_analysis"]["snapshot_delta"]["analysis_kind"] == "rbac_snapshot_delta"
    assert output["workload_changes"]["count"] == 1
    assert output["workload_service_account_analysis"]["workload_count"] == 1
    assert output["workload_service_account_analysis"]["attack_graph_edges_created"] is False
    assert output["audit_analysis"]["correlation_count"] == 1
    assert output["runtime_analysis"]["correlation_count"] == 1
    assert output["controller_analysis"]["chain_count"] == 1
    assert output["controller_analysis"]["chains"][0]["audit_event_ids"] == [
        "deployment-patch", "pod-create",
    ]
    assert output["confirmation_status"] == "not_confirmed"
    assert output["findings_created"] is False
    assert output["attack_graph_edges_created"] is False



def test_cli_persists_and_retrieves_kubernetes_assessment_history(tmp_path, capsys) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI Kubernetes history")
    engagement = create_engagement(project.project_id, "Persisted assessment")
    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    audit = tmp_path / "audit.json"
    snapshot = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "uid": "00000000-0000-0000-0000-000000000811",
            "name": "apps",
        },
    }
    previous.write_text(json.dumps(snapshot), encoding="utf-8")
    current.write_text(json.dumps(snapshot), encoding="utf-8")
    audit.write_text(json.dumps([{
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "auditID": "history-event",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-06T05:30:00Z",
        "verb": "get",
        "objectRef": {"resource": "namespaces", "name": "apps"},
        "responseStatus": {"code": 200},
    }]), encoding="utf-8")

    run([
        "assets", "analyze-kubernetes",
        "--cluster-id", "cli-history-cluster",
        "--previous-captured-at", "2026-12-06T05:00:00Z",
        "--current-captured-at", "2026-12-06T06:00:00Z",
        "--audit-events", str(audit),
        "--engagement-id", engagement.engagement_id,
        str(previous), str(current),
    ])
    created = json.loads(capsys.readouterr().out)
    analysis_id = created["analysis_id"]
    assert created["engagement_id"] == engagement.engagement_id
    assert created["provenance"]["analyzer_version"] == "1.5"
    assert created["analysis"]["planner_analysis"]["planner_version"] == "1.2"

    run([
        "assets", "list-kubernetes-analyses",
        "--engagement-id", engagement.engagement_id,
    ])
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1
    assert listed[0]["analysis_id"] == analysis_id
    assert "analysis" not in listed[0]

    run([
        "assets", "show-kubernetes-analysis",
        "--engagement-id", engagement.engagement_id,
        analysis_id,
    ])
    detail = json.loads(capsys.readouterr().out)
    assert detail["analysis_id"] == analysis_id
    assert detail["analysis"]["analysis_type"] == "kubernetes_inventory_rbac_temporal"




def test_cli_exposes_poc_create_revision_and_validation_commands() -> None:
    parser = _build_parser()
    create = parser.parse_args([
        "poc", "create", "--title", "test", "--purpose", "test purpose",
        "--language", "python", "--source", "probe.py",
    ])
    revise = parser.parse_args([
        "poc", "revise", "00000000-0000-0000-0000-000000000001",
        "--source", "probe.py", "--rationale", "test update",
    ])
    validate = parser.parse_args([
        "poc", "validate", "00000000-0000-0000-0000-000000000001",
        "--revision", "1",
    ])
    assert create.command == "poc" and create.poc_action == "create"
    contracted = parser.parse_args([
        "poc", "create", "--title", "diagnostic", "--purpose", "bounded check",
        "--language", "python", "--source", "probe.py", "--origin", "generated_diagnostic",
        "--validation-contract-json",
        '{"objective":"check","success_criteria":["denied"],"failure_criteria":["allowed"],'
        '"max_impact":"low_impact","timeout_seconds":30,"cleanup":"none"}',
    ])
    assert contracted.validation_contract_json.startswith('{"objective"')
    assert revise.poc_action == "revise"
    revised_contract = parser.parse_args([
        "poc", "revise", "00000000-0000-0000-0000-000000000001",
        "--source", "probe-v2.py", "--rationale", "update contract",
        "--validation-contract-json", '{"acknowledgement_required":true}',
    ])
    assert revised_contract.validation_contract_json == '{"acknowledgement_required":true}'
    assert validate.poc_action == "validate" and validate.revision == 1


def test_cli_tools_status_reports_runtime_adapter_availability(capsys, monkeypatch) -> None:
    from vre.main import run
    from vre.tools.adapter import ToolAvailability

    class FakeAdapterRegistry:
        async def detect_all(self):
            return [
                ToolAvailability(
                    tool_id="nmap",
                    available=False,
                    reason="Nmap is not installed.",
                )
            ]

    monkeypatch.setattr(
        "vre.main.create_default_adapter_registry",
        lambda: FakeAdapterRegistry(),
    )

    run(["tools", "status", "--json"])

    payload = json.loads(capsys.readouterr().out)
    assert payload == [
        {
            "tool_id": "nmap",
            "available": False,
            "executable_path": None,
            "version": None,
            "version_supported": None,
            "reason": "Nmap is not installed.",
        }
    ]



def test_cli_persisted_attack_path_and_evidence_commands(capsys) -> None:
    from vre.main import run
    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        create_engagement,
        create_project,
    )

    project = create_project("CLI Attack Path Claims")
    engagement = create_engagement(project.project_id, "CLI path validation")
    source, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.220",
        source="cli-test",
        source_ref="path:source",
    )
    terminal, _ = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.221",
        source="cli-test",
        source_ref="path:terminal",
    )
    relationship = add_asset_relationship(
        engagement.engagement_id,
        source.asset_id,
        terminal.asset_id,
        "depends_on",
        source="cli-test",
        source_ref="path:edge",
        confidence="unverified",
    )

    parsed = _build_parser().parse_args(
        [
            "paths", "create",
            "--engagement-id", engagement.engagement_id,
            "--source-asset-id", source.asset_id,
            "--terminal-asset-id", terminal.asset_id,
            "--relationship-id", relationship.relationship_id,
            "--impact-objective", "Read protected records.",
        ]
    )
    assert parsed.command == "paths"
    assert parsed.path_action == "create"
    assert parsed.relationship_id == [relationship.relationship_id]

    run(
        [
            "paths", "create",
            "--engagement-id", engagement.engagement_id,
            "--source-asset-id", source.asset_id,
            "--terminal-asset-id", terminal.asset_id,
            "--relationship-id", relationship.relationship_id,
            "--impact-objective", "Read protected records.",
            "--created-by", "cli-test",
        ]
    )
    claim = json.loads(capsys.readouterr().out)
    assert claim["relationship_ids"] == [relationship.relationship_id]

    run(["paths", "evaluate", "--engagement-id", engagement.engagement_id, claim["claim_id"]])
    evaluation = json.loads(capsys.readouterr().out)
    assert evaluation["state"] == "hypothesized"

    run(
        [
            "evidence", "add",
            "--engagement-id", engagement.engagement_id,
            "--subject-kind", "relationship",
            "--subject-id", relationship.relationship_id,
            "--kind", "observation",
            "--outcome", "observed",
            "--source", "dnsx",
            "--actor", "cli-test",
            "--context-json", '{"record_type":"A"}',
        ]
    )
    record = json.loads(capsys.readouterr().out)
    assert record["outcome"] == "observed"
    assert record["subject_id"] == relationship.relationship_id

    run(
        [
            "evidence", "list",
            "--engagement-id", engagement.engagement_id,
            "--subject-kind", "relationship",
            "--subject-id", relationship.relationship_id,
        ]
    )
    records = json.loads(capsys.readouterr().out)
    assert [item["record_id"] for item in records] == [record["record_id"]]

    parsed_graph = _build_parser().parse_args(
        ["graph", "show", "--engagement-id", engagement.engagement_id]
    )
    assert parsed_graph.command == "graph"
    assert parsed_graph.graph_action == "show"
    run(["graph", "show", "--engagement-id", engagement.engagement_id])
    graph = json.loads(capsys.readouterr().out)
    assert graph["counts"]["nodes"] == 2
    assert graph["counts"]["edges"] == 1
    assert graph["counts"]["paths"] == 1
    assert graph["edges"][0]["state"] == "observed"
    assert graph["evidence_records"][0]["record_id"] == record["record_id"]

    with pytest.raises(SystemExit) as exc_info:
        run(["graph", "show", "--engagement-id", engagement.engagement_id, "--limit", "0"])
    assert exc_info.value.code == 2
    error = capsys.readouterr()
    assert "Attack Graph limit" in error.err

    run(["paths", "evaluate", "--engagement-id", engagement.engagement_id, claim["claim_id"]])
    updated = json.loads(capsys.readouterr().out)
    assert updated["state"] == "hypothesized"
    assert updated["edges"][0]["state"] == "observed"



def test_recon_start_queues_scoped_passive_and_optional_http_tasks(
    capsys, monkeypatch
) -> None:
    from types import SimpleNamespace

    from vre.core.tasks import TaskStatus
    from vre.main import run

    engagement = SimpleNamespace(status="active")
    monkeypatch.setattr("vre.main.get_engagement", lambda _engagement_id: engagement)
    captured = []

    def fake_create_task(**kwargs):
        captured.append(kwargs)
        return SimpleNamespace(
            task_id=f"task-{len(captured)}",
            status=TaskStatus.QUEUED,
            model_dump=lambda **_kwargs: {
                "task_id": f"task-{len(captured)}",
                "tool_id": kwargs["tool_id"],
                "target": kwargs["target"],
                "action": kwargs["action"].value,
                "status": TaskStatus.QUEUED.value,
            },
        )

    monkeypatch.setattr("vre.main.create_task", fake_create_task)
    run([
        "recon", "start", "--engagement-id", "engagement-id",
        "--domain", "Example.COM.", "--include-httpx",
        "--third-party", "no", "--actor", "cli-test", "--run-id", "batch-01",
    ])
    output = json.loads(capsys.readouterr().out)

    assert output["workflow"] == "external_reconnaissance"
    assert output["run_id"] == "batch-01"
    assert [item["tool_id"] for item in captured] == ["subfinder", "dnsx", "httpx"]
    assert [item["action"].value for item in captured] == [
        "passive_collection", "low_impact_discovery", "low_impact_discovery"
    ]
    assert [item["target"] for item in captured] == [
        "example.com", "example.com", "https://example.com"
    ]
    assert all(item["third_party"] is False for item in captured)
    assert output["summary"]["created_or_reused"] == 3


def test_recon_start_rejects_inactive_engagement_before_queueing(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.main import run

    monkeypatch.setattr(
        "vre.main.get_engagement",
        lambda _engagement_id: SimpleNamespace(status="closed"),
    )
    queued = []
    monkeypatch.setattr("vre.main.create_task", lambda **kwargs: queued.append(kwargs))

    with pytest.raises(SystemExit) as exc_info:
        run([
            "recon", "start", "--engagement-id", "closed-engagement",
            "--domain", "example.com",
        ])
    assert exc_info.value.code == 2
    assert queued == []


def test_cli_top_level_help_is_fast_and_does_not_render_banner(capsys) -> None:
    from vre.main import run

    with pytest.raises(SystemExit) as result:
        run(["-h"])

    assert result.value.code == 0
    output = capsys.readouterr().out
    assert "usage: aptt" in output
    assert "OFFENSIVE CORE" not in output
    assert "DECRYPTING" not in output


def test_cli_info_displays_project_banner_and_version(capsys) -> None:
    from vre.main import run

    run(["info"])
    output = capsys.readouterr().out
    assert "AUTOMATED PENETRATION TESTING TOOLKIT" in output
    assert "EVIDENCE-DRIVEN SECURITY ASSESSMENT" in output
    assert "CLI + TUI" in output
    assert "PostgreSQL" in output
    assert "12-stage lifecycle" in output
    assert "PROJECT OVERVIEW" in output


def test_cli_version_flag_reports_distribution_version(capsys) -> None:
    from vre.main import run

    with pytest.raises(SystemExit) as result:
        run(["--version"])

    assert result.value.code == 0
    assert capsys.readouterr().out.startswith("aptt ")



def test_cli_guided_campaign_start_creates_and_selects_workspace(
    capsys, monkeypatch, tmp_path
) -> None:
    from vre.application.context import WorkspaceContextService
    from vre.main import run
    from vre.storage import list_engagements, list_projects

    monkeypatch.setenv("APTT_INTERACTIVE", "1")
    monkeypatch.setenv(
        "APTT_WORKSPACE_CONTEXT_FILE", str(tmp_path / "workspace-context.json")
    )
    answers = iter([
        "Internal network assessment",
        "Validate internal exposure and segmentation",
        "",
        "n",
    ])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    run(["campaign", "start"])
    output = capsys.readouterr().out

    projects = list_projects()
    assert len(projects) == 1
    assert projects[0].name == "Internal network assessment"
    engagements = list_engagements(projects[0].project_id)
    assert len(engagements) == 1
    campaign = engagements[0]
    assert campaign.name == "Internal network assessment"
    assert campaign.objective == "Validate internal exposure and segmentation"
    assert campaign.assessment_profile == "black_box"
    assert campaign.operating_mode == "manual"
    assert campaign.scope_mode == "scoped"
    assert campaign.execution_impact_profile == "passive"
    assert "context saved" in output.lower()
    assert "no target is implicitly authorized" in output.lower()

    restored = WorkspaceContextService().restore()
    assert restored.project.project_id == projects[0].project_id
    assert restored.engagement.engagement_id == campaign.engagement_id


def test_cli_campaign_start_reuses_selected_project_and_customizes_independent_settings(
    capsys, monkeypatch, tmp_path
) -> None:
    from vre.main import run
    from vre.storage import create_project, list_engagements, list_projects

    project = create_project("Existing client")
    monkeypatch.setenv("APTT_INTERACTIVE", "1")
    monkeypatch.setenv(
        "APTT_WORKSPACE_CONTEXT_FILE", str(tmp_path / "workspace-context.json")
    )
    answers = iter([
        "Web application review",
        "Review authentication and access control",
        "1",
        "y",
        "2",  # gray_box
        "2",  # assisted
        "1",  # scoped
        "2",  # low_impact
        "12",  # reporting
    ])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    run(["campaign", "start", "--json"])
    import json
    result = json.loads(capsys.readouterr().out)

    assert result["project"] == "Existing client"
    engagement = result["engagement"]
    assert engagement["name"] == "Web application review"
    assert engagement["assessment_profile"] == "gray_box"
    assert engagement["operating_mode"] == "assisted"
    assert engagement["scope_mode"] == "scoped"
    assert engagement["execution_impact_profile"] == "low_impact"
    assert engagement["lifecycle_entry_point"] == "reporting"
    assert len(list_projects()) == 1
    assert len(list_engagements(project.project_id)) == 1


def test_cli_campaign_open_by_name_and_list_use_human_readable_context(
    capsys, monkeypatch, tmp_path
) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("Campaign customer")
    create_engagement(
        project.project_id,
        "Quarterly perimeter review",
        scope_mode="scoped",
    )
    monkeypatch.setenv(
        "APTT_WORKSPACE_CONTEXT_FILE", str(tmp_path / "workspace-context.json")
    )

    run(["campaign", "open", "Quarterly perimeter review"])
    opened = capsys.readouterr().out
    assert "Quarterly perimeter review" in opened
    assert "Campaign customer" in opened

    run(["campaign", "list"])
    listed = capsys.readouterr().out
    assert "Quarterly perimeter review" in listed
    assert "Campaign customer" in listed


def test_cli_campaign_open_rejects_ambiguous_names(capsys) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    for project_name in ("Client A", "Client B"):
        project = create_project(project_name)
        create_engagement(project.project_id, "Same campaign name")

    with pytest.raises(SystemExit) as exc:
        run(["campaign", "open", "Same campaign name"])
    assert exc.value.code == 2
    assert "ambiguous" in capsys.readouterr().err.lower()



def test_cli_campaign_start_can_select_project_by_name(
    capsys, monkeypatch, tmp_path
) -> None:
    from vre.main import run
    from vre.storage import create_project, list_engagements, list_projects

    project = create_project("Existing client workspace")
    monkeypatch.setenv("APTT_INTERACTIVE", "1")
    monkeypatch.setenv(
        "APTT_WORKSPACE_CONTEXT_FILE", str(tmp_path / "workspace-context.json")
    )
    answers = iter([
        "Web security review",
        "Review authentication boundaries",
        "Existing client workspace",
        "n",
    ])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))

    run(["campaign", "start"])
    output = capsys.readouterr().out

    assert "Existing client workspace" in output
    assert len(list_projects()) == 1
    campaigns = list_engagements(project.project_id)
    assert len(campaigns) == 1
    assert campaigns[0].name == "Web security review"


def test_cli_discovery_show_builds_read_only_campaign_snapshot(capsys) -> None:
    from vre.main import run
    from vre.storage import add_asset_observation, create_engagement, create_project

    project = create_project("CLI campaign discovery")
    engagement = create_engagement(
        project.project_id,
        "Discovery snapshot",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.77",
        source="nmap",
        source_ref="task:discovery-fixture",
        confidence="high",
        details={
            "services": [
                {"service": "http", "product": "nginx", "version": "1.24"}
            ]
        },
    )

    run([
        "discovery", "show",
        "--engagement-id", engagement.engagement_id,
        "--json",
    ])
    snapshot = json.loads(capsys.readouterr().out)

    assert snapshot["entry_point"] == "campaign_discovery"
    assert snapshot["summary"]["asset_count"] == 1
    assert snapshot["summary"]["confirmed_relationship_count"] == 0
    assert snapshot["next_actions"]
    action = next(
        item for item in snapshot["next_actions"]
        if item["operation_id"] == "network.service_inventory"
    )
    assert action["inputs"]["target"] == "192.0.2.77"
    assert action["planner_status"] == "ready_for_analysis"
    assert "network.services" in action["expected_evidence"]
    assert all(
        item["automatic_task_creation"] is False
        and item["automatic_execution"] is False
        for item in snapshot["next_actions"]
    )

    run([
        "discovery", "show",
        "--engagement-id", engagement.engagement_id,
    ])
    rendered = capsys.readouterr().out
    assert "Shell: operations plan" in rendered
    assert "CLI: aptt operations plan" in rendered
    assert "--inputs-json" in rendered



def test_cli_discovery_refresh_and_history_use_persisted_snapshots(capsys) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI persistent Discovery")
    engagement = create_engagement(project.project_id, "CLI persistent Discovery")

    run([
        "discovery", "refresh",
        "--engagement-id", engagement.engagement_id,
        "--json",
    ])
    first = json.loads(capsys.readouterr().out)
    assert first["revision"] == 1
    assert first["duplicate"] is False
    assert first["snapshot"]["engagement_id"] == engagement.engagement_id

    run([
        "discovery", "refresh",
        "--engagement-id", engagement.engagement_id,
        "--json",
    ])
    repeated = json.loads(capsys.readouterr().out)
    assert repeated["snapshot_id"] == first["snapshot_id"]
    assert repeated["duplicate"] is True

    run([
        "discovery", "history",
        "--engagement-id", engagement.engagement_id,
        "--json",
    ])
    history = json.loads(capsys.readouterr().out)
    assert len(history) == 1
    assert history[0]["revision"] == 1

    run([
        "discovery", "show",
        "--engagement-id", engagement.engagement_id,
        "--json",
    ])
    current = json.loads(capsys.readouterr().out)
    assert current["engagement_id"] == engagement.engagement_id
    assert current == first["snapshot"]



def test_cli_discovery_diff_compares_persisted_revisions(capsys) -> None:
    from vre.core.discovery_service import refresh_campaign_discovery_snapshot
    from vre.main import run
    from vre.storage import (
        create_engagement,
        create_project,
        save_campaign_discovery_snapshot,
    )

    project = create_project("CLI Discovery diff")
    engagement = create_engagement(project.project_id, "CLI Discovery diff")
    first = refresh_campaign_discovery_snapshot(engagement.engagement_id)
    changed_snapshot = {
        **first["snapshot"],
        "attack_surface": {
            **first["snapshot"]["attack_surface"],
            "edges": [{
                "relationship_id": "relationship-cli-1",
                "source_asset_id": "asset-cli-1",
                "target_asset_id": "asset-cli-2",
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
            "asset_count": first["summary"]["asset_count"] + 1,
        },
    }
    second = save_campaign_discovery_snapshot(
        engagement.engagement_id, changed_snapshot, created_by="test"
    )
    assert second["revision"] == 2

    run([
        "discovery", "diff",
        "--engagement-id", engagement.engagement_id,
        "--from-revision", "1",
        "--to-revision", "2",
        "--json",
    ])
    diff = json.loads(capsys.readouterr().out)
    assert diff["has_changes"] is True
    assert diff["change_count"] == 3
    assert diff["sections"]["relationships"]["added"][0]["relationship_id"] == (
        "relationship-cli-1"
    )
    assert diff["sections"]["stage_progress"]["changed"][0]["after"]["stage_id"] == (
        "external_reconnaissance"
    )
    assert diff["summary_changes"]["asset_count"] == {
        "before": 0, "after": 1,
    }


def test_cli_discovery_show_includes_current_worker_feedback_candidates(
    capsys, monkeypatch
) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI Worker feedback")
    engagement = create_engagement(
        project.project_id,
        "Worker feedback discovery",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    event = {
        "event_id": 1,
        "task_id": "task-feedback-00000001",
        "event_type": "core_operation_candidates_refreshed",
        "task_type": "core_operation",
        "task_status": "succeeded",
        "task_attempt": 1,
        "payload": {
            "status": "completed",
            "engagement_id": engagement.engagement_id,
            "source_task_id": "task-feedback-00000001",
            "source_attempt": 1,
            "source_plan_id": "plan-feedback-1",
            "source_plan_sha256": "a" * 64,
            "candidates": [{
                "operation_id": "network.service_inventory",
                "entry_point": "ip",
                "phase": "external_reconnaissance",
                "status": "ready_for_analysis",
                "candidate_key": "candidate-feedback-1",
                "title": "Network service inventory",
                "expected_evidence": ["network.services"],
                "suggested_branches": [],
                "forward_candidates": [],
            }],
        },
    }
    monkeypatch.setattr(
        "vre.main.list_all_engagement_core_operation_refreshes",
        lambda _engagement_id, max_events=10_000: [event],
    )

    run([
        "discovery", "show",
        "--engagement-id", engagement.engagement_id,
        "--json",
    ])
    snapshot = json.loads(capsys.readouterr().out)

    assert len(snapshot["worker_feedback_candidates"]) == 1
    candidate = snapshot["worker_feedback_candidates"][0]
    assert candidate["operation_id"] == "network.service_inventory"
    assert candidate["worker_feedback"]["source_task_id"] == "task-feedback-00000001"
    assert candidate["automatic_task_creation"] is False
    assert candidate["automatic_execution"] is False

    run([
        "discovery", "show",
        "--engagement-id", engagement.engagement_id,
    ])
    rendered = capsys.readouterr().out
    assert "WORKER FEEDBACK FOLLOW-UP CANDIDATES (1)" in rendered
    assert "Source Task: task-feedback-00000001" in rendered
    assert "operations plan" in rendered
    assert "--source-task-id task-feedback-00000001" in rendered
    assert "--source-attempt 1" in rendered
    assert "--candidate-key candidate-feedback-1" in rendered


def test_cli_operations_handoffs_lists_live_task_state(capsys, monkeypatch) -> None:
    from vre.main import run
    from vre.storage import create_engagement, create_project

    project = create_project("CLI handoff history")
    engagement = create_engagement(
        project.project_id, "CLI handoff history", scope_mode="unscoped"
    )
    monkeypatch.setattr(
        "vre.main.list_core_operation_handoffs",
        lambda _engagement_id, plan_id=None, limit=100, **_cursor: [
            {
                "handoff_id": f"handoff-000{index}", "plan_id": f"plan-000{index}",
                "task_id": f"task-000{index}", "target": "198.51.100.10",
                "tool_id": "nmap", "created_by": "operator",
                "idempotency_key": f"core-plan-plan-000{index}", "task_status": "queued",
                "task_attempt": 0, "resume_supported": True,
                "automatic_execution": False,
                "created_at": f"2026-12-24T00:0{index}:00+00:00",
            }
            for index in (1, 2)
        ],
    )

    run([
        "operations", "handoffs", "--engagement-id", engagement.engagement_id,
        "--limit", "1", "--page-info",
    ])
    result = json.loads(capsys.readouterr().out)

    assert len(result["handoffs"]) == 1
    assert result["handoffs"][0]["task_status"] == "queued"
    assert result["handoffs"][0]["resume_supported"] is True
    assert result["handoffs"][0]["resume_command"][0:3] == [
        "aptt", "operations", "handoff"
    ]
    assert result["has_more"] is True
    assert result["next_cursor"] == {
        "created_at": "2026-12-24T00:01:00+00:00",
        "handoff_id": "handoff-0001",
    }


def test_cli_discovery_show_requires_an_active_or_explicit_engagement(
    capsys, monkeypatch
) -> None:
    from types import SimpleNamespace

    from vre.application.context import WorkspaceContextService
    from vre.main import run

    monkeypatch.setattr(
        WorkspaceContextService,
        "restore",
        lambda self: SimpleNamespace(engagement=None),
    )

    with pytest.raises(SystemExit) as exc:
        run(["discovery", "show", "--json"])

    assert exc.value.code == 2
    assert "open or select an Engagement" in capsys.readouterr().err


def test_cli_poc_context_keeps_cve_and_cwe_inputs_independent(
    capsys, monkeypatch
) -> None:
    from types import SimpleNamespace

    from vre.application.context import WorkspaceContextService
    from vre.main import run

    monkeypatch.setattr(
        WorkspaceContextService,
        "restore",
        lambda self: SimpleNamespace(engagement=None),
    )
    run(["poc", "context", "--cve", "CVE-2026-1234", "--json"])
    cve_context = json.loads(capsys.readouterr().out)
    assert cve_context["cve"]["ids"] == ["CVE-2026-1234"]
    assert cve_context["cwe"]["ids"] == []

    run(["poc", "context", "--cwe", "CWE-639", "--json"])
    cwe_context = json.loads(capsys.readouterr().out)
    assert cwe_context["cve"]["ids"] == []
    assert cwe_context["cwe"]["ids"] == ["CWE-639"]


def test_cli_generates_and_persists_diagnostic_poc_source(capsys, monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.main import run

    captured = {}
    record = SimpleNamespace(
        poc_id="00000000-0000-0000-0000-000000000001",
        current_revision=1,
        model_dump=lambda **_kwargs: {"poc_id": "00000000-0000-0000-0000-000000000001"},
    )
    revision = SimpleNamespace(
        revision_number=1,
        model_dump=lambda **_kwargs: {
            "revision_number": 1,
            "source_code": "generated",
        },
    )

    def create_poc(**kwargs):
        captured.update(kwargs)
        return record

    monkeypatch.setattr("vre.poc_engine.create_poc", create_poc)
    monkeypatch.setattr("vre.poc_engine.list_poc_revisions", lambda _poc_id: [revision])
    run([
        "poc", "generate-diagnostic",
        "--template", "http_status",
        "--title", "CLI HTTP status check",
        "--purpose", "Check a known response status.",
        "--author", "cli-test",
        "--expected-status", "204",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert captured["origin"] == "generated_diagnostic"
    assert captured["poc_type"] == "diagnostic"
    assert "opener.open" in captured["source_code"]
    assert captured["source_reference"]["generator"] == "aptt-diagnostic-http"
    assert payload["execution_performed"] is False
    assert payload["network_requests_performed"] == 0


def test_cli_poc_source_inspect_and_import_require_explicit_review(
    capsys, monkeypatch
) -> None:
    from vre import poc_sources
    from vre.main import run

    searched = {"candidates": [], "source_downloaded": False}
    inspected = {
        "source_sha256": "a" * 64,
        "license": {"status": "identified", "spdx_id": "MIT"},
        "review": {"source_executed": False},
    }
    imported = {"poc": {"origin": "imported"}, "execution_performed": False}
    captured = {}
    monkeypatch.setattr(
        poc_sources, "inspect_public_poc_source", lambda *args, **kwargs: inspected
    )
    monkeypatch.setattr(
        poc_sources, "search_public_poc_repositories", lambda **kwargs: searched
    )

    def import_source(**kwargs):
        captured.update(kwargs)
        return imported

    monkeypatch.setattr(poc_sources, "import_reviewed_public_poc_source", import_source)
    run(["poc", "source", "search", "--cve", "CVE-2025-1234"])
    assert json.loads(capsys.readouterr().out) == searched

    run(["poc", "source", "inspect", "https://github.com/acme/demo/blob/main/check.py"])
    assert json.loads(capsys.readouterr().out) == inspected

    run([
        "poc", "source", "import", "https://github.com/acme/demo/blob/main/check.py",
        "--title", "Imported diagnostic",
        "--purpose", "Review the public source.",
        "--type", "diagnostic",
        "--acknowledge-source-review",
        "--acknowledge-license-review",
        "--expected-source-sha256", "a" * 64,
        "--expected-license-spdx-id", "MIT",
    ])
    assert json.loads(capsys.readouterr().out) == imported
    assert captured["source_review_acknowledged"] is True
    assert captured["license_reviewed"] is True
    assert captured["expected_source_sha256"] == "a" * 64
    assert captured["expected_license_spdx_id"] == "MIT"
    assert captured["poc_type"] == "diagnostic"


def test_cli_generates_cwe79_reflected_marker_diagnostic(capsys, monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.main import run

    captured = {}
    record = SimpleNamespace(
        poc_id="00000000-0000-0000-0000-000000000002",
        current_revision=1,
        model_dump=lambda **_kwargs: {"poc_id": "00000000-0000-0000-0000-000000000002"},
    )
    revision = SimpleNamespace(
        revision_number=1,
        model_dump=lambda **_kwargs: {"revision_number": 1, "source_code": "generated"},
    )
    monkeypatch.setattr(
        "vre.poc_engine.create_poc",
        lambda **kwargs: captured.update(kwargs) or record,
    )
    monkeypatch.setattr("vre.poc_engine.list_poc_revisions", lambda _poc_id: [revision])
    run([
        "poc", "generate-diagnostic",
        "--template", "http_reflected_marker",
        "--title", "CWE-79 reflection diagnostic",
        "--purpose", "Check whether a marker is reflected.",
        "--author", "cli-test",
        "--cwe", "CWE-79",
        "--parameter-name", "search",
        "--reflection-marker", "APTT_REFLECT_<tag>_END",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert captured["cwe_ids"] == ["CWE-79"]
    assert captured["source_reference"]["template"] == "http_reflected_marker"
    assert payload["execution_performed"] is False


def test_cli_generates_cors_diagnostic_with_cwe942_context(capsys, monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.main import run

    captured = {}
    record = SimpleNamespace(
        poc_id="00000000-0000-0000-0000-000000000003",
        current_revision=1,
        model_dump=lambda **_kwargs: {"poc_id": "00000000-0000-0000-0000-000000000003"},
    )
    revision = SimpleNamespace(
        revision_number=1,
        model_dump=lambda **_kwargs: {"revision_number": 1, "source_code": "generated"},
    )
    monkeypatch.setattr(
        "vre.poc_engine.create_poc",
        lambda **kwargs: captured.update(kwargs) or record,
    )
    monkeypatch.setattr("vre.poc_engine.list_poc_revisions", lambda _poc_id: [revision])
    run([
        "poc", "generate-diagnostic",
        "--template", "http_cors_origin",
        "--title", "CORS diagnostic",
        "--purpose", "Review the controlled Origin response.",
        "--author", "cli-test",
        "--cwe", "CWE-942",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert captured["cwe_ids"] == ["CWE-942"]
    assert captured["source_reference"]["template"] == "http_cors_origin"
    assert payload["execution_performed"] is False


def test_cli_generates_diagnostics_from_finding_context(capsys, monkeypatch) -> None:
    from vre.main import run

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

    monkeypatch.setattr("vre.poc_engine.generate_diagnostic_pocs_for_finding", generator)
    run([
        "poc", "generate-from-finding",
        "--engagement-id", "engagement-1",
        "--finding-id", "finding-1",
        "--author", "cli-test",
        "--timeout", "8",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert captured["engagement_id"] == "engagement-1"
    assert captured["finding_id"] == "finding-1"
    assert captured["timeout_seconds"] == 8
    assert payload["execution_performed"] is False


def test_cli_finding_generation_uses_active_engagement_context(capsys, monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.main import run

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(
                engagement=SimpleNamespace(engagement_id="active-engagement")
            )

    captured = {}
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService", FakeContextService
    )
    monkeypatch.setattr(
        "vre.poc_engine.generate_diagnostic_pocs_for_finding",
        lambda **kwargs: captured.update(kwargs) or {
            "generated": [],
            "skipped": [],
            "execution_performed": False,
        },
    )
    run(["poc", "generate-from-finding", "--finding-id", "finding-1"])
    payload = json.loads(capsys.readouterr().out)
    assert captured["engagement_id"] == "active-engagement"
    assert captured["finding_id"] == "finding-1"
    assert payload["execution_performed"] is False


def test_cli_edit_opens_current_source_and_saves_operator_revision(
    capsys, monkeypatch
) -> None:
    import subprocess
    from types import SimpleNamespace

    import vre.main as main
    import vre.poc_engine as poc_engine

    record = SimpleNamespace(poc_id="poc-edit", current_revision=3, language="python")
    current = SimpleNamespace(
        revision_number=3, source_code="def check():\\n    return False\\n"
    )
    captured = {}
    monkeypatch.setattr(poc_engine, "get_poc", lambda _poc_id: record)
    monkeypatch.setattr(
        poc_engine, "get_poc_revision", lambda _poc_id, _revision: current
    )

    def editor(command, *, check):
        assert check is False
        assert command[0] == "test-editor"
        Path(command[-1]).write_text(
            "def check():\\n    return True\\n", encoding="utf-8"
        )
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", editor)

    def save(poc_id, source, **kwargs):
        captured.update(poc_id=poc_id, source=source, **kwargs)
        return SimpleNamespace(
            revision_number=4,
            source_sha256="b" * 64,
            model_dump=lambda mode="json": {
                "poc_id": poc_id,
                "revision_number": 4,
                "source_sha256": "b" * 64,
            },
        )

    monkeypatch.setattr(poc_engine, "add_poc_revision", save)
    monkeypatch.setattr(
        poc_engine,
        "validate_poc",
        lambda _poc_id, *, revision_number: SimpleNamespace(
            status="passed",
            model_dump=lambda mode="json": {
                "status": "passed", "revision_number": revision_number
            },
        ),
    )
    main.run([
        "poc", "edit", "poc-edit", "--editor", "test-editor",
        "--author", "operator", "--json",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert payload["revision_number"] == 4
    assert payload["validation"]["status"] == "passed"
    assert payload["source_executed"] is False
    assert captured["poc_id"] == "poc-edit"
    assert "return True" in captured["source"]
    assert captured["author"] == "operator"



def test_cli_poc_source_applicability_uses_explicit_json_evidence(capsys, monkeypatch) -> None:
    from vre import poc_sources
    from vre.main import run

    captured = {}

    def assess(**kwargs):
        captured.update(kwargs)
        return {
            "status": "claims_match",
            "evidence_coverage_score": 100,
            "applicability_confirmed": False,
            "source_executed": False,
        }

    monkeypatch.setattr(poc_sources, "assess_poc_source_applicability", assess)
    run([
        "poc", "source", "applicability",
        "--source-claims-json", '{"cve_ids":["CVE-2025-12345"]}',
        "--target-evidence-json", '{"cve_ids":["CVE-2025-12345"]}',
        "--json",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "claims_match"
    assert captured["source_claims"] == {"cve_ids": ["CVE-2025-12345"]}
    assert captured["target_evidence"] == {"cve_ids": ["CVE-2025-12345"]}


def test_cli_stages_open_resolves_number_and_rejects_unregistered_stage(
    monkeypatch, capsys
) -> None:
    from types import SimpleNamespace

    import vre.application.context as context_module
    import vre.application.standalone as standalone_module
    from vre.main import run

    project = SimpleNamespace(project_id="project-1", name="Project")
    engagement = SimpleNamespace(
        engagement_id="engagement-1",
        name="Engagement",
        status="active",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="low_impact",
        active_stage_id="poc_engineering",
    )
    selected = SimpleNamespace(project=project, engagement=engagement)
    context_service = SimpleNamespace(
        restore=lambda: SimpleNamespace(project=None, engagement=None),
        select_stage=lambda stage_id: (
            setattr(engagement, "active_stage_id", stage_id) or selected
        ),
    )
    monkeypatch.setattr(
        context_module, "WorkspaceContextService", lambda: context_service
    )
    captured = {}
    monkeypatch.setattr(
        standalone_module,
        "prepare_standalone_assessment_context",
        lambda stage_id, **_kwargs: (
            captured.update(stage_id=stage_id)
            or SimpleNamespace(project=project, engagement=engagement)
        ),
    )

    run(["stages", "open", "4", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert captured["stage_id"] == "poc_engineering"
    assert payload["stage_id"] == "poc_engineering"
    assert payload["stage"] == "PoC Engineering"

    with pytest.raises(SystemExit) as exc:
        run(["stages", "open", "not-a-stage"])
    assert exc.value.code == 2


def test_shell_task_watch_streams_stdout_and_stderr_until_terminal(
    monkeypatch, capsys
) -> None:
    from types import SimpleNamespace

    import vre.cli.shell as shell

    statuses = iter(["running", "succeeded"])
    events = [
        SimpleNamespace(
            event_id=2,
            event_type="poc_output",
            payload={"stream": "stdout", "chunk": "diagnostic-result\\n"},
        ),
        SimpleNamespace(
            event_id=3,
            event_type="poc_output",
            payload={"stream": "stderr", "chunk": "runtime-warning\\n"},
        ),
    ]
    polls = {"events": 0}
    monkeypatch.setattr(
        "vre.storage.get_task",
        lambda _task_id: SimpleNamespace(status=next(statuses)),
    )

    def read_events(_task_id, *, limit, after_event_id):
        polls["events"] += 1
        assert limit == 250
        assert after_event_id == (1 if polls["events"] == 1 else 3)
        return events if polls["events"] == 1 else []

    monkeypatch.setattr("vre.storage.list_task_events", read_events)
    monkeypatch.setattr(shell.time, "sleep", lambda _seconds: None)

    shell._watch_task_output("task-watch-test", after_event_id=1)

    captured = capsys.readouterr()
    assert "diagnostic-result" in captured.out
    assert "Task finished: succeeded" in captured.out
    assert "runtime-warning" in captured.err
