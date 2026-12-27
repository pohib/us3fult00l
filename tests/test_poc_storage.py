from __future__ import annotations

from vre.poc_engine import (
    add_poc_revision,
    create_poc,
    get_poc,
    get_poc_revision,
    list_poc_execution_attempts,
    list_poc_execution_events,
    list_poc_revisions,
    list_poc_validations,
    record_poc_execution_result,
    start_poc_execution_attempt,
    validate_poc,
)


def test_poc_storage_keeps_immutable_revisions_and_validation_provenance() -> None:
    record = create_poc(
        title="Diagnostic source check",
        purpose="Verify a narrow response condition without changing target state.",
        origin="user_authored",
        language="python",
        source_code="def check(response):\n    return response.status_code == 200\n",
        author="test-operator",
        cve_ids=["cve-2026-1234"],
        cwe_ids=["cwe-79"],
    )
    assert record.current_revision == 1
    assert get_poc(record.poc_id) == record

    second = add_poc_revision(
        record.poc_id,
        "def check(response):\n    return response.status_code in {200, 204}\n",
        author="test-operator",
        rationale="Accept the documented no-content response.",
    )
    assert second.revision_number == 2
    assert second.parent_revision_number == 1
    assert second.source_reference["aptt_context"] == (
        get_poc_revision(record.poc_id, 1).source_reference["aptt_context"]
    )

    revisions = list_poc_revisions(record.poc_id)
    assert [item.revision_number for item in revisions] == [2, 1]
    assert revisions[0].source_sha256 != revisions[1].source_sha256

    validation = validate_poc(record.poc_id, revision_number=1)
    assert validation.revision_number == 1
    assert validation.source_sha256 == revisions[1].source_sha256
    assert list_poc_validations(record.poc_id)[0].validation_id == validation.validation_id
    assert get_poc(record.poc_id).current_revision == 2


def test_finding_linked_poc_persists_independent_cve_cwe_context() -> None:
    from vre.core.models import (
        Finding,
        PoCReference,
        ResearchReport,
        VulnerabilityCandidate,
    )
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement_cwe_hypotheses,
        get_engagement_findings,
        save_report,
    )

    project = create_project("PoC intelligence context")
    engagement = create_engagement(project.project_id, "CVE and CWE context")
    report_id = save_report(
        ResearchReport(
            parser="nuclei_jsonl",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="Object authorization weakness",
                    host="api.example.test",
                    matched_at="https://api.example.test/users/42",
                    cve_ids=["CVE-2026-1234"],
                    cwe_ids=["CWE-639"],
                    references=["https://scanner.example/finding"],
                )
            ],
            vulnerabilities=[
                VulnerabilityCandidate(
                    cve_id="CVE-2026-1234",
                    description="Test CVE applicability",
                    affected="affected",
                    public_poc=True,
                    poc_references=[
                        PoCReference(
                            source="GitHub",
                            url="https://github.com/example/research",
                            title="Public reference metadata",
                            confidence="medium",
                        )
                    ],
                )
            ],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    hypothesis = get_engagement_cwe_hypotheses(
        engagement.engagement_id, finding.finding_id
    )[0]

    record = create_poc(
        title="Finding-linked diagnostic review",
        purpose="Preserve the independent CVE and CWE basis for a reviewed PoC.",
        origin="user_authored",
        language="python",
        source_code="def check(response):\n    return response.status_code == 200\n",
        author="test-operator",
        engagement_id=engagement.engagement_id,
        finding_id=finding.finding_id,
    )
    revision = get_poc_revision(record.poc_id, 1)
    context = revision.source_reference["aptt_context"]

    assert record.cve_ids == ["CVE-2026-1234"]
    assert record.cwe_ids == ["CWE-639"]
    assert context["source_report"]["report_id"] == report_id
    assert context["cve"]["candidates"][0]["affected"] == "affected"
    assert context["cve"]["candidates"][0]["poc_references"][0]["source"] == "GitHub"
    assert context["cwe"]["hypotheses"][0]["hypothesis_id"] == hypothesis.hypothesis_id
    assert context["cwe"]["hypotheses"][0]["status"] == "proposed"
    assert context["cwe"]["hypotheses"][0]["missing_evidence"]
    assert context["relationship"].startswith("CVE and CWE context are independently sourced")



def test_typed_poc_execution_requires_acknowledgement_and_links_evidence() -> None:
    import pytest

    from vre.core.models import Finding, ResearchReport
    from vre.core.tasks import TaskAction
    from vre.storage import (
        add_asset_observation,
        append_evidence_record,
        create_engagement,
        create_project,
        get_engagement_findings,
        get_engagement_timeline,
        get_task,
        save_report,
        transition_task_record,
    )

    project = create_project("Typed PoC execution")
    engagement = create_engagement(
        project.project_id,
        "Typed PoC execution",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    save_report(
        ResearchReport(
            parser="nuclei_jsonl",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="Diagnostic response condition",
                    host="poc-target.example.test",
                    matched_at="https://poc-target.example.test/health",
                )
            ],
            vulnerabilities=[],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    poc = create_poc(
        title="Diagnostic response check",
        purpose="Verify a harmless response property in an approved test environment.",
        origin="user_authored",
        poc_type="diagnostic",
        language="python",
        source_code="def check(response):\n    return response.status_code == 200\n",
        author="poc-test",
        engagement_id=engagement.engagement_id,
        finding_id=finding.finding_id,
    )
    assert poc.poc_type == "diagnostic"
    validation = validate_poc(poc.poc_id)
    assert validation.status in {"passed", "warning"}

    with pytest.raises(ValueError, match="risk acknowledgement"):
        start_poc_execution_attempt(
            poc.poc_id,
            actor="poc-operator",
            idempotency_key="poc-exec-no-ack",
            risk_acknowledged=False,
            acknowledgement_reason="I reviewed the test.",
        )

    attempt = start_poc_execution_attempt(
        poc.poc_id,
        actor="poc-operator",
        idempotency_key="poc-exec-acknowledged",
        risk_acknowledged=True,
        acknowledgement_reason="Approved for the isolated assessment target.",
    )
    replayed_start = start_poc_execution_attempt(
        poc.poc_id,
        actor="poc-operator",
        idempotency_key="poc-exec-acknowledged",
        risk_acknowledged=True,
        acknowledgement_reason="Approved for the isolated assessment target.",
    )
    assert replayed_start.attempt_id == attempt.attempt_id
    assert attempt.status == "running"
    assert attempt.validation_id == validation.validation_id
    assert attempt.source_sha256 == validation.source_sha256
    assert attempt.task_id is not None
    operator_task = get_task(attempt.task_id)
    assert operator_task is not None
    assert operator_task.status.value == "awaiting_operator"
    assert operator_task.tool_id == "poc_operator"
    assert operator_task.input["poc_id"] == poc.poc_id
    assert operator_task.input["revision_number"] == 1
    with pytest.raises(ValueError, match="requires a linked PoC attempt"):
        transition_task_record(
            attempt.task_id, TaskAction.OPERATOR_COMPLETE, actor="poc-operator"
        )
    with pytest.raises(ValueError, match="PoC operator Task lifecycle"):
        transition_task_record(
            attempt.task_id, TaskAction.OPERATOR_START, actor="poc-operator"
        )

    asset, _observation = add_asset_observation(
        engagement.engagement_id,
        "hostname",
        "poc-target.example.test",
        created_by="poc-operator",
    )
    evidence = append_evidence_record(
        engagement.engagement_id,
        subject_kind="asset",
        subject_id=asset.asset_id,
        evidence_kind="observation",
        outcome="observed",
        source="poc_execution",
        actor="poc-operator",
        task_id=attempt.task_id,
        context={"attempt_id": attempt.attempt_id},
    )
    completed = record_poc_execution_result(
        attempt.attempt_id,
        outcome="succeeded",
        summary="The expected response property was observed.",
        actor="poc-operator",
        evidence_record_ids=[evidence.record_id],
    )
    assert completed.status == "succeeded"
    assert completed.evidence_record_ids == [evidence.record_id]
    assert get_task(attempt.task_id).status.value == "succeeded"
    timeline = get_engagement_timeline(engagement.engagement_id)
    poc_timeline = [item for item in timeline if item.event_type == "poc_execution"]
    assert [item.details["event_type"] for item in reversed(poc_timeline)] == [
        "execution_started", "execution_result_recorded"
    ]
    assert all(item.details["task_id"] == attempt.task_id for item in poc_timeline)

    unrelated_evidence = append_evidence_record(
        engagement.engagement_id,
        subject_kind="asset",
        subject_id=asset.asset_id,
        evidence_kind="observation",
        outcome="observed",
        source="operator_note",
        actor="poc-operator",
        context={"attempt_id": attempt.attempt_id},
    )
    other_attempt_evidence = append_evidence_record(
        engagement.engagement_id,
        subject_kind="asset",
        subject_id=asset.asset_id,
        evidence_kind="observation",
        outcome="observed",
        source="poc_execution",
        actor="poc-operator",
        context={"attempt_id": "00000000-0000-0000-0000-000000000000"},
    )
    second_attempt = start_poc_execution_attempt(
        poc.poc_id,
        actor="poc-operator",
        idempotency_key="poc-exec-second-attempt",
        risk_acknowledged=True,
        acknowledgement_reason="Separate operator-approved diagnostic run.",
    )
    for invalid_evidence in (unrelated_evidence, other_attempt_evidence):
        with pytest.raises(ValueError, match="Evidence must identify this attempt"):
            record_poc_execution_result(
                second_attempt.attempt_id,
                outcome="inconclusive",
                summary="Evidence provenance must be checked before linking.",
                actor="poc-operator",
                evidence_record_ids=[invalid_evidence.record_id],
            )
    attempts = list_poc_execution_attempts(poc.poc_id)
    second_attempt_record = next(
        item for item in attempts if item.attempt_id == second_attempt.attempt_id
    )
    assert second_attempt_record.status == "running"
    assert next(item for item in attempts if item.attempt_id == attempt.attempt_id) == completed
    events = list_poc_execution_events(attempt.attempt_id)
    assert [item["event_type"] for item in events] == [
        "execution_started",
        "execution_result_recorded",
    ]
    replay = record_poc_execution_result(
        attempt.attempt_id,
        outcome="succeeded",
        summary="The expected response property was observed.",
        actor="poc-operator",
        evidence_record_ids=[evidence.record_id],
    )
    assert replay == completed
    with pytest.raises(ValueError, match="already finalized"):
        record_poc_execution_result(
            attempt.attempt_id,
            outcome="failed",
            summary="Conflicting replay.",
            actor="poc-operator",
        )


def test_written_poc_can_start_operator_execution_and_generated_type_is_inferred() -> None:
    from vre.storage import create_engagement, create_project

    project = create_project("Written PoC execution")
    engagement = create_engagement(
        project.project_id, "Written PoC execution", scope_mode="unscoped"
    )
    written = create_poc(
        title="Written reproduction notes",
        purpose="Document the manual reproduction procedure.",
        origin="user_authored",
        language="text",
        source_code="1. Open the approved test page.\n2. Record the response.",
        author="poc-test",
        engagement_id=engagement.engagement_id,
    )
    assert written.poc_type == "written"
    attempt = start_poc_execution_attempt(
        written.poc_id,
        actor="poc-operator",
        idempotency_key="written-poc-execution",
        risk_acknowledged=True,
        acknowledgement_reason="Operator selected a custom runtime for this source.",
    )
    assert attempt.status == "running"
    assert attempt.poc_id == written.poc_id
    from vre.poc_engine import record_poc_execution_result

    completed = record_poc_execution_result(
        attempt.attempt_id,
        outcome="succeeded",
        summary="Standalone written PoC completed.",
        actor="poc-operator",
        process_result={
            "performed": True,
            "runtime_argv": ["custom-runtime"],
            "arguments": [],
            "exit_code": 0,
            "error": None,
            "stdout": "standalone output",
            "stderr": "",
        },
    )
    assert completed.status == "succeeded"
    assert completed.evidence_record_ids == []
    assert completed.result["process"]["stdout_excerpt"] == "standalone output"
    assert completed.result["process"]["exit_code"] == 0

    standalone = create_poc(
        title="Standalone editable PoC",
        purpose="Run an operator-authored source without creating a campaign.",
        origin="user_authored",
        language="python",
        source_code="print('standalone')",
        author="poc-test",
    )
    standalone_attempt = start_poc_execution_attempt(
        standalone.poc_id,
        actor="poc-operator",
        idempotency_key="standalone-poc-execution",
        risk_acknowledged=True,
        acknowledgement_reason="Operator selected this standalone PoC for execution.",
    )
    assert standalone_attempt.engagement_id is None
    assert standalone_attempt.task_id is None
    assert start_poc_execution_attempt(
        standalone.poc_id,
        actor="poc-operator",
        idempotency_key="standalone-poc-execution",
        risk_acknowledged=True,
        acknowledgement_reason="Operator selected this standalone PoC for execution.",
    ).attempt_id == standalone_attempt.attempt_id
    standalone_result = record_poc_execution_result(
        standalone_attempt.attempt_id,
        outcome="succeeded",
        summary="Standalone PoC process completed.",
        actor="poc-operator",
        process_result={
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": [],
            "exit_code": 0,
            "error": None,
            "stdout": "standalone execution output",
            "stderr": "",
        },
    )
    assert standalone_result.status == "succeeded"
    assert standalone_result.engagement_id is None
    assert standalone_result.task_id is None
    assert standalone_result.evidence_record_ids == []
    assert (
        standalone_result.result["process"]["stdout_excerpt"]
        == "standalone execution output"
    )
    full_stdout = "diagnostic-line\\n" * 1000
    large_attempt = start_poc_execution_attempt(
        standalone.poc_id,
        actor="poc-operator",
        idempotency_key="standalone-poc-large-output",
        risk_acknowledged=True,
        acknowledgement_reason="Operator selected full-output persistence test.",
    )
    large_result = record_poc_execution_result(
        large_attempt.attempt_id,
        outcome="succeeded",
        summary="Large standalone process output persisted.",
        actor="poc-operator",
        process_result={
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": [],
            "exit_code": 0,
            "error": None,
            "stdout": full_stdout,
            "stderr": "",
        },
    )
    assert large_result.result["process"]["stdout"] == full_stdout
    assert large_result.result["process"]["stdout_truncated"] is True
    assert len(large_result.result["process"]["stdout_excerpt"]) == 6000

    generated = create_poc(
        title="Generated diagnostic",
        purpose="Check a safe diagnostic condition.",
        origin="generated_diagnostic",
        language="python",
        source_code="def check():\n    return True\n",
        author="poc-test",
    )
    assert generated.poc_type == "diagnostic"

    bounded_diagnostic = create_poc(
        title="Intrusive-bound diagnostic contract",
        purpose="Verify the declared maximum impact is represented exactly.",
        origin="user_authored",
        poc_type="diagnostic",
        language="python",
        source_code="def check():\n    return True\n",
        author="poc-test",
        source_reference={
            "validation_contract": {
                "objective": "Check the approved condition.",
                "success_criteria": "Expected state is observed.",
                "failure_criteria": "Expected state is absent.",
                "max_impact": "intrusive",
                "timeout_seconds": 300,
                "cleanup": "Restore any temporary test state.",
            }
        },
    )
    assert validate_poc(bounded_diagnostic.poc_id).status == "passed"


def test_linked_operator_poc_task_records_failure_and_replays_idempotently() -> None:
    import pytest

    from vre.core.models import Finding, ResearchReport
    from vre.core.tasks import TaskAction
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement_findings,
        get_task,
        save_report,
        transition_task_record,
    )

    project = create_project("PoC operator failure lifecycle")
    engagement = create_engagement(
        project.project_id, "PoC operator failure lifecycle", scope_mode="unscoped"
    )
    save_report(
        ResearchReport(
            parser="nuclei_jsonl",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="Diagnostic failure path",
                    host="failure-target.example.test",
                    matched_at="https://failure-target.example.test/check",
                )
            ],
            vulnerabilities=[],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    poc = create_poc(
        title="Diagnostic failure path",
        purpose="Exercise the operator-reported failure lifecycle.",
        origin="user_authored",
        poc_type="diagnostic",
        language="python",
        source_code="def check():\n    return False\n",
        author="poc-test",
        engagement_id=engagement.engagement_id,
        finding_id=finding.finding_id,
    )
    validate_poc(poc.poc_id)
    attempt = start_poc_execution_attempt(
        poc.poc_id,
        actor="poc-operator",
        idempotency_key="poc-operator-failure",
        risk_acknowledged=True,
        acknowledgement_reason="Approved failure-path lifecycle test.",
    )
    assert attempt.task_id is not None
    with pytest.raises(ValueError, match="PoC operator Task lifecycle"):
        transition_task_record(attempt.task_id, TaskAction.CANCEL, actor="poc-operator")
    failed = record_poc_execution_result(
        attempt.attempt_id,
        outcome="failed",
        summary="The expected diagnostic condition was not observed.",
        actor="poc-operator",
        process_result={
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": [],
            "exit_code": 1,
            "error": None,
            "stdout": "expected condition absent\\nAuthorization: Bearer secret-token",
            "stderr": "",
        },
    )
    assert failed.status == "failed"
    assert len(failed.evidence_record_ids) == 1
    assert get_task(attempt.task_id).status.value == "failed"
    replay = record_poc_execution_result(
        attempt.attempt_id,
        outcome="failed",
        summary="The expected diagnostic condition was not observed.",
        actor="poc-operator",
        evidence_record_ids=failed.evidence_record_ids,
        process_result={
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": [],
            "exit_code": 1,
            "error": None,
            "stdout": "expected condition absent\\nAuthorization: Bearer secret-token",
            "stderr": "",
        },
    )
    assert replay == failed
    assert get_task(attempt.task_id).status.value == "failed"

    inconclusive_attempt = start_poc_execution_attempt(
        poc.poc_id,
        actor="poc-operator",
        idempotency_key="poc-operator-inconclusive",
        risk_acknowledged=True,
        acknowledgement_reason="Approved inconclusive-result lifecycle test.",
    )
    assert inconclusive_attempt.task_id is not None
    inconclusive = record_poc_execution_result(
        inconclusive_attempt.attempt_id,
        outcome="inconclusive",
        summary="The observation was insufficient to confirm or reject the hypothesis.",
        actor="poc-operator",
    )
    assert inconclusive.status == "inconclusive"
    assert get_task(inconclusive_attempt.task_id).status.value == "succeeded"
    replayed_inconclusive = record_poc_execution_result(
        inconclusive_attempt.attempt_id,
        outcome="inconclusive",
        summary="The observation was insufficient to confirm or reject the hypothesis.",
        actor="poc-operator",
    )
    assert replayed_inconclusive == inconclusive

    cancelled_attempt = start_poc_execution_attempt(
        poc.poc_id,
        actor="poc-operator",
        idempotency_key="poc-operator-cancel",
        risk_acknowledged=True,
        acknowledgement_reason="Approved cancellation-path lifecycle test.",
    )
    assert cancelled_attempt.task_id is not None
    cancelled = record_poc_execution_result(
        cancelled_attempt.attempt_id,
        outcome="cancelled",
        summary="The operator cancelled the manual validation.",
        actor="poc-operator",
    )
    assert cancelled.status == "cancelled"
    assert get_task(cancelled_attempt.task_id).status.value == "cancelled"


def test_poc_task_idempotency_key_is_scoped_to_engagement_attempt_key() -> None:
    import pytest

    from vre.core.models import Finding, ResearchReport
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement_findings,
        list_tasks,
        save_report,
    )

    project = create_project("PoC idempotency collision")
    engagement = create_engagement(
        project.project_id, "PoC idempotency collision", scope_mode="unscoped"
    )
    save_report(
        ResearchReport(
            parser="nuclei_jsonl",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="Shared finding",
                    host="shared-target.example.test",
                    matched_at="https://shared-target.example.test/check",
                )
            ],
            vulnerabilities=[],
        )
    )
    finding = get_engagement_findings(engagement.engagement_id)[0]
    pocs = [
        create_poc(
            title=f"PoC variant {index}",
            purpose="Exercise engagement-scoped idempotency.",
            origin="user_authored",
            poc_type="diagnostic",
            language="python",
            source_code="def check(): return True",
            author="poc-test",
            engagement_id=engagement.engagement_id,
            finding_id=finding.finding_id,
        )
        for index in (1, 2)
    ]
    for poc in pocs:
        validate_poc(poc.poc_id)

    first = start_poc_execution_attempt(
        pocs[0].poc_id,
        actor="poc-operator",
        idempotency_key="shared-engagement-key",
        risk_acknowledged=True,
        acknowledgement_reason="Approved idempotency isolation test.",
    )
    assert first.task_id is not None
    with pytest.raises(ValueError):
        start_poc_execution_attempt(
            pocs[1].poc_id,
            actor="poc-operator",
            idempotency_key="shared-engagement-key",
            risk_acknowledged=True,
            acknowledgement_reason="Conflicting PoC must not create an orphan Task.",
        )
    operator_tasks = [
        item for item in list_tasks(engagement.engagement_id)
        if item.tool_id == "poc_operator"
    ]
    assert [item.task_id for item in operator_tasks] == [first.task_id]
