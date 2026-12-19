from __future__ import annotations

from vre.poc_engine import (
    add_poc_revision,
    create_poc,
    get_poc,
    get_poc_revision,
    list_poc_revisions,
    list_poc_validations,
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
