from __future__ import annotations

from vre.core.poc import PoCRevisionRecord, source_sha256, validate_poc_source


def _revision(source: str) -> PoCRevisionRecord:
    return PoCRevisionRecord(
        revision_id="00000000-0000-0000-0000-000000000001",
        poc_id="00000000-0000-0000-0000-000000000002",
        revision_number=1,
        source_code=source,
        source_sha256=source_sha256(source),
        author="tester",
        created_at="2026-12-10T00:00:00Z",
    )


def test_python_poc_validation_parses_without_executing_source() -> None:
    result = validate_poc_source(
        _revision("raise RuntimeError('must not run')"),
        language="python", title="Diagnostic check", purpose="Check a narrow condition",
    )
    assert result.status == "passed"
    syntax = next(item for item in result.checks if item.check_id == "python_syntax")
    assert syntax.status == "passed"


def test_python_syntax_error_is_reported_as_failed() -> None:
    result = validate_poc_source(
        _revision("def broken(:\n    pass"),
        language="python", title="Broken PoC", purpose="Test syntax handling",
    )
    assert result.status == "failed"
    syntax = next(item for item in result.checks if item.check_id == "python_syntax")
    assert syntax.status == "failed"
    assert "line 1" in syntax.details[0]


def test_risky_source_patterns_are_warnings_not_execution_or_proof() -> None:
    result = validate_poc_source(
        _revision("import subprocess\nsubprocess.run(['id'])"),
        language="python", title="Process probe", purpose="Review process behavior",
    )
    assert result.status == "warning"
    static = next(item for item in result.checks if item.check_id == "static_indicators")
    assert static.status == "warning"
    assert "Process execution" in static.details


def test_unknown_language_syntax_check_is_not_run() -> None:
    result = validate_poc_source(
        _revision("print('hello')"),
        language="custom-runtime", title="Custom PoC", purpose="Syntax support is not registered",
    )
    assert result.status == "warning"
    assert next(item for item in result.checks if item.check_id == "syntax").status == "not_run"


def test_poc_context_keeps_cve_and_cwe_sources_independent(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.core.models import Finding, VulnerabilityCandidate
    from vre.poc_engine import resolve_poc_context

    engagement_id = "00000000-0000-0000-0000-000000000010"
    finding_id = "a" * 24
    finding = Finding(
        source="nuclei",
        title="Known CVE condition",
        cve_ids=["CVE-2026-1234"],
        cwe_ids=[],
        references=["https://scanner.example/finding"],
    )
    record = SimpleNamespace(
        finding_id=finding_id,
        finding=finding,
        last_report_id=17,
        occurrence_count=1,
    )
    report = SimpleNamespace(
        report_id=17,
        source_name="nuclei-report.jsonl",
        source_sha256="b" * 64,
        origin_task_id=None,
        origin_task_attempt=None,
        vulnerabilities=[
            VulnerabilityCandidate(
                cve_id="CVE-2026-1234",
                affected="affected",
                public_poc=True,
            )
        ],
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement",
        lambda _engagement_id: SimpleNamespace(status="active"),
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_findings",
        lambda _engagement_id: [record],
    )
    monkeypatch.setattr("vre.poc_engine.get_report", lambda _report_id: report)
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_cwe_hypotheses",
        lambda _engagement_id, _finding_id: [],
    )

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )

    assert context["cve"]["ids"] == ["CVE-2026-1234"]
    assert context["cve"]["candidates"][0]["affected"] == "affected"
    assert context["cwe"]["ids"] == []
    assert context["cwe"]["hypotheses"] == []
    assert context["source_report"]["report_id"] == 17
    assert context["source_code_retrieved"] is False
    assert context["source_code_executed"] is False


def test_poc_context_keeps_cwe_hypotheses_without_inventing_cves(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.core.cwe_records import CweHypothesisRecord
    from vre.core.models import Finding
    from vre.poc_engine import resolve_poc_context

    engagement_id = "00000000-0000-0000-0000-000000000011"
    finding_id = "c" * 24
    finding = Finding(
        source="source_code",
        title="Object ownership review",
        cwe_ids=["CWE-639"],
    )
    record = SimpleNamespace(
        finding_id=finding_id,
        finding=finding,
        last_report_id=23,
        occurrence_count=1,
    )
    hypothesis = CweHypothesisRecord(
        engagement_id=engagement_id,
        finding_id=finding_id,
        cwe_id="CWE-639",
        cwe_name="Authorization Bypass Through User-Controlled Key",
        mapping_source="deterministic",
        rationale="A route-bound object lookup has no locally traceable owner relation.",
        confidence="low",
        status="needs_evidence",
        evidence_refs=["report:23"],
        missing_evidence=["runtime principal/owner comparison"],
        created_by="operator",
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement",
        lambda _engagement_id: SimpleNamespace(status="active"),
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_findings",
        lambda _engagement_id: [record],
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_report",
        lambda _report_id: SimpleNamespace(
            report_id=23,
            source_name="source-review",
            source_sha256="c" * 64,
            origin_task_id=None,
            origin_task_attempt=None,
            vulnerabilities=[],
        ),
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_cwe_hypotheses",
        lambda _engagement_id, _finding_id: [hypothesis],
    )

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )

    assert context["cve"]["ids"] == []
    assert context["cve"]["candidates"] == []
    assert context["cwe"]["ids"] == ["CWE-639"]
    assert context["cwe"]["active_hypothesis_ids"] == [hypothesis.hypothesis_id]
    assert context["cwe"]["hypotheses"][0]["missing_evidence"] == [
        "runtime principal/owner comparison"
    ]


def test_poc_context_rejects_cross_engagement_report_metadata(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.core.models import Finding, VulnerabilityCandidate
    from vre.poc_engine import resolve_poc_context

    engagement_id = "00000000-0000-0000-0000-000000000012"
    finding_id = "d" * 24
    record = SimpleNamespace(
        finding_id=finding_id,
        finding=Finding(
            source="nuclei",
            title="Cross-engagement report must not leak",
            cve_ids=["CVE-2026-4321"],
        ),
        last_report_id=91,
        occurrence_count=1,
    )
    foreign_report = SimpleNamespace(
        report_id=91,
        engagement_id="00000000-0000-0000-0000-000000000099",
        source_name="foreign-report.json",
        source_sha256="f" * 64,
        origin_task_id=None,
        origin_task_attempt=None,
        vulnerabilities=[
            VulnerabilityCandidate(
                cve_id="CVE-2026-4321",
                affected="foreign engagement component",
                public_poc=True,
            )
        ],
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement",
        lambda _engagement_id: SimpleNamespace(status="active"),
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_findings",
        lambda _engagement_id: [record],
    )
    monkeypatch.setattr("vre.poc_engine.get_report", lambda _report_id: foreign_report)
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_cwe_hypotheses",
        lambda _engagement_id, _finding_id: [],
    )

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )

    assert context["cve"]["ids"] == ["CVE-2026-4321"]
    assert context["cve"]["candidates"] == []
    assert context["cve"]["unresolved_ids"] == ["CVE-2026-4321"]
    assert context["source_report"] is None
    assert "report:91" not in context["evidence_refs"]
    assert any("different Engagement" in item for item in context["missing_context"])


def test_poc_context_rejects_malformed_operator_identifiers() -> None:
    import pytest

    from vre.poc_engine import resolve_poc_context

    with pytest.raises(ValueError, match="Invalid CVE"):
        resolve_poc_context(cve_ids=["CVE-not-valid"])
    with pytest.raises(ValueError, match="Invalid CWE"):
        resolve_poc_context(cwe_ids=["CWE-abc"])
