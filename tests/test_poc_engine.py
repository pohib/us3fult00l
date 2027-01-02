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


def test_poc_revision_record_accepts_source_larger_than_one_megabyte() -> None:
    source = "x" * 1_000_001
    revision = PoCRevisionRecord(
        revision_id="00000000-0000-0000-0000-000000000101",
        poc_id="00000000-0000-0000-0000-000000000102",
        revision_number=1,
        source_code=source,
        source_sha256=source_sha256(source),
        author="tester",
        created_at="2026-12-10T00:00:00Z",
    )
    assert len(revision.source_code) == 1_000_001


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
    assert any("process execution" in item.casefold() for item in static.details)


def test_static_validation_uses_multilanguage_behavior_analysis() -> None:
    result = validate_poc_source(
        _revision("import subprocess\nsubprocess.run(['id'])"),
        language="python",
        title="Process probe",
        purpose="Review process behavior",
    )
    static = next(item for item in result.checks if item.check_id == "static_indicators")
    assert static.status == "warning"
    assert static.details == [
        "line 2: Operating-system process execution (subprocess.run()"
    ]


def test_static_validation_reports_unsupported_behavior_language_without_blocking() -> None:
    result = validate_poc_source(
        _revision("custom_runtime_call()"),
        language="custom-runtime",
        title="Custom PoC",
        purpose="Runtime is operator configured",
    )
    static = next(item for item in result.checks if item.check_id == "static_indicators")
    assert static.status == "not_run"
    assert "No behavior analyzer" in static.summary
    assert result.status == "warning"


def test_unknown_language_syntax_check_is_not_run() -> None:
    result = validate_poc_source(
        _revision("print('hello')"),
        language="custom-runtime", title="Custom PoC", purpose="Syntax support is not registered",
    )
    assert result.status == "warning"
    assert next(item for item in result.checks if item.check_id == "syntax").status == "not_run"


def test_generated_diagnostic_contract_requires_success_failure_and_cleanup_without_arbitrary_caps(
):
    revision = _revision("def check(target):\n    return target")
    valid = validate_poc_source(
        revision,
        language="python",
        title="Diagnostic check",
        purpose="Check a narrow condition",
        origin="generated_diagnostic",
        source_reference={"validation_contract": {
            "objective": "Check whether the endpoint enforces object ownership.",
            "success_criteria": ["Unauthorized object is rejected."],
            "failure_criteria": ["Unauthorized object is returned."],
            "max_impact": "low_impact",
            "timeout_seconds": 30,
            "cleanup": "No persistent state is changed.",
        }},
    )
    assert valid.status == "passed"
    diagnostic_check = next(
        item for item in valid.checks if item.check_id == "diagnostic_contract"
    )
    assert diagnostic_check.status == "passed"

    incomplete = validate_poc_source(
        revision,
        language="python",
        title="Diagnostic check",
        purpose="Check a narrow condition",
        origin="generated_diagnostic",
        source_reference={"validation_contract": {
            "objective": "Check a narrow condition",
            "max_impact": "intrusive",
            "timeout_seconds": 900,
        }},
    )
    contract = next(item for item in incomplete.checks if item.check_id == "diagnostic_contract")
    assert contract.status == "warning"
    assert "success_criteria" in contract.details[0]
    assert "timeout_seconds" not in " ".join(contract.details)
    assert incomplete.status == "warning"


def test_generated_diagnostic_contract_warns_for_missing_but_not_invalid_bounds() -> None:
    result = validate_poc_source(
        _revision("def check(target):\n    return target"),
        language="python",
        title="Diagnostic check",
        purpose="Check a narrow condition",
        origin="generated_diagnostic",
        source_reference={"validation_contract": {
            "objective": "Check a narrow condition",
            "success_criteria": ["denied"],
            "failure_criteria": ["allowed"],
            "cleanup": "No state is changed",
        }},
    )
    contract = next(item for item in result.checks if item.check_id == "diagnostic_contract")
    assert contract.status == "warning"
    assert "Missing:" in contract.details[0]


def test_generated_diagnostic_contract_handles_malformed_impact_type() -> None:
    result = validate_poc_source(
        _revision("def check(target):\n    return target"),
        language="python",
        title="Diagnostic check",
        purpose="Check a narrow condition",
        origin="generated_diagnostic",
        source_reference={"validation_contract": {
            "objective": "Check a narrow condition",
            "success_criteria": ["denied"],
            "failure_criteria": ["allowed"],
            "max_impact": ["active"],
            "timeout_seconds": 30,
            "cleanup": "No state is changed",
        }},
    )
    contract = next(item for item in result.checks if item.check_id == "diagnostic_contract")
    assert contract.status == "failed"
    assert "max_impact must be a non-empty descriptive value" in contract.details[-1]


def test_generated_exploit_contract_does_not_require_generation_time_acknowledgement() -> None:
    revision = _revision("def exploit(target):\n    return target")
    result = validate_poc_source(
        revision,
        language="python",
        title="Exploit PoC",
        purpose="Demonstrate the confirmed condition",
        origin="generated_exploit",
        source_reference={"validation_contract": {
            "vulnerability_context": "CVE-2026-1234; CWE context unknown.",
            "prerequisites": ["Affected product version"],
            "expected_impact": "Read one controlled test record.",
            "risk": "Potential unauthorized data access.",
            "limitations": ["Requires authenticated test account."],
            "usage_guide": ["Use only against the approved test target."],
            "acknowledgement_required": False,
        }},
    )
    contract = next(item for item in result.checks if item.check_id == "exploit_contract")
    assert contract.status == "warning"
    assert "Execution acknowledgement is collected" in contract.summary
    assert "No generation-time acknowledgement is required" in contract.details[0]


def test_generated_exploit_contract_passes_when_usage_and_acknowledgement_are_complete() -> None:
    result = validate_poc_source(
        _revision("def exploit(target):\n    return target"),
        language="python",
        title="Exploit PoC",
        purpose="Demonstrate the confirmed condition",
        origin="generated_exploit",
        source_reference={"validation_contract": {
            "vulnerability_context": "CWE-639; no CVE assigned.",
            "prerequisites": ["Test identity", "Known object identifier"],
            "expected_impact": "Read one controlled test record.",
            "risk": "Potential unauthorized data access.",
            "limitations": ["Requires authenticated test account."],
            "usage_guide": ["Select the approved target.", "Review expected output."],
            "acknowledgement_required": True,
        }},
    )
    exploit_check = next(
        item for item in result.checks if item.check_id == "exploit_contract"
    )
    assert exploit_check.status == "passed"


def test_poc_context_assesses_nvd_cpe_against_linked_sbom_components(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.core.models import ComponentFingerprint, Finding, VulnerabilityCandidate
    from vre.poc_engine import resolve_poc_context

    engagement_id = "00000000-0000-0000-0000-000000000019"
    finding_id = "e" * 24
    record = SimpleNamespace(
        finding_id=finding_id,
        finding=Finding(
            source="nuclei",
            title="Component CVE candidate",
            cve_ids=["CVE-2026-12345"],
        ),
        last_report_id=29,
        occurrence_count=1,
    )
    target_cpe = "cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*"
    report = SimpleNamespace(
        report_id=29,
        source_name="sbom-and-findings.json",
        source_sha256="d" * 64,
        origin_task_id=None,
        origin_task_attempt=None,
        vulnerabilities=[VulnerabilityCandidate(
            cve_id="CVE-2026-12345",
            nvd_configurations=[{
                "nodes": [{
                    "operator": "OR",
                    "cpeMatch": [{
                        "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                        "versionStartIncluding": "1.0",
                        "versionEndExcluding": "2.0",
                        "vulnerable": True,
                    }],
                }],
            }],
        )],
        components=[ComponentFingerprint(
            name="product",
            version="1.5",
            cpe=[target_cpe],
            source_format="cyclonedx",
        )],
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
    monkeypatch.setattr("vre.poc_engine.list_assets", lambda _engagement_id: [])
    monkeypatch.setattr("vre.poc_engine.list_asset_relationships", lambda _engagement_id: [])
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_cwe_hypotheses",
        lambda _engagement_id, _finding_id: [],
    )

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )
    candidate = context["cve"]["candidates"][0]
    assessment = candidate["component_applicability"][0]
    assert assessment["status"] == "candidate_match"
    assert assessment["assessment_scope"] == "component_vulnerable_cpe_criterion_only"
    assert assessment["host_applicability"] == "unknown"
    assert assessment["host_applicability_reason"] == (
        "component_to_host_relationship_not_available"
    )
    assert assessment["component"]["name"] == "product"
    assert assessment["matched_vulnerable_criteria"][0]["target_cpe"] == target_cpe


def test_poc_context_keeps_nvd_cpe_applicability_unknown_without_positive_match(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    from vre.core.models import ComponentFingerprint, Finding, VulnerabilityCandidate
    from vre.poc_engine import resolve_poc_context

    engagement_id = "00000000-0000-0000-0000-000000000020"
    finding_id = "f" * 24
    record = SimpleNamespace(
        finding_id=finding_id,
        finding=Finding(
            source="nuclei",
            title="No positive CPE match",
            cve_ids=["CVE-2026-54321"],
        ),
        last_report_id=30,
        occurrence_count=1,
    )
    report = SimpleNamespace(
        report_id=30,
        source_name="sbom.json",
        source_sha256="e" * 64,
        origin_task_id=None,
        origin_task_attempt=None,
        vulnerabilities=[VulnerabilityCandidate(
            cve_id="CVE-2026-54321",
            nvd_configurations=[{
                "nodes": [{
                    "operator": "OR",
                    "cpeMatch": [{
                        "criteria": "cpe:2.3:a:vendor:other:*:*:*:*:*:*:*:*",
                        "vulnerable": True,
                    }],
                }],
            }],
        )],
        components=[ComponentFingerprint(
            name="product",
            version="1.5",
            cpe=["cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*"],
            source_format="cyclonedx",
        )],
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
    monkeypatch.setattr("vre.poc_engine.list_assets", lambda _engagement_id: [])
    monkeypatch.setattr("vre.poc_engine.list_asset_relationships", lambda _engagement_id: [])
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_cwe_hypotheses",
        lambda _engagement_id, _finding_id: [],
    )

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )
    assessment = context["cve"]["candidates"][0]["component_applicability"][0]
    assert assessment["status"] == "unknown"
    assert assessment["assessment_scope"] == "component_vulnerable_cpe_criterion_only"
    assert assessment["host_applicability"] == "unknown"
    assert assessment["reason"] == "no_positive_vulnerable_cpe_match"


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
                affected="unknown",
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
    assert context["finding"]["last_report_id"] is None
    assert "report:91" not in context["evidence_refs"]
    assert any("different Engagement" in item for item in context["missing_context"])


def test_poc_context_rejects_report_with_foreign_origin_task(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.core.models import Finding, VulnerabilityCandidate
    from vre.poc_engine import resolve_poc_context

    engagement_id = "00000000-0000-0000-0000-000000000013"
    finding_id = "e" * 24
    record = SimpleNamespace(
        finding_id=finding_id,
        finding=Finding(
            source="nuclei",
            title="Legacy report with foreign task",
            cve_ids=["CVE-2026-9876"],
        ),
        last_report_id=92,
        occurrence_count=1,
    )
    report = SimpleNamespace(
        report_id=92,
        engagement_id=None,
        source_name="legacy-report.json",
        source_sha256="a" * 64,
        origin_task_id="foreign-task",
        origin_task_attempt=1,
        vulnerabilities=[
            VulnerabilityCandidate(
                cve_id="CVE-2026-9876",
                affected="unknown",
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
        "vre.poc_engine.get_task",
        lambda _task_id: SimpleNamespace(engagement_id="another-engagement"),
    )
    monkeypatch.setattr(
        "vre.poc_engine.get_engagement_cwe_hypotheses",
        lambda _engagement_id, _finding_id: [],
    )

    context = resolve_poc_context(
        engagement_id=engagement_id,
        finding_id=finding_id,
    )

    assert context["cve"]["candidates"] == []
    assert context["source_report"] is None
    assert context["finding"]["last_report_id"] is None
    assert "report:92" not in context["evidence_refs"]
    assert any("different Engagement" in item for item in context["missing_context"])


def test_poc_context_rejects_malformed_operator_identifiers() -> None:
    import pytest

    from vre.poc_engine import resolve_poc_context

    with pytest.raises(ValueError, match="Invalid CVE"):
        resolve_poc_context(cve_ids=["CVE-not-valid"])
    with pytest.raises(ValueError, match="Invalid CWE"):
        resolve_poc_context(cwe_ids=["CWE-abc"])


def test_poc_generation_guidance_keeps_cve_and_cwe_tracks_independent() -> None:
    from vre.poc_engine import build_poc_generation_guidance

    guidance = build_poc_generation_guidance(
        finding=None,
        cve_ids=["CVE-2026-1234"],
        cve_candidates=[],
        cwe_ids=["CWE-639"],
        active_hypotheses=[],
        evidence_refs=[],
        unresolved_cves=["CVE-2026-1234"],
        unresolved_cwes=["CWE-639"],
    )
    assert guidance["status"] == "insufficient_context"
    assert [item["track"] for item in guidance["tracks"]] == ["cve", "cwe"]
    assert guidance["generation_capabilities"]["generic_diagnostic_templates"] is True
    assert guidance["generation_capabilities"]["vulnerability_specific_diagnostic"] is False
    assert guidance["generation_capabilities"]["exploit_generation"] is True
    assert guidance["generation_capabilities"]["exploit_scaffold_only"] is True
    required = guidance["required_evidence_review"]
    assert any("test principals" in item for item in required)
    assert any("object ownership" in item for item in required)
    assert any("exact product/version/build" in item for item in required)
    assert len(guidance["non_inferred_facts"]) == 3

def test_poc_output_stream_redactor_handles_split_credentials_and_private_keys() -> None:
    from vre.poc_engine import PocOutputStreamRedactor

    redactor = PocOutputStreamRedactor()
    output = "".join((
        redactor.feed("Authorization: Bearer split-secret-"),
        redactor.feed("value\n"),
        redactor.feed('{"token":"json-secret-value"}\n'),
        redactor.feed("-----BEGIN PRIVATE KEY-----\n"),
        redactor.feed("private-key-material\n"),
        redactor.feed("-----END PRIVATE KEY-----\n"),
        redactor.finish(),
    ))
    assert "split-secret-value" not in output
    assert "json-secret-value" not in output
    assert "private-key-material" not in output
    assert output.count("[REDACTED]") >= 2

    from vre.poc_engine import _redact_poc_output

    incomplete_key = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "partial-private-key-material"
    )
    assert "partial-private-key-material" not in _redact_poc_output(incomplete_key)
    assert "-----END PRIVATE KEY-----" in output

    long_key = PocOutputStreamRedactor()
    long_output = long_key.feed(
        "x" * (64 * 1024 + 1) + "-----BEGIN PRIVATE KEY-----\n"
    )
    long_output += long_key.feed("must-not-leak\n")
    long_output += long_key.feed("-----END PRIVATE KEY-----\n")
    assert "must-not-leak" not in long_output


def test_poc_output_stream_redactor_discards_unbounded_partial_lines() -> None:
    from vre.poc_engine import PocOutputStreamRedactor

    redactor = PocOutputStreamRedactor()
    output = redactor.feed("x" * (64 * 1024 + 1))
    output += redactor.feed("sensitive-tail\n")
    output += redactor.finish()
    assert "sensitive-tail" not in output
    assert "long output line omitted" in output


def test_poc_execution_output_preserves_full_stream_metadata_after_capture_truncation() -> None:
    from vre.poc_engine import _poc_execution_process_payload

    payload = _poc_execution_process_payload({
        "stdout": "x" * 128,
        "stderr": "y" * 64,
        "stdout_sha256": "a" * 64,
        "stderr_sha256": "b" * 64,
        "stdout_bytes": 1_000_000,
        "stderr_bytes": 500_000,
        "stdout_truncated": True,
        "stderr_truncated": True,
        "output_limit_bytes_per_stream": 4096,
        "output_callback_errors": ["stdout: database unavailable"],
    })["process"]
    assert payload["stdout_sha256"] == "a" * 64
    assert payload["stderr_sha256"] == "b" * 64
    assert payload["stdout_bytes"] == 1_000_000
    assert payload["stderr_bytes"] == 500_000
    assert payload["stdout_truncated"] is True
    assert payload["stderr_truncated"] is True
    assert payload["output_limit_bytes_per_stream"] == 4096
    assert payload["output_callback_errors"] == ["stdout: database unavailable"]


def test_poc_execution_output_redacts_common_credentials() -> None:
    from vre.poc_engine import _redact_poc_output

    output = (
        "Authorization: Bearer bearer-secret-value\n"
        "password=plain-secret-value\n"
        "Set-Cookie: session=session-secret-value; Path=/"
    )
    redacted = _redact_poc_output(output)
    assert "bearer-secret-value" not in redacted
    assert "plain-secret-value" not in redacted
    assert "session-secret-value" not in redacted
    assert redacted.count("[REDACTED]") == 3

    import hashlib

    from vre.poc_engine import _poc_execution_process_payload

    payload = _poc_execution_process_payload({
        "performed": True,
        "runtime_argv": ["python"],
        "arguments": [],
        "exit_code": 0,
        "stdout": output,
        "stderr": output,
    })["process"]
    assert "bearer-secret-value" not in payload["stdout"]
    assert "plain-secret-value" not in payload["stderr"]
    assert payload["stdout_redacted"] is True
    assert payload["stderr_redacted"] is True
    assert payload["stdout_sha256"] == hashlib.sha256(output.encode()).hexdigest()
    assert payload["stdout_bytes"] == len(output.encode())



def test_generate_vulnerability_templates_creates_one_editable_revision_per_identifier(
    monkeypatch,
) -> None:
    from types import SimpleNamespace

    from vre import poc_engine

    monkeypatch.setattr(poc_engine, "resolve_poc_context", lambda **_kwargs: {
        "finding": {"title": "Mixed weakness", "source": "scanner"},
        "cve": {"ids": ["CVE-2025-12345"], "candidates": [{
            "cve_id": "CVE-2025-12345", "description": "Example vulnerability",
            "severity": "high", "poc_references": [{"url": "https://example.test/poc"}],
            "component_applicability": [{
                "status": "candidate_match",
                "assessment_scope": "component_vulnerable_cpe_criterion_only",
                "host_applicability": "unknown",
                "component": {"name": "Example Server", "version": "1.5"},
                "reason": "nvd_vulnerable_cpe_criterion_matched",
                "matched_vulnerable_criteria": [],
                "indeterminate_vulnerable_criteria": [],
            }],
        }]},
        "cwe": {"ids": ["CWE-79", "CWE-99999"]},
        "evidence_refs": ["report:1"], "missing_context": [],
        "generation_guidance": {"status": "context_available_review_required"},
    })
    created = []
    def create(**kwargs):
        created.append(kwargs)
        identifier = f"poc-{len(created)}"
        return SimpleNamespace(
            poc_id=identifier, current_revision=1,
            model_dump=lambda **_options: {"poc_id": identifier},
        )
    monkeypatch.setattr(poc_engine, "create_poc", create)
    monkeypatch.setattr(poc_engine, "list_poc_revisions", lambda identifier: [
        SimpleNamespace(
            revision_number=1,
            model_dump=lambda **_options: {"poc_id": identifier, "revision_number": 1},
        )
    ])
    monkeypatch.setattr(
        poc_engine, "validate_poc",
        lambda identifier, **_kwargs: SimpleNamespace(
            model_dump=lambda **_options: {"poc_id": identifier, "status": "passed"},
        ),
    )
    result = poc_engine.generate_vulnerability_poc_templates_for_finding(
        engagement_id="engagement-1", finding_id="finding-1", author="operator",
    )
    assert result["generated_count"] == 3
    assert {item["template"] for item in result["generated"]} == {
        "cwe_79", "cwe_99999", "cve_2025_12345",
    }
    assert len(created) == 3
    assert all(item["poc_type"] == "diagnostic" for item in created)
    assert all(item["finding_id"] == "finding-1" for item in created)
    assert all(
        item["source_reference"]["finding_context"]["evidence_refs"] == ["report:1"]
        for item in created
    )
    assert result["cve_context"]["ids"] == ["CVE-2025-12345"]
    cve_revision = next(
        item for item in created
        if item["cve_ids"] == ["CVE-2025-12345"]
    )
    assert (
        cve_revision["source_reference"]["validation_contract"]["weakness_context"]["cve"]
        ["component_applicability"][0]["component"]["name"]
        == "Example Server"
    )
    assert result["cwe_context"]["ids"] == ["CWE-79", "CWE-99999"]
    assert result["execution_performed"] is False

def test_runtime_container_cve_applicability_does_not_combine_containers() -> None:
    from vre.core.models import ComponentFingerprint
    from vre.poc_engine import _runtime_container_cve_applicability
    from vre.storage import _component_asset_identity

    app = "cpe:2.3:a:vendor:product_a:1.0:*:*:*:*:*:*:*"
    platform = "cpe:2.3:o:vendor:platform_b:2.0:*:*:*:*:*:*:*"
    app_component = ComponentFingerprint(
        bom_ref="app", name="product-a", version="1.0",
        purl="pkg:generic/vendor/product-a@1.0", cpe=[app],
        source_format="cyclonedx",
    )
    platform_component = ComponentFingerprint(
        bom_ref="platform", name="platform-b", version="2.0",
        purl="pkg:generic/vendor/platform-b@2.0", cpe=[platform],
        source_format="cyclonedx",
    )
    configurations = [{"operator": "AND", "nodes": [{
        "operator": "AND", "cpeMatch": [
            {"criteria": app, "vulnerable": True},
            {"criteria": platform, "vulnerable": False},
        ],
    }]}]
    components = [
        app_component.model_dump(mode="json"),
        platform_component.model_dump(mode="json"),
    ]
    assets = {
        "container-a": {"asset_type": "container_instance", "display_name": "api-a"},
        "container-b": {"asset_type": "container_instance", "display_name": "api-b"},
        "component-a": {
            "asset_type": "software_component",
            "canonical_value": _component_asset_identity(app_component),
        },
        "component-b": {
            "asset_type": "software_component",
            "canonical_value": _component_asset_identity(platform_component),
        },
    }

    def edge(
        edge_id: str,
        container_id: str,
        component_id: str,
        ref: str,
        *,
        report: int = 29,
        digest: str = "d" * 64,
    ) -> dict[str, object]:
        return {
            "relationship_id": edge_id,
            "relationship_type": "runs_component",
            "source": "runtime_attribution",
            "source_ref": f"runtime-attribution:{edge_id}",
            "confidence": "high",
            "source_asset_id": container_id,
            "target_asset_id": component_id,
            "evidence": {
                "resolver": "sbom_docker_runtime_attribution",
                "inference": False,
                "sbom_report_id": report,
                "sbom_source_sha256": digest,
                "component": {"ref": ref},
            },
        }

    relationships = [
        edge("edge-a", "container-a", "component-a", "app"),
        edge("edge-b", "container-b", "component-b", "platform"),
    ]
    result = _runtime_container_cve_applicability(
        configurations, components, assets, relationships,
        report_id=29, sbom_source_sha256="d" * 64,
    )

    assert [item["container_asset_id"] for item in result] == ["container-a", "container-b"]
    assert all(item["status"] == "unknown" for item in result)
    assert all(item["configuration_result"] == "not_proven" for item in result)

    foreign_report = _runtime_container_cve_applicability(
        configurations, components, assets,
        [edge("foreign-edge", "container-a", "component-a", "app")],
        report_id=30, sbom_source_sha256="e" * 64,
    )
    assert foreign_report == []

    foreign_digest = _runtime_container_cve_applicability(
        configurations, components, assets,
        [edge("foreign-digest", "container-a", "component-a", "app", digest="e" * 64)],
        report_id=29, sbom_source_sha256="d" * 64,
    )
    assert foreign_digest == []

    for invalid_digest in (None, "", "d" * 63, "D" * 64, "z" * 64):
        invalid_provenance = _runtime_container_cve_applicability(
            configurations, components, assets,
            [edge(
                "invalid-digest", "container-a", "component-a", "app",
                digest=invalid_digest,
            )],
            report_id=29, sbom_source_sha256=invalid_digest,
        )
        assert invalid_provenance == []

    for invalid_report_id in (0, -1, True, "not-a-report"):
        invalid_provenance = _runtime_container_cve_applicability(
            configurations, components, assets, relationships,
            report_id=invalid_report_id, sbom_source_sha256="d" * 64,
        )
        assert invalid_provenance == []


def test_runtime_container_cve_applicability_requires_high_confidence_edges() -> None:
    from vre.poc_engine import _runtime_container_cve_applicability

    cpe = "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"
    configurations = [{"operator": "OR", "nodes": [{
        "operator": "OR", "cpeMatch": [{"criteria": cpe, "vulnerable": True}],
    }]}]
    components = [{"bom_ref": "app", "cpe": [cpe]}]
    assets = {
        "container": {"asset_type": "container_instance", "display_name": "api"},
        "component": {"asset_type": "software_component", "display_name": "app"},
    }
    relationship = {
        "relationship_id": "edge", "relationship_type": "runs_component",
        "source": "runtime_attribution", "confidence": "medium",
        "source_asset_id": "container", "target_asset_id": "component",
        "evidence": {"inference": False, "component": {"ref": "app"}},
    }

    assert _runtime_container_cve_applicability(
        configurations, components, assets, [relationship],
        report_id=29, sbom_source_sha256="d" * 64,
    ) == []



def test_runtime_container_cve_applicability_preserves_satisfied_tree_and_provenance() -> None:
    from vre.core.models import ComponentFingerprint
    from vre.poc_engine import _runtime_container_cve_applicability
    from vre.storage import _component_asset_identity

    vulnerable = "cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*"
    environment = "cpe:2.3:o:vendor:linux:6.1:*:*:*:*:*:*:*"
    app = ComponentFingerprint(
        bom_ref="app-ref", name="product", version="1.5",
        purl="pkg:generic/vendor/product@1.5", cpe=[vulnerable],
        source_format="cyclonedx",
    )
    os_component = ComponentFingerprint(
        bom_ref="os-ref", name="linux", version="6.1",
        purl="pkg:generic/vendor/linux@6.1", cpe=[environment],
        source_format="cyclonedx",
    )
    assets = {
        "container": {"asset_type": "container_instance", "display_name": "api"},
        "app": {"asset_type": "software_component",
                "canonical_value": _component_asset_identity(app)},
        "os": {"asset_type": "software_component",
               "canonical_value": _component_asset_identity(os_component)},
    }

    def edge(edge_id: str, target: str, ref: str) -> dict[str, object]:
        return {
            "relationship_id": edge_id,
            "relationship_type": "runs_component",
            "source": "runtime_attribution",
            "source_ref": f"runtime-attribution:{edge_id}",
            "confidence": "high",
            "source_asset_id": "container",
            "target_asset_id": target,
            "evidence": {
                "resolver": "sbom_docker_runtime_attribution",
                "inference": False,
                "sbom_report_id": 29,
                "sbom_source_sha256": "d" * 64,
                "component": {"ref": ref},
            },
        }

    result = _runtime_container_cve_applicability(
        [{"operator": "AND", "nodes": [{
            "operator": "AND",
            "cpeMatch": [
                {"criteria": vulnerable, "vulnerable": True},
                {"criteria": environment, "vulnerable": False},
            ],
        }]}],
        [app.model_dump(mode="json"), os_component.model_dump(mode="json")],
        assets,
        [edge("app-edge", "app", "app-ref"), edge("os-edge", "os", "os-ref")],
        report_id=29, sbom_source_sha256="d" * 64,
    )

    assert len(result) == 1
    assert result[0]["status"] == "candidate_match"
    assert result[0]["configuration_result"] == "satisfied"
    assert result[0]["component_refs"] == ["app-ref", "os-ref"]
    assert result[0]["runtime_relationship_ids"] == ["app-edge", "os-edge"]
    assert result[0]["host_applicability"] == "unknown"
