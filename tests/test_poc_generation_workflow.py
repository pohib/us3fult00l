from __future__ import annotations

from types import SimpleNamespace

import vre.poc_engine as poc_engine


def _context(cwe_ids: list[str]) -> dict[str, object]:
    return {
        "finding": {"finding_id": "finding-1", "title": "HTTP finding", "host": "192.0.2.10"},
        "cve": {"ids": ["CVE-2025-1234"], "candidates": []},
        "cwe": {"ids": cwe_ids, "hypotheses": []},
        "evidence_refs": ["report:7", "scanner:artifact-1"],
        "missing_context": ["Exact product version is not known."],
        "relationship": "CVE and CWE are independent.",
        "generation_guidance": {"required_evidence": ["Confirm exact product version."]},
    }


def _patch_poc_persistence(monkeypatch, captured: list[dict[str, object]]) -> None:
    def create(**kwargs):
        captured.append(kwargs)
        poc_id = f"poc-{len(captured)}"
        return SimpleNamespace(
            poc_id=poc_id,
            current_revision=1,
            title=kwargs["title"],
            purpose=kwargs["purpose"],
            model_dump=lambda mode="json": {
                "poc_id": poc_id,
                "title": kwargs["title"],
                "purpose": kwargs["purpose"],
                "origin": kwargs["origin"],
                "poc_type": kwargs["poc_type"],
            },
        )

    monkeypatch.setattr(poc_engine, "create_poc", create)
    monkeypatch.setattr(
        poc_engine,
        "validate_poc",
        lambda poc_id, revision_number=None: SimpleNamespace(
            validation_id=f"validation-{poc_id}",
            revision_number=revision_number or 1,
            status="passed",
            model_dump=lambda mode="json": {
                "validation_id": f"validation-{poc_id}",
                "revision_number": revision_number or 1,
                "status": "passed",
                "checks": [],
            },
        ),
    )
    monkeypatch.setattr(
        poc_engine,
        "list_poc_revisions",
        lambda poc_id: [
            SimpleNamespace(
                revision_number=1,
                source_code="generated source",
                model_dump=lambda mode="json": {
                    "revision_number": 1,
                    "source_code": "generated source",
                },
            )
        ],
    )


def test_finding_generation_maps_only_declared_cwes_and_preserves_provenance(monkeypatch):
    captured: list[dict[str, object]] = []
    _patch_poc_persistence(monkeypatch, captured)
    monkeypatch.setattr(
        poc_engine, "resolve_poc_context",
        lambda **kwargs: _context([
            "CWE-79", "CWE-693", "CWE-614", "CWE-942", "CWE-89"
        ]),
    )

    result = poc_engine.generate_diagnostic_pocs_for_finding(
        engagement_id="engagement-1",
        finding_id="finding-1",
        author="operator",
        parameter_name="search",
    )

    assert [item["template"] for item in result["generated"]] == [
        "http_reflected_marker",
        "http_security_headers",
        "http_cookie_flags",
        "http_cors_origin",
    ]
    assert len(captured) == 4
    assert all(item["engagement_id"] == "engagement-1" for item in captured)
    assert all(item["finding_id"] == "finding-1" for item in captured)
    assert all(item["cve_ids"] == ["CVE-2025-1234"] for item in captured)
    assert all("CWE-89" not in item["cwe_ids"] for item in captured)
    assert captured[0]["source_reference"]["finding_context"]["evidence_refs"] == [
        "report:7", "scanner:artifact-1"
    ]
    assert any("CWE-89" in item["cwe_ids"] for item in result["skipped"])
    assert result["execution_performed"] is False
    assert result["network_requests_performed"] == 0
    assert all(item["validation"]["status"] == "passed" for item in result["generated"])


def test_finding_generation_does_not_guess_reflected_parameter(monkeypatch):
    captured: list[dict[str, object]] = []
    _patch_poc_persistence(monkeypatch, captured)
    monkeypatch.setattr(
        poc_engine, "resolve_poc_context",
        lambda **kwargs: _context(["CWE-79", "CWE-693"]),
    )

    result = poc_engine.generate_diagnostic_pocs_for_finding(
        engagement_id="engagement-1",
        finding_id="finding-1",
        author="operator",
    )

    assert [item["template"] for item in result["generated"]] == [
        "http_security_headers"
    ]
    assert result["skipped"][0]["required_inputs"] == ["parameter_name"]
    assert len(captured) == 1


def test_finding_generation_reports_missing_cwe_context_without_guessing(monkeypatch):
    captured: list[dict[str, object]] = []
    _patch_poc_persistence(monkeypatch, captured)
    monkeypatch.setattr(
        poc_engine, "resolve_poc_context",
        lambda **kwargs: _context([]),
    )

    result = poc_engine.generate_diagnostic_pocs_for_finding(
        engagement_id="engagement-1",
        finding_id="finding-1",
        author="operator",
    )

    assert result["generated"] == []
    assert result["skipped"][0]["reason"].startswith("The Finding has no")
    assert captured == []


def test_finding_exploit_scaffold_is_editable_and_keeps_cve_cwe_evidence_separate(
    monkeypatch,
):
    captured: list[dict[str, object]] = []
    _patch_poc_persistence(monkeypatch, captured)
    monkeypatch.setattr(
        poc_engine,
        "resolve_poc_context",
        lambda **kwargs: _context(["CWE-639"]),
    )

    result = poc_engine.generate_exploit_poc_scaffold_for_finding(
        engagement_id="engagement-1",
        finding_id="finding-1",
        author="operator",
    )

    assert result["poc"]["poc_id"] == "poc-1"
    assert result["poc"]["origin"] == "generated_exploit"
    assert result["poc"]["poc_type"] == "exploit"
    assert result["operator_editable"] is True
    assert result["validation"]["status"] == "passed"
    assert result["execution_performed"] is False
    assert captured[0]["origin"] == "generated_exploit"
    assert captured[0]["poc_type"] == "exploit"
    assert captured[0]["cve_ids"] == ["CVE-2025-1234"]
    assert captured[0]["cwe_ids"] == ["CWE-639"]
    assert captured[0]["source_reference"]["finding_context"]["evidence_refs"] == [
        "report:7", "scanner:artifact-1"
    ]
    assert captured[0]["source_reference"]["template"] == "http_bola_read_only"
    assert "method=\"GET\"" in captured[0]["source_code"]
    assert "response.read(" not in captured[0]["source_code"]
