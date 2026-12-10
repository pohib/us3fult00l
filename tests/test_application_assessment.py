from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest

from vre.application import assessment


def _parsed_scan():
    return SimpleNamespace(
        parser="nmap_xml",
        source_name="scan.xml",
        source_sha256="a" * 64,
        source_content="<nmaprun />",
        hosts=[],
        services=[],
        findings=[],
        components=[],
        sbom_document=None,
        warnings=[],
    )


def test_import_scan_report_uses_shared_parser_and_persists_engagement_provenance(
    monkeypatch,
) -> None:
    saved = []
    engagement = SimpleNamespace(status="active")
    engagement_id = str(uuid4())
    monkeypatch.setattr(assessment, "get_engagement", lambda _id: engagement)
    requests = []
    monkeypatch.setattr(
        assessment,
        "parse_scan",
        lambda request: requests.append(request) or _parsed_scan(),
    )
    monkeypatch.setattr(assessment, "generate_follow_up_recommendations", lambda *args: [])
    monkeypatch.setattr(assessment, "get_recommendation_statuses", lambda *_args: {})
    monkeypatch.setattr(assessment, "save_report", lambda report: saved.append(report) or 27)

    report_id, report = assessment.import_scan_report(
        "<nmaprun />",
        input_format="nmap_xml",
        source_name="approved-scan.xml",
        engagement_id=engagement_id,
        enrich=False,
    )

    assert report_id == 27
    assert report.engagement_id == engagement_id
    assert report.source_name == "scan.xml"
    assert requests[0].source_name == "approved-scan.xml"
    assert report.source_sha256 == "a" * 64
    assert report.source_content == "<nmaprun />"
    assert saved == [report]


def test_import_scan_report_rejects_missing_or_inactive_engagement(monkeypatch) -> None:
    monkeypatch.setattr(assessment, "get_engagement", lambda _id: None)
    with pytest.raises(ValueError, match="unknown engagement"):
        assessment.import_scan_report("data", engagement_id="missing")

    monkeypatch.setattr(
        assessment, "get_engagement", lambda _id: SimpleNamespace(status="closed")
    )
    with pytest.raises(ValueError, match="non-active engagement"):
        assessment.import_scan_report("data", engagement_id="closed")


def test_import_scan_report_enforces_input_size_before_parsing(monkeypatch) -> None:
    monkeypatch.setattr(
        assessment, "parse_scan",
        lambda _request: pytest.fail("oversized input must not reach the parser"),
    )
    oversized = "x" * (assessment.MAX_SCAN_INPUT_CHARS + 1)
    with pytest.raises(ValueError, match="input exceeds"):
        assessment.import_scan_report(oversized, engagement_id=None)


def test_import_scan_report_file_reads_bounded_utf8_input(tmp_path, monkeypatch) -> None:
    input_path = tmp_path / "scan.xml"
    input_path.write_text("<nmaprun />", encoding="utf-8")
    calls = []

    def import_text(raw_text, **kwargs):
        calls.append((raw_text, kwargs))
        return 12, SimpleNamespace()

    monkeypatch.setattr(assessment, "import_scan_report", import_text)
    report_id, _report = assessment.import_scan_report_file(
        input_path,
        input_format="nmap_xml",
        engagement_id="engagement-1",
    )

    assert report_id == 12
    assert calls == [(
        "<nmaprun />",
        {
            "input_format": "nmap_xml",
            "source_name": str(input_path),
            "engagement_id": "engagement-1",
            "enrich": False,
        },
    )]
