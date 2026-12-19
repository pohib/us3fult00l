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



def test_manual_import_persists_stdout_stderr_and_asset_finding_evidence(monkeypatch):
    from datetime import UTC, datetime

    import vre.storage

    engagement_id = str(uuid4())
    engagement = SimpleNamespace(status="active")
    finding = SimpleNamespace(last_report_id=27, finding_id=str(uuid4()))
    asset = SimpleNamespace(asset_id=str(uuid4()))
    observation = SimpleNamespace(
        source_ref="report:27",
        observation_id=str(uuid4()),
        observed_at=datetime.now(UTC),
    )
    evidence_calls = []
    monkeypatch.setattr(assessment, "get_engagement", lambda _id: engagement)
    monkeypatch.setattr(assessment, "parse_scan", lambda _request: _parsed_scan())
    monkeypatch.setattr(assessment, "generate_follow_up_recommendations", lambda *args: [])
    monkeypatch.setattr(assessment, "get_recommendation_statuses", lambda *_args: {})
    monkeypatch.setattr(assessment, "save_report", lambda _report: 27)
    monkeypatch.setattr(vre.storage, "get_engagement_findings", lambda _id: [finding])
    monkeypatch.setattr(vre.storage, "list_assets", lambda _id: [{"asset": asset}])
    monkeypatch.setattr(
        vre.storage, "list_asset_observations", lambda *_args: [observation]
    )
    monkeypatch.setattr(
        vre.storage,
        "append_evidence_record",
        lambda engagement_id, **kwargs: evidence_calls.append(
            (engagement_id, kwargs)
        ),
    )

    report_id, report = assessment.import_scan_report(
        "<nmaprun />",
        input_format="nmap_xml",
        engagement_id=engagement_id,
        stderr_text="WARNING: Host seems down",
        record_evidence=True,
        actor="manual-operator",
    )

    assert report_id == 27
    assert "Operator-supplied stderr" in report.warnings[-1]
    assert "Host seems down" in report.warnings[-1]
    assert [call[1]["subject_kind"] for call in evidence_calls] == [
        "finding", "asset",
    ]
    assert all(call[1]["source_ref"] == "report:27" for call in evidence_calls)
    assert all(call[1]["actor"] == "manual-operator" for call in evidence_calls)


def test_manual_import_requires_saved_engagement_for_evidence(monkeypatch):
    with pytest.raises(ValueError, match="Evidence recording requires"):
        assessment.import_scan_report(
            "<nmaprun />", record_evidence=True, engagement_id=None
        )



def test_manual_import_accepts_stderr_only_and_persists_diagnostic_report(monkeypatch):
    import vre.storage

    engagement_id = str(uuid4())
    saved = []
    monkeypatch.setattr(
        assessment, "get_engagement", lambda _id: SimpleNamespace(status="active")
    )
    monkeypatch.setattr(
        assessment, "parse_scan",
        lambda _request: pytest.fail("stderr-only diagnostics do not enter a scanner parser"),
    )
    monkeypatch.setattr(assessment, "generate_follow_up_recommendations", lambda *args: [])
    monkeypatch.setattr(assessment, "get_recommendation_statuses", lambda *_args: {})
    monkeypatch.setattr(assessment, "save_report", lambda report: saved.append(report) or 31)
    monkeypatch.setattr(vre.storage, "get_engagement_findings", lambda _id: [])
    monkeypatch.setattr(vre.storage, "list_assets", lambda _id: [])

    report_id, report = assessment.import_scan_report(
        "",
        source_name="manual operator stderr",
        engagement_id=engagement_id,
        stderr_text="WARNING: Host seems down; verify reachability.",
        record_evidence=True,
    )

    assert report_id == 31
    assert report.parser == "manual_stderr"
    assert report.engagement_id == engagement_id
    assert report.source_name == "manual operator stderr"
    assert "stderr-only diagnostics" in report.warnings[0]
    assert "Host seems down" in report.warnings[-1]
    assert saved == [report]


def test_manual_import_rejects_empty_stdout_and_stderr(monkeypatch):
    monkeypatch.setattr(
        assessment, "parse_scan",
        lambda _request: pytest.fail("empty input must be rejected before parsing"),
    )
    with pytest.raises(ValueError, match="stdout or stderr"):
        assessment.import_scan_report("")
