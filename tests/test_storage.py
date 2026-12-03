from datetime import UTC, datetime

from vre.config import settings
from vre.core.models import ResearchReport
from vre.storage import get_report, list_reports, save_report


def test_report_history_round_trip(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'vre.db'}")
    report = ResearchReport(
        parser="nmap",
        services=[],
        findings=[],
        vulnerabilities=[],
        generated_at=datetime(2026, 12, 4, tzinfo=UTC),
    )

    report_id = save_report(report)

    restored = get_report(report_id)
    assert restored is not None
    assert restored.parser == "nmap"
    assert restored.generated_at == report.generated_at

    summaries = list_reports()
    assert len(summaries) == 1
    assert summaries[0]["id"] == report_id
    assert summaries[0]["parser"] == "nmap"


def test_get_report_returns_none_for_unknown_id(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'vre.db'}")

    assert get_report(999) is None


def test_list_reports_clamps_limit(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'vre.db'}")
    for _ in range(3):
        save_report(ResearchReport(parser="test", services=[]))

    assert len(list_reports(0)) == 1
    assert len(list_reports(500)) == 3
