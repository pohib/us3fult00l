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
    assert restored.report_id == report_id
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


def test_recommendation_status_persists_across_connections(tmp_path, monkeypatch) -> None:
    from vre.storage import (
        get_recommendation_statuses,
        update_recommendation_status,
    )

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'vre.db'}")
    recommendation_id = "stable-test-id"

    assert get_recommendation_statuses([recommendation_id]) == {}
    update_recommendation_status(recommendation_id, "executed")
    assert get_recommendation_statuses([recommendation_id]) == {
        recommendation_id: "executed"
    }
    update_recommendation_status(recommendation_id, "completed")
    assert get_recommendation_statuses([recommendation_id]) == {
        recommendation_id: "completed"
    }


def test_recommendation_status_rejects_unknown_values(tmp_path, monkeypatch) -> None:
    import pytest

    from vre.storage import update_recommendation_status

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'vre.db'}")
    with pytest.raises(ValueError):
        update_recommendation_status("stable-test-id", "invalid")
