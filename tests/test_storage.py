from datetime import UTC, datetime

from vre.config import settings
from vre.core.models import ResearchReport
from vre.storage import get_report, list_reports, save_report


def test_report_history_round_trip(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'vre.db'}")
    report = ResearchReport(
        parser="nmap",
        source_name="nmap.xml",
        source_sha256="a" * 64,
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
    assert restored.source_name == "nmap.xml"
    assert restored.source_sha256 == "a" * 64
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



def test_get_report_restores_id_for_legacy_report_json(tmp_path, monkeypatch) -> None:
    import json
    import sqlite3

    database = tmp_path / "legacy.db"
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{database}")
    report_id = save_report(ResearchReport(parser="nmap", services=[]))

    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT report_json FROM reports WHERE id = ?", (report_id,)
        ).fetchone()
        payload = json.loads(row[0])
        payload.pop("report_id", None)
        connection.execute(
            "UPDATE reports SET report_json = ? WHERE id = ?",
            (json.dumps(payload), report_id),
        )

    restored = get_report(report_id)

    assert restored is not None
    assert restored.report_id == report_id



def test_projects_and_engagements_persist_with_isolated_recommendation_states(
    tmp_path, monkeypatch
) -> None:
    from vre.core.models import FollowUpRecommendation
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement,
        get_engagement_recommendations,
        get_recommendation_statuses,
        list_engagements,
        list_reports,
        recommendation_exists,
        update_recommendation_status,
    )

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'workspace.db'}")
    project = create_project("Acme assessment", "Production environment")
    first = create_engagement(
        project.project_id,
        "External assessment",
        assessment_profile="black_box",
        operating_mode="assisted",
        scope={"include": ["example.test"], "exclude": ["admin.example.test"]},
    )
    second = create_engagement(project.project_id, "Retest")
    recommendation_id = "same-recommendation-id"
    recommendation = FollowUpRecommendation(
        recommendation_id=recommendation_id,
        reason="Missing service version",
        target="192.0.2.10:443/tcp",
        objective="Identify service version",
        tool="nmap",
        command="nmap -sV -p 443 192.0.2.10",
        expected_evidence="Service version",
        next_action="Import scan output",
    )
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=first.engagement_id,
            services=[],
            recommendations=[recommendation],
        )
    )
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=second.engagement_id,
            services=[],
            recommendations=[recommendation],
        )
    )

    update_recommendation_status(recommendation_id, "executed", first.engagement_id)
    third_report_id = save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=first.engagement_id,
            services=[],
            recommendations=[recommendation, recommendation],
        )
    )
    first_records = get_engagement_recommendations(first.engagement_id)
    second_records = get_engagement_recommendations(second.engagement_id)

    assert len(first_records) == 1
    assert first_records[0].recommendation_id == recommendation_id
    assert first_records[0].occurrence_count == 2
    assert len(list_reports(engagement_id=first.engagement_id)) == 2
    assert first_records[0].last_report_id == third_report_id
    assert first_records[0].recommendation.status == "executed"
    assert len(second_records) == 1
    assert second_records[0].occurrence_count == 1

    assert get_engagement(first.engagement_id) == first
    assert {
        item.engagement_id for item in list_engagements(project.project_id)
    } == {first.engagement_id, second.engagement_id}
    assert get_recommendation_statuses([recommendation_id], first.engagement_id) == {
        recommendation_id: "executed"
    }
    assert get_recommendation_statuses([recommendation_id], second.engagement_id) == {
        recommendation_id: "suggested"
    }
    assert recommendation_exists(recommendation_id, first.engagement_id)
    assert recommendation_exists(recommendation_id, second.engagement_id)
    assert not recommendation_exists(recommendation_id)


def test_reports_are_filtered_by_engagement_and_closed_engagements_are_read_only(
    tmp_path, monkeypatch
) -> None:
    import pytest

    from vre.storage import (
        create_engagement,
        create_project,
        list_reports,
        set_engagement_status,
    )

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'isolation.db'}")
    project = create_project("Isolation test")
    first = create_engagement(project.project_id, "First")
    second = create_engagement(project.project_id, "Second")
    first_report_id = save_report(
        ResearchReport(parser="nmap", engagement_id=first.engagement_id, services=[])
    )
    save_report(
        ResearchReport(parser="nmap", engagement_id=second.engagement_id, services=[])
    )

    assert [item["id"] for item in list_reports(engagement_id=first.engagement_id)] == [
        first_report_id
    ]
    assert len(list_reports(engagement_id=second.engagement_id)) == 1

    set_engagement_status(first.engagement_id, "closed")
    with pytest.raises(ValueError, match="non-active"):
        save_report(
            ResearchReport(parser="nmap", engagement_id=first.engagement_id, services=[])
        )


def test_workspace_schema_migrates_existing_report_table(tmp_path, monkeypatch) -> None:
    import sqlite3

    database = tmp_path / "pre-workspace.db"
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{database}")
    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            CREATE TABLE reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                parser TEXT NOT NULL,
                service_count INTEGER NOT NULL,
                finding_count INTEGER NOT NULL,
                vulnerability_count INTEGER NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
    save_report(ResearchReport(parser="legacy", services=[]))
    with sqlite3.connect(database) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(reports)")}
    assert "engagement_id" in columns



def test_project_archival_requires_closed_engagements_and_is_terminal(
    tmp_path, monkeypatch
) -> None:
    import pytest

    from vre.storage import (
        create_engagement,
        create_project,
        set_engagement_status,
        set_project_status,
    )

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'archive.db'}")
    project = create_project("Archive lifecycle")
    engagement = create_engagement(project.project_id, "Active campaign")

    with pytest.raises(ValueError, match="Close or archive"):
        set_project_status(project.project_id, "archived")

    set_engagement_status(engagement.engagement_id, "closed")
    set_project_status(project.project_id, "archived")

    with pytest.raises(ValueError, match="cannot be reopened"):
        set_project_status(project.project_id, "active")
