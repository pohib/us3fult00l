from datetime import UTC, datetime

import pytest

from vre.config import settings
from vre.core.models import FollowUpRecommendation, ResearchReport
from vre.storage import (
    create_engagement,
    create_project,
    get_engagement,
    get_engagement_recommendations,
    get_project,
    get_report,
    get_recommendation_statuses,
    list_engagements,
    list_reports,
    recommendation_exists,
    save_report,
    set_engagement_status,
    set_project_status,
    update_recommendation_status,
)


def test_storage_rejects_sqlite_runtime_urls(monkeypatch) -> None:
    monkeypatch.setattr(settings, "database_url", "sqlite:///./data/aptt.db")
    from vre.storage import _connect

    with pytest.raises(ValueError, match="requires PostgreSQL"):
        with _connect():
            pass


def test_report_history_round_trip() -> None:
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


def test_recommendation_status_persists_across_transactions() -> None:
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


def test_recommendation_status_rejects_unknown_values() -> None:
    with pytest.raises(ValueError):
        update_recommendation_status("stable-test-id", "invalid")


def test_projects_engagements_and_recommendations_are_isolated() -> None:
    project = create_project("Acme assessment", "Production environment")
    first = create_engagement(
        project.project_id,
        "External assessment",
        assessment_profile="black_box",
        operating_mode="assisted",
        scope={"include": ["example.test"], "exclude": ["admin.example.test"]},
    )
    second = create_engagement(project.project_id, "Retest")
    recommendation = FollowUpRecommendation(
        recommendation_id="same-recommendation-id",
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

    update_recommendation_status(
        recommendation.recommendation_id, "executed", first.engagement_id
    )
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
    assert first_records[0].occurrence_count == 2
    assert first_records[0].last_report_id == third_report_id
    assert first_records[0].recommendation.status == "executed"
    assert len(second_records) == 1
    assert second_records[0].occurrence_count == 1
    assert get_engagement(first.engagement_id) == first
    assert get_project(project.project_id) == project
    assert {item.engagement_id for item in list_engagements(project.project_id)} == {
        first.engagement_id,
        second.engagement_id,
    }
    assert get_recommendation_statuses(
        [recommendation.recommendation_id], first.engagement_id
    ) == {recommendation.recommendation_id: "executed"}
    assert get_recommendation_statuses(
        [recommendation.recommendation_id], second.engagement_id
    ) == {recommendation.recommendation_id: "suggested"}
    assert recommendation_exists(recommendation.recommendation_id, first.engagement_id)
    assert recommendation_exists(recommendation.recommendation_id, second.engagement_id)
    assert not recommendation_exists(recommendation.recommendation_id)


def test_closed_engagements_and_archived_projects_are_read_only() -> None:
    project = create_project("Archive lifecycle")
    engagement = create_engagement(project.project_id, "Active campaign")
    report = ResearchReport(
        parser="nmap", engagement_id=engagement.engagement_id, services=[]
    )
    first_report_id = save_report(report)
    assert list_reports(engagement_id=engagement.engagement_id)[0]["id"] == first_report_id

    with pytest.raises(ValueError, match="Close or archive"):
        set_project_status(project.project_id, "archived")

    set_engagement_status(engagement.engagement_id, "closed")
    with pytest.raises(ValueError, match="non-active"):
        save_report(report)

    set_project_status(project.project_id, "archived")
    with pytest.raises(ValueError, match="cannot be reopened"):
        set_project_status(project.project_id, "active")
