"""Tests for read-only evidence-linked engagement report composition."""

from types import SimpleNamespace
from uuid import uuid4

from vre.core.attack_graph import AttackGraphProjection
from vre.core.engagement_report import build_engagement_report


def test_engagement_report_keeps_path_states_and_evidence_separate() -> None:
    engagement_id = str(uuid4())
    engagement = SimpleNamespace(
        engagement_id=engagement_id,
        model_dump=lambda mode="json": {
            "engagement_id": engagement_id, "name": "Report test", "status": "active"
        },
    )
    source_id, terminal_id, relationship_id = str(uuid4()), str(uuid4()), str(uuid4())
    graph = AttackGraphProjection.model_validate({
        "engagement_id": engagement_id,
        "nodes": [],
        "edges": [{
            "relationship_id": relationship_id,
            "source_asset_id": source_id,
            "target_asset_id": terminal_id,
            "relationship_type": "resolves_to",
            "source": "dnsx", "source_ref": "task:1", "confidence": "unverified",
            "state": "observed", "evidence_ids": [], "blockers": [],
        }],
        "paths": [
            {
                "claim": {
                    "claim_id": str(uuid4()), "engagement_id": engagement_id,
                    "source_asset_id": source_id, "terminal_asset_id": terminal_id,
                    "relationship_ids": [relationship_id], "impact_objective": "read secret",
                    "created_by": "test", "created_at": "2026-01-01T00:00:00Z",
                },
                "evaluation": {
                    "claim_id": str(uuid4()), "engagement_id": engagement_id,
                    "state": "confirmed", "edges": [], "impact_state": "validated",
                    "impact_evidence_ids": ["impact-evidence"], "blockers": [],
                },
            },
            {
                "claim": {
                    "claim_id": str(uuid4()), "engagement_id": engagement_id,
                    "source_asset_id": source_id, "terminal_asset_id": terminal_id,
                    "relationship_ids": [relationship_id], "impact_objective": "read secret",
                    "created_by": "test", "created_at": "2026-01-01T00:00:00Z",
                },
                "evaluation": {
                    "claim_id": str(uuid4()), "engagement_id": engagement_id,
                    "state": "hypothesized", "edges": [], "impact_state": "missing",
                    "impact_evidence_ids": [], "blockers": ["Edge 1: transition is missing."],
                },
            },
        ],
        "evidence_records": [],
        "counts": {"nodes": 0, "edges": 1, "paths": 2},
    })
    # Keep claim/evaluation identifiers paired, as required by the projection contract.
    for item in graph.paths:
        item.evaluation.claim_id = item.claim.claim_id
    result = build_engagement_report(
        engagement, scan_reports=[], findings=[], recommendations=[], graph=graph,
        finding_evidence=[],
    )
    assert result["summary"]["path_counts"]["confirmed"] == 1
    assert result["summary"]["path_counts"]["hypothesized"] == 1
    assert len(result["attack_graph"]["edges"]["observed"]) == 1
    confirmed = result["attack_graph"]["paths"]["confirmed"][0]
    assert confirmed["evaluation"]["impact_evidence_ids"] == ["impact-evidence"]
    assert result["attack_graph"]["paths"]["hypothesized"][0]["evaluation"]["blockers"]
    assert "not validated transitions" in result["interpretation"]



def test_engagement_report_marks_bounded_sections_as_truncated() -> None:
    engagement_id = str(uuid4())
    engagement = SimpleNamespace(
        engagement_id=engagement_id,
        model_dump=lambda mode="json": {
            "engagement_id": engagement_id, "name": "Bounded report", "status": "active"
        },
    )
    graph = AttackGraphProjection.model_validate({
        "engagement_id": engagement_id, "nodes": [], "edges": [], "paths": [],
        "evidence_records": [], "counts": {"nodes": 0, "edges": 0, "paths": 0},
    })
    result = build_engagement_report(
        engagement, scan_reports=[], findings=[], recommendations=[], graph=graph,
        finding_evidence=[], source_totals={"scan_reports": 201, "path_claims": 1001},
    )
    assert result["completeness"]["status"] == "truncated"
    assert result["completeness"]["complete"] is False
    assert result["completeness"]["sections"]["scan_reports"] == {
        "included_count": 0, "total_count": 201, "limit": 200, "truncated": True
    }
    assert result["completeness"]["sections"]["path_claims"]["truncated"] is True


def test_engagement_report_marks_unmeasured_completeness_as_not_assessed() -> None:
    engagement_id = str(uuid4())
    engagement = SimpleNamespace(
        engagement_id=engagement_id,
        model_dump=lambda mode="json": {"engagement_id": engagement_id},
    )
    graph = AttackGraphProjection.model_validate({
        "engagement_id": engagement_id, "nodes": [], "edges": [], "paths": [],
        "evidence_records": [], "counts": {"nodes": 0, "edges": 0, "paths": 0},
    })
    result = build_engagement_report(
        engagement, scan_reports=[], findings=[], recommendations=[], graph=graph,
        finding_evidence=[],
    )
    assert result["completeness"]["status"] == "not_assessed"
    assert result["completeness"]["complete"] is None
