"""Read-only engagement report composition with explicit evidence states."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from vre.core.attack_graph import AttackGraphProjection

PATH_STATES = (
    "confirmed", "partially_confirmed", "hypothesized", "rejected", "inconclusive"
)


def build_engagement_report(
    engagement: Any,
    *,
    scan_reports: list[Any],
    findings: list[Any],
    recommendations: list[Any],
    graph: AttackGraphProjection,
    finding_evidence: list[Any],
    source_totals: dict[str, int] | None = None,
    scan_report_limit: int = 200,
    path_claim_limit: int = 1000,
) -> dict[str, Any]:
    """Compose a snapshot without mutating immutable source reports or lifecycle records."""
    engagement_data = engagement.model_dump(mode="json")
    report_items = [
        item.model_dump(mode="json") for item in scan_reports
        if item.engagement_id == engagement.engagement_id
    ]
    finding_items = [item.model_dump(mode="json") for item in findings]
    recommendation_items = [item.model_dump(mode="json") for item in recommendations]
    graph_data = graph.model_dump(mode="json")
    paths_by_state = {
        state: [
            item for item in graph_data["paths"]
            if item["evaluation"]["state"] == state
        ]
        for state in PATH_STATES
    }
    totals = source_totals or {}
    completeness_sections = {
        "scan_reports": {
            "included_count": len(report_items),
            "total_count": totals.get("scan_reports"),
            "limit": scan_report_limit,
            "truncated": totals["scan_reports"] > len(report_items)
            if "scan_reports" in totals else None,
        },
        "path_claims": {
            "included_count": len(graph_data["paths"]),
            "total_count": totals.get("path_claims"),
            "limit": path_claim_limit,
            "truncated": totals["path_claims"] > len(graph_data["paths"])
            if "path_claims" in totals else None,
        },
    }
    completeness_values = [item["truncated"] for item in completeness_sections.values()]
    report_complete = (
        False if any(value is True for value in completeness_values)
        else True if all(value is False for value in completeness_values)
        else None
    )
    edge_states = ("observed", "validated", "contradicted", "inconclusive")
    edges_by_state = {
        state: [item for item in graph_data["edges"] if item["state"] == state]
        for state in edge_states
    }
    return {
        "schema_version": "1.0",
        "report_type": "engagement_assessment",
        "generated_at": datetime.now(UTC).isoformat(),
        "engagement": engagement_data,
        "completeness": {
            "status": (
                "truncated" if any(value is True for value in completeness_values)
                else "complete" if report_complete else "not_assessed"
            ),
            "complete": report_complete,
            "sections": completeness_sections,
        },
        "summary": {
            "scan_report_count": len(report_items),
            "finding_count": len(finding_items),
            "recommendation_count": len(recommendation_items),
            "asset_count": len(graph_data["nodes"]),
            "relationship_count": len(graph_data["edges"]),
            "path_claim_count": len(graph_data["paths"]),
            "path_counts": {state: len(items) for state, items in paths_by_state.items()},
            "edge_counts": {state: len(items) for state, items in edges_by_state.items()},
        },
        "source_reports": [
            {
                "report_id": item["report_id"],
                "generated_at": item["generated_at"],
                "parser": item["parser"],
                "source_name": item["source_name"],
                "source_sha256": item["source_sha256"],
                "service_count": len(item["services"]),
                "finding_count": len(item["findings"]),
                "component_count": len(item["components"]),
                "vulnerability_candidate_count": len(item["vulnerabilities"]),
            }
            for item in report_items
        ],
        "findings": finding_items,
        "recommendations": recommendation_items,
        "attack_graph": {
            "engagement_id": graph_data["engagement_id"],
            "counts": graph_data["counts"],
            "nodes": graph_data["nodes"],
            "edges": edges_by_state,
            "paths": paths_by_state,
            "evidence_records": graph_data["evidence_records"],
            "finding_evidence_records": [
                item.model_dump(mode="json") for item in finding_evidence
            ],
        },
        "interpretation": (
            "This is a read-only engagement snapshot assembled from immutable scan reports, "
            "canonical engagement findings and recommendations, and the evidence-derived "
            "Attack Graph. Observed relationships are not validated transitions. A path is "
            "confirmed only when every ordered transition and its terminal impact have active "
            "validated evidence. Hypotheses, partial paths, contradictions, inconclusive "
            "results, and evaluator blockers remain separate; this report does not upgrade "
            "finding lifecycle status or infer reachability, exploitability, or impact."
        ),
    }
