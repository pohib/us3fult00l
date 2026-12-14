from __future__ import annotations


ENGAGEMENT = "engagement-00000000-0000-0000-0000-000000000001"
ASSET = "asset-00000000-0000-0000-0000-000000000001"


def _surface(*, observations: int = 0, domain: str | None = "network"):
    from vre.core.attack_surface import AttackSurfaceMap, AttackSurfaceNode

    return AttackSurfaceMap(
        engagement_id=ENGAGEMENT,
        nodes=[
            AttackSurfaceNode(
                asset_id=ASSET,
                asset_type="ip_address",
                canonical_value="192.0.2.10",
                domain=domain,
                classification_status="insufficient_evidence",
                observation_count=observations,
            )
        ],
    )


def _build_coverage_summary(**kwargs):
    from vre.core.coverage import build_engagement_coverage_summary

    return build_engagement_coverage_summary(**kwargs)


def _gap(
    *,
    status: str = "unresolved",
    domain: str = "network",
    engagement_id: str = ENGAGEMENT,
) -> dict[str, object]:
    return {
        "gap_id": "gap-001",
        "engagement_id": engagement_id,
        "domain": domain,
        "source_type": "scan_report",
        "source_ref": "report:network-scan",
        "gap_type": "service_fingerprint_missing",
        "status": status,
        "required_evidence": ["service.product", "service.version"],
    }


def test_coverage_marks_evidence_without_gaps_as_partial_not_complete() -> None:
    result = _build_coverage_summary(
        surface=_surface(observations=2),
        evidence_gaps=[],
        evidence_records=[
            {
                "record_id": f"evidence-record-{index}",
                "engagement_id": ENGAGEMENT,
                "subject_kind": "asset",
                "subject_id": ASSET,
                "context": {},
            }
            for index in range(2)
        ],
    )

    assert result.overall_status == "partial"
    assert result.dimensions[0].status == "partial"
    assert result.dimensions[0].evidence_record_count == 2
    assert result.assessed_domains == ["network"]
    assert "not prove" in result.interpretation
    assert result.dimensions[0].status != "assessed"


def test_coverage_reports_open_gaps_and_preserves_required_evidence() -> None:
    result = build_engagement_coverage_summary(
        surface=_surface(observations=1),
        evidence_gaps=[_gap()],
    )

    dimension = result.dimensions[0]
    assert result.overall_status == "assessed_with_gaps"
    assert dimension.status == "assessed_with_gaps"
    assert dimension.unresolved_gap_count == 1
    assert "service.product" in dimension.notes[-1]
    assert result.domains_with_gaps == ["network"]


def test_coverage_does_not_count_resolved_or_foreign_engagement_gaps() -> None:
    result = build_engagement_coverage_summary(
        surface=_surface(observations=1),
        evidence_gaps=[
            _gap(status="resolved"),
            _gap(engagement_id="engagement-00000000-0000-0000-0000-000000000002"),
        ],
    )

    assert result.overall_status == "partial"
    assert result.dimensions[0].unresolved_gap_count == 0


def test_coverage_keeps_gap_only_domains_not_assessed() -> None:
    result = build_engagement_coverage_summary(
        surface=_surface(observations=0),
        evidence_gaps=[_gap(domain="web_api")],
    )

    assert result.overall_status == "not_assessed"
    assert result.dimensions[0].domain == "network"
    web = next(item for item in result.dimensions if item.domain == "web_api")
    assert web.status == "not_assessed"
    assert web.unresolved_gap_count == 1
    assert "No qualifying observation" in web.notes[0]


def test_coverage_counts_confirmed_relationships_but_not_hypotheses() -> None:
    from vre.core.attack_surface import AttackSurfaceEdge

    surface = _surface(observations=0).model_copy(update={
        "edges": [
            AttackSurfaceEdge(
                relationship_id="confirmed-edge",
                source_asset_id=ASSET,
                target_asset_id="asset-00000000-0000-0000-0000-000000000002",
                relationship_type="resolves_to",
                status="confirmed",
                confidence="high",
                source="dnsx",
                source_ref="artifact:dnsx",
            ),
            AttackSurfaceEdge(
                relationship_id="hypothesis-edge",
                source_asset_id=ASSET,
                target_asset_id="asset-00000000-0000-0000-000000000003",
                relationship_type="resolves_to",
                status="hypothesis",
                confidence="unverified",
                source="dnsx",
                source_ref="artifact:dnsx",
            ),
        ]
    })

    result = build_engagement_coverage_summary(surface=surface, evidence_gaps=[])
    assert result.dimensions[0].evidence_record_count == 0
    assert "Confirmed asset relationships: 1." in result.dimensions[0].notes
    assert result.overall_status == "partial"
