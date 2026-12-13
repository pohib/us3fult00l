"""Tests for the evidence-derived Attack Graph read model."""

from datetime import UTC, datetime
from uuid import uuid4

from vre.core.assets import AssetRecord, AssetRelationshipRecord
from vre.core.attack_graph import build_attack_graph_projection
from vre.core.attack_paths import AttackPathClaim, evaluate_attack_path
from vre.core.evidence import EvidenceRecord


def fixture():
    now = datetime.now(UTC)
    engagement = str(uuid4())
    project = str(uuid4())
    source_id = str(uuid4())
    target_id = str(uuid4())
    relationship_id = str(uuid4())
    source = AssetRecord(
        asset_id=source_id,
        project_id=project,
        asset_type="host",
        canonical_value="app.internal",
    )
    target = AssetRecord(
        asset_id=target_id,
        project_id=project,
        asset_type="ip_address",
        canonical_value="192.0.2.10",
    )
    relationship = AssetRelationshipRecord(
        relationship_id=relationship_id,
        engagement_id=engagement,
        source_asset_id=source_id,
        target_asset_id=target_id,
        relationship_type="depends_on",
        source="inventory",
        source_ref="edge:1",
        confidence="unverified",
        created_at=now,
        created_by="test",
    )
    claim = AttackPathClaim(
        claim_id=str(uuid4()),
        engagement_id=engagement,
        source_asset_id=source_id,
        terminal_asset_id=target_id,
        relationship_ids=(relationship_id,),
        impact_objective="Read protected records.",
        created_at=now,
        created_by="test",
    )
    return engagement, source, target, relationship, claim


def test_inventory_edge_is_observed_and_path_remains_hypothesized():
    engagement, source, target, relationship, claim = fixture()
    evaluation = evaluate_attack_path(claim, [relationship], [])
    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship],
        evidence_records=[],
        claims=[claim],
        evaluations=[evaluation],
    )

    assert graph.edges[0].state == "observed"
    assert graph.paths[0].evaluation.state == "hypothesized"
    assert graph.counts["confirmed_paths"] == 0


def test_projection_includes_asset_evidence_for_node_details():
    engagement, source, target, relationship, claim = fixture()
    now = datetime.now(UTC)
    evidence = EvidenceRecord(
        engagement_id=engagement,
        subject_kind="asset",
        subject_id=source.asset_id,
        evidence_kind="observation",
        outcome="observed",
        source="nmap",
        observed_at=now,
        recorded_at=now,
        actor="test",
        context={"port": 443},
    )
    evaluation = evaluate_attack_path(claim, [relationship], [])
    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship],
        evidence_records=[evidence],
        claims=[claim],
        evaluations=[evaluation],
    )

    assert [item.record_id for item in graph.evidence_records] == [evidence.record_id]


def test_graph_excludes_foreign_and_orphan_relationships():
    engagement, source, target, relationship, claim = fixture()
    foreign = relationship.model_copy(
        update={
            "relationship_id": str(uuid4()),
            "engagement_id": str(uuid4()),
        }
    )
    orphan = relationship.model_copy(
        update={
            "relationship_id": str(uuid4()),
            "target_asset_id": str(uuid4()),
        }
    )
    evaluation = evaluate_attack_path(claim, [relationship], [])
    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship, foreign, orphan],
        evidence_records=[],
        claims=[claim],
        evaluations=[evaluation],
    )

    assert [item.relationship_id for item in graph.edges] == [
        relationship.relationship_id
    ]


def test_projection_includes_evidence_for_path_claims():
    engagement, source, target, relationship, claim = fixture()
    now = datetime.now(UTC)
    evidence = EvidenceRecord(
        engagement_id=engagement,
        subject_kind="path_claim",
        subject_id=claim.claim_id,
        evidence_kind="observation",
        outcome="observed",
        source="manual",
        observed_at=now,
        recorded_at=now,
        actor="test",
        context={"note": "impact not yet validated"},
    )
    evaluation = evaluate_attack_path(claim, [relationship], [evidence])
    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship],
        evidence_records=[evidence],
        claims=[claim],
        evaluations=[evaluation],
    )

    assert [item.record_id for item in graph.evidence_records] == [evidence.record_id]
    assert graph.paths[0].evaluation.state == "hypothesized"


def test_validated_edge_does_not_confirm_terminal_impact():
    engagement, source, target, relationship, claim = fixture()
    now = datetime.now(UTC)
    evidence = EvidenceRecord(
        engagement_id=engagement,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
        evidence_kind="validation",
        outcome="validated",
        source="manual",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="a" * 64,
        artifact_size_bytes=12,
        observed_at=now,
        recorded_at=now,
        actor="test",
        context={
            "relationship_id": relationship.relationship_id,
            "source_asset_id": source.asset_id,
            "target_asset_id": target.asset_id,
        },
    )
    evaluation = evaluate_attack_path(claim, [relationship], [evidence])
    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship],
        evidence_records=[evidence],
        claims=[claim],
        evaluations=[evaluation],
    )

    assert graph.edges[0].state == "validated"
    assert graph.paths[0].evaluation.state == "partially_confirmed"
    assert graph.counts["confirmed_paths"] == 0


def test_graph_edge_evaluation_indexes_evidence_by_subject(monkeypatch):
    import vre.core.attack_graph as attack_graph

    engagement, source, target, relationship, claim = fixture()
    now = datetime.now(UTC)
    relevant = EvidenceRecord(
        engagement_id=engagement,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
        evidence_kind="observation",
        outcome="observed",
        source="nmap",
        observed_at=now,
        recorded_at=now,
        actor="test",
        context={"relationship_id": relationship.relationship_id},
    )
    unrelated = [
        EvidenceRecord(
            engagement_id=engagement,
            subject_kind="asset",
            subject_id=str(uuid4()),
            evidence_kind="observation",
            outcome="observed",
            source="inventory",
            observed_at=now,
            recorded_at=now,
            actor="test",
            context={},
        )
        for _ in range(50)
    ]
    observed_record_counts = []
    original = attack_graph._active_subject_evidence

    def inspect_subject_records(records, **kwargs):
        observed_record_counts.append(len(records))
        return original(records, **kwargs)

    monkeypatch.setattr(attack_graph, "_active_subject_evidence", inspect_subject_records)
    evaluation = evaluate_attack_path(claim, [relationship], [])
    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship],
        evidence_records=[*unrelated, relevant],
        claims=[claim],
        evaluations=[evaluation],
    )

    assert graph.edges[0].state == "observed"
    assert observed_record_counts == [1]


def test_finding_service_context_is_projected_separately_from_graph_edges():
    engagement, source, target, relationship, claim = fixture()
    evaluation = evaluate_attack_path(claim, [relationship], [])
    finding_link = {
        "link_id": str(uuid4()),
        "engagement_id": engagement,
        "finding_id": "finding-123",
        "asset_id": target.asset_id,
        "relationship_type": "observed_on_service",
        "source": "nuclei_json",
        "source_ref": "finding:finding-123",
        "confidence": "unverified",
        "evidence": {
            "match_method": "exact_ip_port_protocol",
            "inference": False,
        },
        "finding_title": "Exposed admin panel",
        "finding_severity": "high",
    }
    foreign_link = {
        **finding_link,
        "link_id": str(uuid4()),
        "engagement_id": str(uuid4()),
    }
    orphan_link = {
        **finding_link,
        "link_id": str(uuid4()),
        "asset_id": str(uuid4()),
    }

    graph = build_attack_graph_projection(
        engagement,
        assets=[{"asset": source}, {"asset": target}],
        relationships=[relationship],
        evidence_records=[],
        claims=[claim],
        evaluations=[evaluation],
        finding_links=[finding_link, foreign_link, orphan_link],
    )

    assert len(graph.finding_links) == 1
    assert graph.finding_links[0].finding_id == "finding-123"
    assert graph.counts["finding_service_links"] == 1
    assert len(graph.edges) == 1
    assert graph.edges[0].relationship_id == relationship.relationship_id
    assert graph.paths[0].evaluation.state == "hypothesized"

