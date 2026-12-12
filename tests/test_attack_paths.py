"""Pure tests for deterministic Attack Path evidence evaluation."""

from datetime import UTC, datetime
from uuid import uuid4

from vre.core.assets import AssetRelationshipRecord
from vre.core.attack_paths import (
    AttackPathClaim,
    evaluate_attack_path,
    evaluate_attack_paths,
)
from vre.core.evidence import EvidenceRecord


def _fixture() -> tuple[AttackPathClaim, AssetRelationshipRecord]:
    now = datetime.now(UTC)
    source_id = str(uuid4())
    target_id = str(uuid4())
    engagement_id = str(uuid4())
    relationship_id = str(uuid4())
    claim = AttackPathClaim(
        claim_id=str(uuid4()),
        engagement_id=engagement_id,
        source_asset_id=source_id,
        terminal_asset_id=target_id,
        relationship_ids=(relationship_id,),
        impact_objective="Read protected records.",
        created_at=now,
        created_by="test-analyst",
    )
    relationship = AssetRelationshipRecord(
        relationship_id=relationship_id,
        engagement_id=engagement_id,
        source_asset_id=source_id,
        target_asset_id=target_id,
        relationship_type="depends_on",
        source="test",
        source_ref="test:edge",
        confidence="unverified",
        created_at=now,
        created_by="test-analyst",
    )
    return claim, relationship


def _evidence(
    claim: AttackPathClaim,
    relationship: AssetRelationshipRecord,
    *,
    outcome: str,
    record_id: str | None = None,
    supersedes_id: str | None = None,
) -> EvidenceRecord:
    now = datetime.now(UTC)
    return EvidenceRecord(
        record_id=record_id or str(uuid4()),
        engagement_id=claim.engagement_id,
        subject_kind="relationship",
        subject_id=relationship.relationship_id,
        evidence_kind="validation" if outcome == "validated" else "observation",
        outcome=outcome,
        source="test",
        task_id=str(uuid4()) if outcome == "validated" else None,
        artifact_id=str(uuid4()) if outcome == "validated" else None,
        artifact_sha256="a" * 64 if outcome == "validated" else None,
        artifact_size_bytes=12 if outcome == "validated" else None,
        observed_at=now,
        recorded_at=now,
        actor="test-analyst",
        context=(
            {
                "relationship_id": relationship.relationship_id,
                "source_asset_id": relationship.source_asset_id,
                "target_asset_id": relationship.target_asset_id,
            }
            if outcome == "validated" else {}
        ),
        supersedes_id=supersedes_id,
    )


def test_observed_relationship_does_not_confirm_a_path_transition() -> None:
    claim, relationship = _fixture()
    observation = _evidence(claim, relationship, outcome="observed")

    result = evaluate_attack_path(claim, [relationship], [observation])

    assert result.state == "hypothesized"
    assert result.edges[0].state == "observed"
    assert result.impact_state == "missing"
    assert observation.record_id in result.edges[0].evidence_ids


def test_branching_evidence_supersession_is_inconclusive() -> None:
    claim, relationship = _fixture()
    original = _evidence(claim, relationship, outcome="observed")
    first = _evidence(
        claim,
        relationship,
        outcome="validated",
        supersedes_id=original.record_id,
    )
    second = _evidence(
        claim,
        relationship,
        outcome="validated",
        supersedes_id=original.record_id,
    )

    result = evaluate_attack_path(
        claim, [relationship], [original, first, second]
    )

    assert result.state == "inconclusive"
    assert result.edges[0].state == "inconclusive"
    assert any("branches" in blocker for blocker in result.edges[0].blockers)


def test_topology_mismatch_rejects_even_fully_validated_edge_evidence() -> None:
    claim, relationship = _fixture()
    unrelated = relationship.model_copy(
        update={"source_asset_id": str(uuid4())}
    )
    evidence = _evidence(claim, relationship, outcome="validated")

    result = evaluate_attack_path(claim, [unrelated], [evidence])

    assert result.state == "rejected"
    assert result.edges[0].state == "inconclusive"
    assert any("source does not match" in blocker for blocker in result.blockers)



def test_unrelated_evidence_does_not_pollute_subject_evaluation() -> None:
    claim, relationship = _fixture()
    edge = _evidence(claim, relationship, outcome="validated")
    unrelated = EvidenceRecord(
        record_id=str(uuid4()),
        engagement_id=claim.engagement_id,
        subject_kind="asset",
        subject_id=str(uuid4()),
        evidence_kind="observation",
        outcome="observed",
        source="inventory",
        actor="test-analyst",
    )
    foreign_engagement = unrelated.model_copy(
        update={"engagement_id": str(uuid4())}
    )

    result = evaluate_attack_path(
        claim, [relationship], [edge, unrelated, foreign_engagement]
    )

    assert result.edges[0].state == "validated"
    assert result.edges[0].evidence_ids == [edge.record_id]
    assert result.edges[0].blockers == []


def test_terminal_impact_alone_does_not_confirm_or_partially_confirm_a_path() -> None:
    claim, relationship = _fixture()
    now = datetime.now(UTC)
    impact = EvidenceRecord(
        record_id=str(uuid4()),
        engagement_id=claim.engagement_id,
        subject_kind="path_claim",
        subject_id=claim.claim_id,
        evidence_kind="validation",
        outcome="validated",
        source="test",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="b" * 64,
        artifact_size_bytes=24,
        observed_at=now,
        recorded_at=now,
        actor="test-analyst",
        context={"impact_objective": claim.impact_objective},
    )

    result = evaluate_attack_path(claim, [relationship], [impact])

    assert result.impact_state == "validated"
    assert result.edges[0].state == "missing"
    assert result.state == "hypothesized"



def test_large_unrelated_evidence_history_isolated_by_subject() -> None:
    claim, relationship = _fixture()
    edge = _evidence(claim, relationship, outcome="validated")
    unrelated = [
        EvidenceRecord(
            engagement_id=claim.engagement_id,
            subject_kind="asset",
            subject_id=str(uuid4()),
            evidence_kind="observation",
            outcome="observed",
            source="inventory",
            actor="test-analyst",
        )
        for _ in range(2500)
    ]

    result = evaluate_attack_path(claim, [relationship], [*unrelated, edge])

    assert result.state == "partially_confirmed"
    assert result.edges[0].state == "validated"
    assert result.edges[0].evidence_ids == [edge.record_id]


def test_batch_evaluation_reuses_engagement_indexes(monkeypatch) -> None:
    import vre.core.attack_paths as attack_paths

    claim, relationship = _fixture()
    second_claim = claim.model_copy(
        update={
            "claim_id": str(uuid4()),
            "impact_objective": "Verify a second claim on the same path.",
        }
    )
    evidence = _evidence(claim, relationship, outcome="observed")
    expected = [
        evaluate_attack_path(claim, [relationship], [evidence]),
        evaluate_attack_path(second_claim, [relationship], [evidence]),
    ]
    original = attack_paths._evaluate_attack_path_with_indexes
    relationship_indexes = []
    evidence_indexes = []

    def inspect_indexes(current_claim, relationship_by_id, evidence_by_subject):
        relationship_indexes.append(id(relationship_by_id))
        evidence_indexes.append(id(evidence_by_subject))
        return original(current_claim, relationship_by_id, evidence_by_subject)

    monkeypatch.setattr(
        attack_paths, "_evaluate_attack_path_with_indexes", inspect_indexes
    )
    actual = evaluate_attack_paths(
        [claim, second_claim], [relationship], [evidence]
    )

    assert actual == expected
    assert len(set(relationship_indexes)) == 1
    assert len(set(evidence_indexes)) == 1
