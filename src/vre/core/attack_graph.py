"""Evidence-derived, engagement-scoped Attack Graph read model."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from vre.core.assets import AssetRecord, AssetRelationshipRecord
from vre.core.attack_paths import (
    AttackPathClaim,
    AttackPathEvaluation,
    _active_subject_evidence,
)
from vre.core.evidence import EvidenceRecord

GraphEdgeState = Literal["observed", "validated", "contradicted", "inconclusive"]


class AttackGraphNode(BaseModel):
    asset_id: str
    asset_type: str
    canonical_value: str
    display_name: str | None = None
    observation_count: int = 0


class AttackGraphEdge(BaseModel):
    relationship_id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: str
    source: str
    source_ref: str
    confidence: str
    state: GraphEdgeState
    evidence_ids: list[str] = Field(default_factory=list)
    blockers: list[str] = Field(default_factory=list)


class AttackGraphFindingLink(BaseModel):
    """Finding-to-asset context; deliberately separate from attack-path edges."""

    link_id: str
    finding_id: str
    asset_id: str
    relationship_type: str
    source: str
    source_ref: str
    confidence: str
    evidence: dict[str, object] = Field(default_factory=dict)
    finding_title: str
    finding_severity: str | None = None


class AttackGraphPath(BaseModel):
    claim: AttackPathClaim
    evaluation: AttackPathEvaluation


class AttackGraphProjection(BaseModel):
    engagement_id: str
    nodes: list[AttackGraphNode]
    edges: list[AttackGraphEdge]
    paths: list[AttackGraphPath]
    finding_links: list[AttackGraphFindingLink] = Field(default_factory=list)
    evidence_records: list[EvidenceRecord]
    counts: dict[str, int]


def build_attack_graph_projection(
    engagement_id: str,
    *,
    assets: list[dict[str, object]],
    relationships: list[AssetRelationshipRecord],
    evidence_records: list[EvidenceRecord],
    claims: list[AttackPathClaim],
    evaluations: list[AttackPathEvaluation],
    finding_links: list[dict[str, object]] | None = None,
) -> AttackGraphProjection:
    """Build a deterministic projection without inferring reachability or impact."""
    nodes: list[AttackGraphNode] = []
    node_ids: set[str] = set()
    for item in assets:
        asset = item.get("asset")
        if not isinstance(asset, AssetRecord) or asset.asset_id in node_ids:
            continue
        node_ids.add(asset.asset_id)
        nodes.append(
            AttackGraphNode(
                asset_id=asset.asset_id,
                asset_type=asset.asset_type,
                canonical_value=asset.canonical_value,
                display_name=asset.display_name,
                observation_count=int(item.get("observation_count", 0)),
            )
        )

    evidence_by_subject: dict[tuple[str, str], list[EvidenceRecord]] = {}
    for record in evidence_records:
        if record.engagement_id == engagement_id:
            evidence_by_subject.setdefault(
                (record.subject_kind, record.subject_id), []
            ).append(record)

    edges: list[AttackGraphEdge] = []
    for relationship in relationships:
        if (
            relationship.engagement_id != engagement_id
            or relationship.source_asset_id not in node_ids
            or relationship.target_asset_id not in node_ids
        ):
            continue
        state, evidence_ids, blockers = _active_subject_evidence(
            evidence_by_subject.get(("relationship", relationship.relationship_id), []),
            engagement_id=engagement_id,
            subject_kind="relationship",
            subject_id=relationship.relationship_id,
            expected_context={
                "relationship_id": relationship.relationship_id,
                "source_asset_id": relationship.source_asset_id,
                "target_asset_id": relationship.target_asset_id,
            },
        )
        if state == "missing":
            state = "observed"
        edges.append(
            AttackGraphEdge(
                relationship_id=relationship.relationship_id,
                source_asset_id=relationship.source_asset_id,
                target_asset_id=relationship.target_asset_id,
                relationship_type=relationship.relationship_type,
                source=relationship.source,
                source_ref=relationship.source_ref,
                confidence=relationship.confidence,
                state=state,
                evidence_ids=evidence_ids,
                blockers=blockers,
            )
        )

    evaluation_by_id = {
        item.claim_id: item
        for item in evaluations
        if item.engagement_id == engagement_id
    }
    paths = [
        AttackGraphPath(claim=item, evaluation=evaluation_by_id[item.claim_id])
        for item in claims
        if item.engagement_id == engagement_id and item.claim_id in evaluation_by_id
    ]
    evidence_subjects = {
        ("asset", item.asset_id) for item in nodes
    } | {("relationship", item.relationship_id) for item in edges} | {
        ("path_claim", item.claim_id)
        for item in claims
        if item.engagement_id == engagement_id
    }
    projected_evidence = sorted(
        (
            item for item in evidence_records
            if item.engagement_id == engagement_id
            and (item.subject_kind, item.subject_id) in evidence_subjects
        ),
        key=lambda item: (item.recorded_at, item.record_id),
    )
    projected_finding_links = [
        AttackGraphFindingLink.model_validate(item)
        for item in (finding_links or [])
        if item.get("engagement_id") == engagement_id
        and item.get("asset_id") in node_ids
    ]
    counts = {
        "nodes": len(nodes),
        "edges": len(edges),
        "paths": len(paths),
        "finding_service_links": len(projected_finding_links),
        "observed_edges": sum(item.state == "observed" for item in edges),
        "validated_edges": sum(item.state == "validated" for item in edges),
        "contradicted_edges": sum(item.state == "contradicted" for item in edges),
        "inconclusive_edges": sum(item.state == "inconclusive" for item in edges),
        "confirmed_paths": sum(item.evaluation.state == "confirmed" for item in paths),
        "hypothesized_paths": sum(item.evaluation.state == "hypothesized" for item in paths),
        "partially_confirmed_paths": sum(
            item.evaluation.state == "partially_confirmed" for item in paths
        ),
        "rejected_paths": sum(item.evaluation.state == "rejected" for item in paths),
        "inconclusive_paths": sum(item.evaluation.state == "inconclusive" for item in paths),
    }
    return AttackGraphProjection(
        engagement_id=engagement_id,
        nodes=nodes,
        edges=edges,
        paths=paths,
        finding_links=projected_finding_links,
        evidence_records=projected_evidence,
        counts=counts,
    )
