"""Immutable Attack Path Claims and deterministic evidence evaluation."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from vre.core.assets import AssetRelationshipRecord
from vre.core.evidence import EvidenceRecord

AttackPathState = Literal[
    "hypothesized", "partially_confirmed", "confirmed", "rejected", "inconclusive"
]
PathEvidenceState = Literal[
    "missing", "observed", "validated", "contradicted", "inconclusive"
]
ATTACK_PATH_EVALUATOR_VERSION = 1
MAX_ATTACK_PATH_RELATIONSHIPS = 64


class AttackPathClaim(BaseModel):
    """Immutable ordered claim connecting two engagement assets to an impact objective."""

    model_config = ConfigDict(frozen=True)

    claim_id: str = Field(min_length=36, max_length=36)
    engagement_id: str = Field(min_length=36, max_length=36)
    source_asset_id: str = Field(min_length=36, max_length=36)
    terminal_asset_id: str = Field(min_length=36, max_length=36)
    relationship_ids: tuple[str, ...] = Field(
        min_length=1, max_length=MAX_ATTACK_PATH_RELATIONSHIPS
    )
    impact_objective: str = Field(min_length=1, max_length=512)
    created_at: datetime
    created_by: str = Field(min_length=1, max_length=256)


class AttackPathEdgeEvaluation(BaseModel):
    """Deterministic evidence state for one ordered relationship transition."""

    relationship_id: str
    source_asset_id: str | None = None
    target_asset_id: str | None = None
    state: PathEvidenceState
    evidence_ids: list[str] = Field(default_factory=list)
    blockers: list[str] = Field(default_factory=list)


class AttackPathEvaluation(BaseModel):
    """Machine-readable explanation of a path claim's current evidence state."""

    evaluator_version: int = ATTACK_PATH_EVALUATOR_VERSION
    claim_id: str
    engagement_id: str
    state: AttackPathState
    edges: list[AttackPathEdgeEvaluation]
    impact_state: PathEvidenceState
    impact_evidence_ids: list[str] = Field(default_factory=list)
    blockers: list[str] = Field(default_factory=list)


def _active_subject_evidence(
    records: list[EvidenceRecord],
    *,
    engagement_id: str,
    subject_kind: str,
    subject_id: str,
    impact_objective: str | None = None,
    expected_context: dict[str, object] | None = None,
) -> tuple[PathEvidenceState, list[str], list[str]]:
    """Resolve append-only supersession chains without allowing stale records to win."""
    matching = [
        item for item in records
        if item.engagement_id == engagement_id
        and item.subject_kind == subject_kind
        and item.subject_id == subject_id
    ]
    # The caller may provide the complete engagement evidence history. Records
    # for other subjects are intentionally ignored: they are neither blockers nor
    # proof for this subject. Engagement and subject matching happens before the
    # supersession graph is evaluated.
    blockers: list[str] = []
    superseders: dict[str, list[str]] = {}
    for item in matching:
        if item.supersedes_id is not None:
            superseders.setdefault(item.supersedes_id, []).append(item.record_id)
    if any(len(children) > 1 for children in superseders.values()):
        blockers.append("Evidence supersession history branches and is ambiguous.")
        return "inconclusive", sorted(item.record_id for item in matching), blockers

    superseded = set(superseders)
    active = sorted(
        (item for item in matching if item.record_id not in superseded),
        key=lambda item: (item.recorded_at, item.record_id),
    )
    if not active:
        return "missing", [], blockers
    ids = [item.record_id for item in active]
    if any(item.outcome == "contradicted" for item in active):
        return "contradicted", ids, blockers
    if any(item.outcome == "inconclusive" for item in active):
        return "inconclusive", ids, blockers

    validated = [
        item for item in active
        if item.outcome == "validated" and item.evidence_kind == "validation"
    ]
    artifact_records = [
        item for item in validated
        if item.task_id is not None
        and item.artifact_id is not None
        and item.artifact_sha256 is not None
        and item.artifact_size_bytes is not None
    ]
    if validated and not artifact_records:
        blockers.append("Validated evidence is missing immutable artifact provenance.")
        return "inconclusive", ids, blockers
    if impact_objective is not None:
        expected_context = {
            **(expected_context or {}),
            "impact_objective": impact_objective,
        }
    if expected_context is not None:
        valid_artifact_records = [
            item for item in artifact_records
            if all(item.context.get(key) == value for key, value in expected_context.items())
        ]
        if artifact_records and not valid_artifact_records:
            if impact_objective is not None:
                blockers.append(
                    "Terminal impact evidence does not match the claim's declared impact objective."
                )
            else:
                blockers.append(
                    "Validated evidence is not explicitly bound to this relationship's endpoints."
                )
            return "inconclusive", ids, blockers
    else:
        valid_artifact_records = artifact_records
    if valid_artifact_records:
        return "validated", ids, blockers
    if any(item.outcome == "observed" for item in active):
        return "observed", ids, blockers
    return "inconclusive", ids, blockers


def _evaluate_attack_path_with_indexes(
    claim: AttackPathClaim,
    relationship_by_id: dict[str, AssetRelationshipRecord],
    evidence_by_subject: dict[tuple[str, str], list[EvidenceRecord]],
) -> AttackPathEvaluation:
    """Evaluate one path against pre-indexed engagement relationships and evidence."""
    edges: list[AttackPathEdgeEvaluation] = []
    blockers: list[str] = []
    expected_source = claim.source_asset_id
    topology_invalid = False
    topology_inconclusive = False
    validated_edges = 0

    if len(claim.relationship_ids) > MAX_ATTACK_PATH_RELATIONSHIPS:
        blockers.append("Path exceeds the maximum supported relationship count.")
        topology_invalid = True
    if len(set(claim.relationship_ids)) != len(claim.relationship_ids):
        blockers.append("Path contains a duplicate relationship ID.")
        topology_invalid = True

    for index, relationship_id in enumerate(claim.relationship_ids, start=1):
        relationship = relationship_by_id.get(relationship_id)
        if relationship is None:
            topology_inconclusive = True
            expected_source = ""
            edges.append(
                AttackPathEdgeEvaluation(
                    relationship_id=relationship_id,
                    state="missing",
                    blockers=["Relationship is missing from this engagement."],
                )
            )
            blockers.append(f"Edge {index}: relationship is missing.")
            continue
        edge_blocker = ""
        if expected_source and relationship.source_asset_id != expected_source:
            topology_invalid = True
            edge_blocker = "Relationship source does not match the previous path endpoint."
        expected_source = relationship.target_asset_id
        state, evidence_ids, evidence_blockers = _active_subject_evidence(
            evidence_by_subject.get(("relationship", relationship_id), []),
            engagement_id=claim.engagement_id,
            subject_kind="relationship",
            subject_id=relationship_id,
            expected_context={
                "relationship_id": relationship.relationship_id,
                "source_asset_id": relationship.source_asset_id,
                "target_asset_id": relationship.target_asset_id,
            },
        )
        edge_blockers = list(evidence_blockers)
        if edge_blocker:
            edge_blockers.insert(0, edge_blocker)
            state = "inconclusive"
            blockers.append(f"Edge {index}: {edge_blocker}")
        if state == "validated" and not edge_blocker:
            validated_edges += 1
        if state == "contradicted":
            blockers.append(f"Edge {index}: active contradictory evidence exists.")
        elif state in {"missing", "observed", "inconclusive"}:
            blockers.append(f"Edge {index}: transition is {state}.")
        edges.append(
            AttackPathEdgeEvaluation(
                relationship_id=relationship_id,
                source_asset_id=relationship.source_asset_id,
                target_asset_id=relationship.target_asset_id,
                state=state,
                evidence_ids=evidence_ids,
                blockers=edge_blockers,
            )
        )

    if expected_source and expected_source != claim.terminal_asset_id:
        topology_invalid = True
        blockers.append("Ordered relationships do not terminate at the declared terminal asset.")

    impact_state, impact_ids, impact_blockers = _active_subject_evidence(
        evidence_by_subject.get(("path_claim", claim.claim_id), []),
        engagement_id=claim.engagement_id,
        subject_kind="path_claim",
        subject_id=claim.claim_id,
        impact_objective=claim.impact_objective,
    )
    blockers.extend(f"Terminal impact: {item}" for item in impact_blockers)
    if impact_state == "contradicted":
        blockers.append("Terminal impact has active contradictory evidence.")
    elif impact_state != "validated":
        blockers.append(f"Terminal impact is {impact_state}.")

    if topology_invalid:
        state: AttackPathState = "rejected"
    elif any(edge.state == "contradicted" for edge in edges) or impact_state == "contradicted":
        state = "rejected"
    elif (
        topology_inconclusive
        or any(edge.state == "inconclusive" for edge in edges)
        or impact_state == "inconclusive"
    ):
        state = "inconclusive"
    elif (
        len(edges) == len(claim.relationship_ids)
        and all(edge.state == "validated" for edge in edges)
        and impact_state == "validated"
    ):
        state = "confirmed"
    elif validated_edges > 0:
        state = "partially_confirmed"
    else:
        state = "hypothesized"

    return AttackPathEvaluation(
        claim_id=claim.claim_id,
        engagement_id=claim.engagement_id,
        state=state,
        edges=edges,
        impact_state=impact_state,
        impact_evidence_ids=impact_ids,
        blockers=blockers,
    )


def evaluate_attack_path(
    claim: AttackPathClaim,
    relationships: list[AssetRelationshipRecord],
    evidence_records: list[EvidenceRecord],
) -> AttackPathEvaluation:
    """Evaluate one path using an isolated, engagement-scoped source snapshot."""
    relationship_by_id = {
        item.relationship_id: item
        for item in relationships
        if item.engagement_id == claim.engagement_id
    }
    evidence_by_subject: dict[tuple[str, str], list[EvidenceRecord]] = {}
    for record in evidence_records:
        if record.engagement_id == claim.engagement_id:
            evidence_by_subject.setdefault(
                (record.subject_kind, record.subject_id), []
            ).append(record)
    return _evaluate_attack_path_with_indexes(
        claim, relationship_by_id, evidence_by_subject
    )


def evaluate_attack_paths(
    claims: list[AttackPathClaim],
    relationships: list[AssetRelationshipRecord],
    evidence_records: list[EvidenceRecord],
) -> list[AttackPathEvaluation]:
    """Evaluate many claims while building relationship/evidence indexes only once."""
    relationships_by_engagement: dict[
        str, dict[str, AssetRelationshipRecord]
    ] = {}
    for item in relationships:
        relationships_by_engagement.setdefault(item.engagement_id, {})[
            item.relationship_id
        ] = item

    evidence_by_engagement: dict[
        str, dict[tuple[str, str], list[EvidenceRecord]]
    ] = {}
    for record in evidence_records:
        evidence_by_engagement.setdefault(record.engagement_id, {}).setdefault(
            (record.subject_kind, record.subject_id), []
        ).append(record)

    return [
        _evaluate_attack_path_with_indexes(
            claim,
            relationships_by_engagement.get(claim.engagement_id, {}),
            evidence_by_engagement.get(claim.engagement_id, {}),
        )
        for claim in claims
    ]
