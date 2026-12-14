"""Evidence-backed attack-surface projection over existing asset records.

This module deliberately does not own inventory or relationship persistence. It
combines engagement-scoped assets, observations, classifications, and stored
relationships into a read-only view for planners and analyst interfaces.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from vre.core.classification import classify_asset

SurfaceEdgeStatus = Literal["confirmed", "hypothesis"]


class AttackSurfaceNode(BaseModel):
    """One engagement asset with its evidence-backed classification projection."""

    asset_id: str
    asset_type: str
    canonical_value: str
    display_name: str | None = None
    domain: str | None = None
    classification_status: str
    classification_claims: list[dict[str, object]] = Field(default_factory=list)
    classification_conflicts: list[dict[str, object]] = Field(default_factory=list)
    observation_count: int = Field(ge=0)
    latest_observed_at: datetime | None = None
    relationship_count: int = Field(default=0, ge=0)
    provenance: list[dict[str, object]] = Field(default_factory=list)


class AttackSurfaceEdge(BaseModel):
    """A stored asset relationship with explicit evidence confidence semantics."""

    relationship_id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: str
    status: SurfaceEdgeStatus
    confidence: str
    source: str
    source_ref: str
    observed_at: datetime | None = None
    evidence: dict[str, object] = Field(default_factory=dict)


class AttackSurfaceMap(BaseModel):
    """Read-only engagement surface map; hypotheses never become confirmed edges."""

    engagement_id: str
    nodes: list[AttackSurfaceNode] = Field(default_factory=list)
    edges: list[AttackSurfaceEdge] = Field(default_factory=list)
    domains: dict[str, list[str]] = Field(default_factory=dict)
    unknown_asset_ids: list[str] = Field(default_factory=list)
    confirmed_edge_count: int = Field(default=0, ge=0)
    hypothesis_edge_count: int = Field(default=0, ge=0)


def _mapping(value: object) -> dict[str, object]:
    if isinstance(value, Mapping):
        return dict(value)
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(mode="json")
        return dumped if isinstance(dumped, dict) else {}
    return {}


def _timestamp(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _provenance(observation: Mapping[str, object]) -> dict[str, object]:
    return {
        key: observation[key]
        for key in (
            "observation_id",
            "source",
            "source_ref",
            "confidence",
            "observed_at",
        )
        if observation.get(key) is not None
    }


def _edge_status(relationship: Mapping[str, object]) -> SurfaceEdgeStatus:
    evidence = relationship.get("evidence")
    evidence_map = evidence if isinstance(evidence, Mapping) else {}
    confidence = str(relationship.get("confidence") or "unverified")
    if evidence_map.get("inference") is True or confidence in {"low", "unverified"}:
        return "hypothesis"
    return "confirmed"


def build_attack_surface_map(
    *,
    engagement_id: str,
    assets: Sequence[Mapping[str, object] | object],
    observations: Sequence[Mapping[str, object] | object],
    relationships: Sequence[Mapping[str, object] | object],
) -> AttackSurfaceMap:
    """Build a deterministic, read-only attack-surface projection.

    Inputs must already be loaded through the selected engagement's storage
    APIs. Records explicitly tagged for another engagement are discarded.
    Asset identities and observations are never mutated or persisted here.
    """
    if not engagement_id.strip():
        raise ValueError("An engagement identifier is required.")

    observation_rows = [
        _mapping(item)
        for item in observations
        if _mapping(item).get("engagement_id") == engagement_id
    ]
    observations_by_asset: dict[str, list[dict[str, object]]] = defaultdict(list)
    for observation in observation_rows:
        asset_id = str(observation.get("asset_id") or "")
        if asset_id:
            observations_by_asset[asset_id].append(observation)

    asset_rows: dict[str, dict[str, object]] = {}
    for item in assets:
        row = _mapping(item)
        asset = _mapping(row.get("asset")) if row.get("asset") is not None else row
        asset_id = str(asset.get("asset_id") or "")
        if asset_id:
            asset_rows[asset_id] = asset

    relationship_rows = [
        _mapping(item)
        for item in relationships
        if _mapping(item).get("engagement_id") == engagement_id
    ]
    relationship_rows = [
        item
        for item in relationship_rows
        if str(item.get("source_asset_id") or "") in asset_rows
        and str(item.get("target_asset_id") or "") in asset_rows
    ]

    relationship_counts: dict[str, int] = defaultdict(int)
    edges: list[AttackSurfaceEdge] = []
    for relationship in relationship_rows:
        source_id = str(relationship["source_asset_id"])
        target_id = str(relationship["target_asset_id"])
        relationship_counts[source_id] += 1
        relationship_counts[target_id] += 1
        edges.append(
            AttackSurfaceEdge(
                relationship_id=str(relationship.get("relationship_id") or ""),
                source_asset_id=source_id,
                target_asset_id=target_id,
                relationship_type=str(relationship.get("relationship_type") or "unknown"),
                status=_edge_status(relationship),
                confidence=str(relationship.get("confidence") or "unverified"),
                source=str(relationship.get("source") or "unknown"),
                source_ref=str(relationship.get("source_ref") or ""),
                observed_at=_timestamp(relationship.get("observed_at")),
                evidence=(
                    dict(relationship["evidence"])
                    if isinstance(relationship.get("evidence"), Mapping)
                    else {}
                ),
            )
        )

    nodes: list[AttackSurfaceNode] = []
    domains: dict[str, list[str]] = defaultdict(list)
    unknown_asset_ids: list[str] = []
    for asset_id, asset in asset_rows.items():
        classification = classify_asset(
            asset=asset,
            engagement_id=engagement_id,
            observations=observations_by_asset.get(asset_id, []),
        )
        claims = [claim.model_dump(mode="json") for claim in classification.claims]
        conflicts = [conflict.model_dump(mode="json") for conflict in classification.conflicts]
        domain_claims = sorted(
            {
                claim.value
                for claim in classification.claims
                if claim.category == "domain"
            }
        )
        domain = domain_claims[0] if domain_claims else None
        if domain is None:
            unknown_asset_ids.append(asset_id)
        else:
            domains[domain].append(asset_id)

        relevant_observations = sorted(
            observations_by_asset.get(asset_id, []),
            key=lambda item: str(item.get("observed_at") or ""),
            reverse=True,
        )
        nodes.append(
            AttackSurfaceNode(
                asset_id=asset_id,
                asset_type=str(asset.get("asset_type") or "unknown"),
                canonical_value=str(asset.get("canonical_value") or ""),
                display_name=(
                    str(asset["display_name"])
                    if asset.get("display_name") is not None
                    else None
                ),
                domain=domain,
                classification_status=classification.status,
                classification_claims=claims,
                classification_conflicts=conflicts,
                observation_count=classification.evaluated_observation_count,
                latest_observed_at=classification.latest_observed_at,
                relationship_count=relationship_counts[asset_id],
                provenance=[_provenance(item) for item in relevant_observations],
            )
        )

    nodes.sort(key=lambda node: (node.domain or "unknown", node.asset_type, node.canonical_value))
    edges.sort(
        key=lambda edge: (
            edge.source_asset_id,
            edge.relationship_type,
            edge.target_asset_id,
            edge.relationship_id,
        )
    )
    for asset_ids in domains.values():
        asset_ids.sort()
    return AttackSurfaceMap(
        engagement_id=engagement_id,
        nodes=nodes,
        edges=edges,
        domains=dict(sorted(domains.items())),
        unknown_asset_ids=sorted(unknown_asset_ids),
        confirmed_edge_count=sum(edge.status == "confirmed" for edge in edges),
        hypothesis_edge_count=sum(edge.status == "hypothesis" for edge in edges),
    )
