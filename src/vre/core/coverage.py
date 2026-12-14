"""Conservative engagement coverage projection over canonical gap records.

Asset inventory and observations can show that evidence exists, but cannot by
themselves prove a domain was exhaustively assessed. This projection therefore
never emits the fully-assessed state without an explicit completion contract.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence

from vre.core.attack_surface import AttackSurfaceMap
from vre.core.models import CoverageDimension, CoverageSummary


def _mapping(value: object) -> dict[str, object]:
    if isinstance(value, Mapping):
        return dict(value)
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(mode="json")
        return dumped if isinstance(dumped, dict) else {}
    return {}


def build_engagement_coverage_summary(
    *,
    surface: AttackSurfaceMap,
    evidence_gaps: Sequence[Mapping[str, object] | object],
    evidence_records: Sequence[Mapping[str, object] | object] = (),
) -> CoverageSummary:
    """Summarize observed coverage and canonical unresolved gaps by domain.

    Coverage state considers asset observations, confirmed stored relationships,
    and canonical EvidenceRecords. The evidence_record_count field counts only
    unique, non-superseded EvidenceRecords. Hypothesis relationships are excluded.
    Resolved gaps remain historical and do not count as current coverage gaps.
    """
    node_domains = {node.asset_id: node.domain or "unknown" for node in surface.nodes}
    relationship_domains = {
        edge.relationship_id: node_domains.get(edge.source_asset_id, "unknown")
        for edge in surface.edges
    }
    observation_counts: dict[str, int] = defaultdict(int)
    for node in surface.nodes:
        observation_counts[node.domain or "unknown"] += node.observation_count
    confirmed_relationship_counts: dict[str, int] = defaultdict(int)
    for edge in surface.edges:
        if edge.status == "confirmed":
            confirmed_relationship_counts[
                node_domains.get(edge.source_asset_id, "unknown")
            ] += 1

    evidence_rows = [
        _mapping(item)
        for item in evidence_records
        if _mapping(item).get("engagement_id") == surface.engagement_id
    ]
    superseded_ids = {
        str(item.get("supersedes_id"))
        for item in evidence_rows
        if item.get("supersedes_id")
    }
    evidence_ids_by_domain: dict[str, set[str]] = defaultdict(set)
    for record in evidence_rows:
        record_id = str(record.get("record_id") or "")
        if not record_id or record_id in superseded_ids:
            continue
        subject_kind = str(record.get("subject_kind") or "")
        subject_id = str(record.get("subject_id") or "")
        if subject_kind == "asset":
            domain = node_domains.get(subject_id, "unknown")
        elif subject_kind == "relationship":
            domain = relationship_domains.get(subject_id, "unknown")
        else:
            context = record.get("context")
            context_map = context if isinstance(context, Mapping) else {}
            domain = str(context_map.get("domain") or "unknown")
        evidence_ids_by_domain[domain].add(record_id)

    open_gaps: dict[str, list[dict[str, object]]] = defaultdict(list)
    for item in evidence_gaps:
        gap = _mapping(item)
        if gap.get("engagement_id") not in {None, surface.engagement_id}:
            continue
        if gap.get("status", "unresolved") not in {"unresolved", "in_progress", "inconclusive"}:
            continue
        domain = str(gap.get("domain") or "unknown")
        open_gaps[domain].append(gap)

    domains = sorted(
        set(observation_counts)
        | set(confirmed_relationship_counts)
        | set(evidence_ids_by_domain)
        | set(open_gaps)
    )
    dimensions: list[CoverageDimension] = []
    assessed_domains: list[str] = []
    domains_with_gaps: list[str] = []
    for domain in domains:
        evidence_record_count = len(evidence_ids_by_domain.get(domain, set()))
        observation_count = observation_counts.get(domain, 0)
        confirmed_relationship_count = confirmed_relationship_counts.get(domain, 0)
        has_observed_evidence = (
            evidence_record_count + observation_count + confirmed_relationship_count
        ) > 0
        gaps = open_gaps.get(domain, [])
        gap_count = len(gaps)
        if not has_observed_evidence:
            status = "not_assessed"
            notes = ["No qualifying observation or confirmed relationship was recorded."]
        elif gap_count:
            status = "assessed_with_gaps"
            notes = ["Observed evidence exists, but current evidence requirements remain open."]
        else:
            status = "partial"
            notes = ["Evidence exists; completeness has not been explicitly established."]
            assessed_domains.append(domain)
        if gap_count:
            domains_with_gaps.append(domain)
            for gap in gaps[:10]:
                required = gap.get("required_evidence", [])
                required_items = (
                    [str(value) for value in required]
                    if isinstance(required, list)
                    else []
                )
                gap_type = str(gap.get("gap_type") or "evidence_gap")
                source_ref = str(gap.get("source_ref") or "")
                note = f"{gap_type}: {', '.join(required_items) or 'additional evidence required'}"
                if source_ref:
                    note += f" · {source_ref}"
                notes.append(note)
        if observation_count:
            notes.append(f"Asset observations: {observation_count}.")
        if confirmed_relationship_count:
            notes.append(
                f"Confirmed asset relationships: {confirmed_relationship_count}."
            )
        dimensions.append(
            CoverageDimension(
                domain=domain,
                status=status,
                evidence_record_count=evidence_record_count,
                unresolved_gap_count=gap_count,
                notes=notes[:50],
            )
        )

    if not dimensions or all(item.status == "not_assessed" for item in dimensions):
        overall_status = "not_assessed"
    elif any(item.status == "assessed_with_gaps" for item in dimensions):
        overall_status = "assessed_with_gaps"
    else:
        overall_status = "partial"

    return CoverageSummary(
        dimensions=dimensions,
        overall_status=overall_status,
        assessed_domains=assessed_domains,
        domains_with_gaps=domains_with_gaps,
        interpretation=(
            "Coverage is evidence-qualified and non-exhaustive. Inventory presence, "
            "discovery candidates, and the absence of unresolved gaps do not prove "
            "that a domain was fully assessed. No domain is marked assessed without "
            "an explicit, independently verified completion record."
        ),
    )
