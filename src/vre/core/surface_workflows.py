"""Domain workflow projection for assets in an attack-surface map.

The registry reuses the canonical Core Operations catalog and the existing
entry-point discovery service. It reports declared candidates only; Scope,
prerequisites, verified evidence, impact policy, and execution readiness remain
the responsibility of the Core Planner and Task handoff boundary.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, Field

from vre.core.attack_surface import AttackSurfaceMap
from vre.core.discovery import build_assessment_discovery_plan
from vre.core.operations import list_core_operations

WorkflowStatus = Literal["candidate", "profile_incompatible"]


class SurfaceWorkflowCandidate(BaseModel):
    """One operation candidate bound to the exact asset that supplied its entry point."""

    asset_id: str
    asset_type: str
    operation_id: str
    title: str
    domain: str
    phase: str
    matched_entry_points: list[str] = Field(default_factory=list)
    status: WorkflowStatus
    assessment_profile: str
    summary: str = ""
    operator_evidence_only: bool = False
    planner_review_required: bool = True
    scope_evaluated: Literal[False] = False
    prerequisites_evaluated: Literal[False] = False
    automatic_execution: Literal[False] = False


class SurfaceWorkflowGroup(BaseModel):
    """Candidates grouped by the operation registry's domain and lifecycle phase."""

    domain: str
    phase: str
    candidates: list[SurfaceWorkflowCandidate] = Field(default_factory=list)


class SurfaceWorkflowRegistry(BaseModel):
    """Read-only grouping of declared operations applicable to surface entry points."""

    engagement_id: str
    assessment_profile: str
    groups: list[SurfaceWorkflowGroup] = Field(default_factory=list)
    unsupported_asset_ids: list[str] = Field(default_factory=list)
    candidate_count: int = Field(ge=0)
    profile_incompatible_count: int = Field(ge=0)
    planner_review_required: Literal[True] = True
    automatic_execution: Literal[False] = False


def build_surface_workflow_registry(
    *,
    surface: AttackSurfaceMap,
    assessment_profile: str,
    registry: Sequence[Mapping[str, object]] | None = None,
) -> SurfaceWorkflowRegistry:
    """Group existing Core operations by domain/phase and exact surface asset.

    Multiple assets can produce the same operation candidate; they remain
    distinct because each candidate retains its originating asset ID.
    Unsupported asset types are reported instead of being silently coerced.
    """
    operations = tuple(registry) if registry is not None else tuple(list_core_operations())
    grouped: dict[tuple[str, str], list[SurfaceWorkflowCandidate]] = defaultdict(list)
    unsupported: list[str] = []
    for node in surface.nodes:
        plan = build_assessment_discovery_plan(
            entry_point_type=node.asset_type,
            assessment_profile=assessment_profile,
            registry=operations,
        )
        candidates = plan.get("candidates", [])
        if not candidates:
            unsupported.append(node.asset_id)
            continue
        for item in candidates:
            if not isinstance(item, Mapping):
                continue
            candidate = SurfaceWorkflowCandidate(
                asset_id=node.asset_id,
                asset_type=node.asset_type,
                operation_id=str(item.get("operation_id") or ""),
                title=str(item.get("title") or ""),
                domain=str(item.get("domain") or "unknown"),
                phase=str(item.get("phase") or "unknown"),
                matched_entry_points=[
                    str(value) for value in item.get("matched_entry_points", [])
                ],
                status=(
                    "candidate"
                    if item.get("status") == "candidate"
                    else "profile_incompatible"
                ),
                assessment_profile=assessment_profile,
                summary=str(item.get("summary") or ""),
                operator_evidence_only=item.get("operator_evidence_only") is True,
            )
            grouped[(candidate.domain, candidate.phase)].append(candidate)

    groups = [
        SurfaceWorkflowGroup(
            domain=domain,
            phase=phase,
            candidates=sorted(
                candidates,
                key=lambda item: (item.operation_id, item.asset_id),
            ),
        )
        for (domain, phase), candidates in sorted(grouped.items())
    ]
    all_candidates = [candidate for group in groups for candidate in group.candidates]
    return SurfaceWorkflowRegistry(
        engagement_id=surface.engagement_id,
        assessment_profile=assessment_profile,
        groups=groups,
        unsupported_asset_ids=sorted(unsupported),
        candidate_count=sum(item.status == "candidate" for item in all_candidates),
        profile_incompatible_count=sum(
            item.status == "profile_incompatible" for item in all_candidates
        ),
    )
