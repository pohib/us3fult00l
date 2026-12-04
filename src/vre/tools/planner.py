"""Deterministic tool selection over the declarative capability registry.

Selection is advisory metadata only. It never checks installation, authorizes a
target, or launches a process; those responsibilities belong to later layers.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from vre.tools.registry import (
    IntegrationLevel,
    ToolCapability,
    ToolCapabilityRegistry,
    create_default_tool_registry,
)

SelectionStatus = Literal["candidate", "no_match"]


class ToolSelection(BaseModel):
    """Explainable result for one planner capability query."""

    model_config = ConfigDict(frozen=True)

    status: SelectionStatus
    domain: str
    action: str
    platform: str | None = None
    candidates: tuple[ToolCapability, ...] = ()
    preferred_tool_id: str | None = None
    selected_tool_id: str | None = None
    integration_level: IntegrationLevel | None = None
    executable: bool = False
    reasons: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()


def select_tools(
    *,
    domain: str,
    action: str,
    platform: str | None = None,
    preferred_tool_id: str | None = None,
    registry: ToolCapabilityRegistry | None = None,
) -> ToolSelection:
    """Select compatible tool candidates without implying execution readiness.

    Results are stable across runs. A preferred tool is prioritized only when it
    actually matches the requested domain/action/platform.
    """
    capabilities = registry or create_default_tool_registry()
    matches = capabilities.list(domain=domain, action=action, platform=platform)
    matches.sort(
        key=lambda item: (
            item.tool_id.casefold() != (preferred_tool_id or "").casefold(),
            {"command_guidance": 0, "import_only": 1, "catalog_only": 2}[
                item.integration_level
            ],
            item.display_name.casefold(),
            item.tool_id,
        )
    )
    preferred_matches = (
        not preferred_tool_id
        or any(item.tool_id.casefold() == preferred_tool_id.casefold() for item in matches)
    )
    if not matches or not preferred_matches:
        reason = (
            "The requested preferred tool is not registered for all requested filters."
            if matches and preferred_tool_id
            else "No registered tool matches all requested capability filters."
        )
        return ToolSelection(
            status="no_match",
            domain=domain,
            action=action,
            platform=platform,
            preferred_tool_id=preferred_tool_id,
            reasons=(reason,),
            constraints=(
                "Do not infer that an unlisted tool is unavailable in the environment.",
                "Do not broaden domain, action, or platform filters automatically.",
            ),
        )

    selected = matches[0]
    executable = capabilities.can_execute(selected.tool_id, action)
    reasons = [
        f"{len(matches)} registered candidate(s) match domain, action"
        + (", and platform." if platform else "."),
        (
            "The selected capability has an implemented APTT execution adapter."
            if executable
            else "The selected capability has no implemented APTT execution adapter."
        ),
    ]
    if preferred_tool_id and selected.tool_id.casefold() == preferred_tool_id.casefold():
        reasons.append("The preferred tool matches all requested filters.")
    else:
        reasons.append("Candidates are ordered by integration maturity, then name.")
    constraints = [
        (
            "Registry metadata does not prove the external binary is installed "
            "or its version is compatible."
        ),
        "A candidate is not authorization; scope and action policy must be checked separately.",
        "Catalog-only and import-only entries must not be launched by the planner.",
    ]
    if not executable:
        constraints.append(
            "Return command guidance or import instructions only; do not start a process."
        )
    return ToolSelection(
        status="candidate",
        domain=domain,
        action=action,
        platform=platform,
        candidates=tuple(matches),
        preferred_tool_id=preferred_tool_id,
        selected_tool_id=selected.tool_id,
        integration_level=selected.integration_level,
        executable=executable,
        reasons=tuple(reasons),
        constraints=tuple(constraints),
    )
