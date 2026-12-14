"""Scope-gated Nuclei execution service."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from vre.core.scope import ScopeAction, ScopeDecision, ScopeRequest
from vre.storage import record_scope_decision
from vre.tools.adapter import (
    ExecutionContext,
    ExecutionDenied,
    ExecutionGate,
    ExecutionLimits,
    ProcessResult,
    SubprocessExecutor,
    ToolUnavailable,
)
from vre.tools.nuclei import NucleiAdapter


@dataclass(frozen=True)
class NucleiExecutionResult:
    preflight_decision: ScopeDecision
    process: ProcessResult
    task_id: str
    tool_version: str


class NucleiExecutionService:
    """Run one bounded Nuclei scan after fresh Scope authorization."""

    def __init__(self, *, actor: str, gate: ExecutionGate,
                 adapter: NucleiAdapter | None = None,
                 limits: ExecutionLimits | None = None) -> None:
        self._actor = actor.strip()
        if not self._actor or len(self._actor) > 256:
            raise ValueError("Execution actor must contain 1 to 256 characters.")
        self._adapter = adapter or NucleiAdapter()
        self._executor = SubprocessExecutor(
            gate, limits or ExecutionLimits(timeout_seconds=600, max_output_bytes=32_000_000)
        )

    async def run(self, *, engagement_id: str, target: str,
                  third_party: bool | None, task_id: str) -> NucleiExecutionResult:
        if not task_id or len(task_id) > 36:
            raise ValueError("Nuclei execution requires a valid task ID.")
        normalized = self._adapter.normalize_target(target)
        availability = await self._adapter.detect()
        if not availability.available or availability.executable_path is None:
            raise ToolUnavailable(availability.reason)
        if availability.version is None or availability.version_supported is False:
            raise ToolUnavailable(
                "Nuclei version could not be verified or is below the supported minimum: "
                + availability.reason
            )
        request = ScopeRequest(
            engagement_id=engagement_id, target=normalized,
            action=ScopeAction.ACTIVE_SCANNING, third_party=third_party,
        )
        decision = await asyncio.to_thread(
            record_scope_decision, request, created_by=self._actor, task_id=task_id
        )
        if not decision.allowed:
            raise ExecutionDenied("Nuclei Scope decision denied scanning: " + decision.reason)
        context = ExecutionContext(
            engagement_id=engagement_id, target=normalized,
            action=ScopeAction.ACTIVE_SCANNING.value,
            scope_decision_id=decision.decision_id,
            third_party=third_party, task_id=task_id,
        )
        command = self._adapter.build_command(
            target=normalized, executable_path=availability.executable_path
        )
        process = await self._executor.execute(command, context=context)
        return NucleiExecutionResult(
            preflight_decision=decision, process=process,
            task_id=task_id, tool_version=availability.version,
        )
