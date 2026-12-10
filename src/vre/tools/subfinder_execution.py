"""Subfinder execution service with persisted Scope decisions and provenance."""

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
from vre.tools.subfinder import SubdomainObservation, SubfinderAdapter


@dataclass(frozen=True)
class SubfinderExecutionResult:
    preflight_decision: ScopeDecision
    process: ProcessResult
    observations: tuple[SubdomainObservation, ...]
    parse_error: str | None
    task_id: str
    tool_version: str


class SubfinderExecutionService:
    """Collect passive subdomain observations under the normal task lifecycle."""

    def __init__(
        self,
        *,
        actor: str,
        gate: ExecutionGate,
        adapter: SubfinderAdapter | None = None,
        limits: ExecutionLimits | None = None,
    ) -> None:
        normalized_actor = actor.strip()
        if not normalized_actor or len(normalized_actor) > 256:
            raise ValueError("Execution actor must contain 1 to 256 characters.")
        self._actor = normalized_actor
        self._adapter = adapter or SubfinderAdapter()
        self._executor = SubprocessExecutor(
            gate,
            limits or ExecutionLimits(timeout_seconds=600, max_output_bytes=16_000_000),
        )

    async def run(
        self,
        *,
        engagement_id: str,
        target: str,
        third_party: bool | None,
        task_id: str,
    ) -> SubfinderExecutionResult:
        if not task_id or len(task_id) > 36:
            raise ValueError("Subfinder execution requires a valid task ID.")
        domain = self._adapter.normalize_target(target)
        availability = await self._adapter.detect()
        if not availability.available or availability.executable_path is None:
            raise ToolUnavailable(availability.reason)
        if availability.version is None or availability.version_supported is False:
            raise ToolUnavailable(
                "Subfinder version could not be verified or is below the supported minimum: "
                + availability.reason
            )
        request = ScopeRequest(
            engagement_id=engagement_id,
            target=domain,
            action=ScopeAction.PASSIVE_COLLECTION,
            third_party=third_party,
        )
        decision = await asyncio.to_thread(
            record_scope_decision,
            request,
            created_by=self._actor,
            task_id=task_id,
        )
        if not decision.allowed:
            raise ExecutionDenied(
                "Subfinder Scope decision denied collection: " + decision.reason
            )
        command = self._adapter.build_command(
            target=domain, executable_path=availability.executable_path
        )
        context = ExecutionContext(
            engagement_id=engagement_id,
            target=domain,
            action=ScopeAction.PASSIVE_COLLECTION.value,
            scope_decision_id=decision.decision_id,
            third_party=third_party,
            task_id=task_id,
        )
        process = await self._executor.execute(command, context=context)
        try:
            observations = self._adapter.parse_output(process, root_domain=domain)
            parse_error = None
        except ValueError as exc:
            observations = ()
            parse_error = str(exc)
        return SubfinderExecutionResult(
            preflight_decision=decision,
            process=process,
            observations=observations,
            parse_error=parse_error,
            task_id=task_id,
            tool_version=availability.version,
        )
