"""Scope-gated ProjectDiscovery HTTPX execution service."""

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
from vre.tools.httpx import HttpxAdapter, HttpxObservation


@dataclass(frozen=True)
class HttpxExecutionResult:
    preflight_decision: ScopeDecision
    process: ProcessResult
    observations: tuple[HttpxObservation, ...]
    parse_error: str | None
    task_id: str
    tool_version: str


class HttpxExecutionService:
    """Probe one explicitly scoped IP-literal HTTP origin with redirects disabled."""

    def __init__(
        self,
        *,
        actor: str,
        gate: ExecutionGate,
        adapter: HttpxAdapter | None = None,
        limits: ExecutionLimits | None = None,
    ) -> None:
        normalized_actor = actor.strip()
        if not normalized_actor or len(normalized_actor) > 256:
            raise ValueError("Execution actor must contain 1 to 256 characters.")
        self._actor = normalized_actor
        self._adapter = adapter or HttpxAdapter()
        self._executor = SubprocessExecutor(
            gate,
            limits or ExecutionLimits(timeout_seconds=30, max_output_bytes=2_000_000),
        )

    async def run(
        self,
        *,
        engagement_id: str,
        target: str,
        third_party: bool | None,
        task_id: str,
    ) -> HttpxExecutionResult:
        if not task_id or len(task_id) > 36:
            raise ValueError("HTTPX execution requires a valid task ID.")
        normalized, port, protocol = self._adapter.normalize_target(target)
        availability = await self._adapter.detect()
        if not availability.available or availability.executable_path is None:
            raise ToolUnavailable(availability.reason)
        if availability.version is None or availability.version_supported is False:
            raise ToolUnavailable(
                "HTTPX version could not be verified or is below the supported minimum: "
                + availability.reason
            )
        request = ScopeRequest(
            engagement_id=engagement_id,
            target=normalized,
            action=ScopeAction.LOW_IMPACT_DISCOVERY,
            port=port,
            protocol=protocol,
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
                "HTTPX Scope decision denied probing: " + decision.reason
            )
        command = self._adapter.build_command(
            target=normalized,
            executable_path=availability.executable_path,
        )
        context = ExecutionContext(
            engagement_id=engagement_id,
            target=normalized,
            action=ScopeAction.LOW_IMPACT_DISCOVERY.value,
            scope_decision_id=decision.decision_id,
            port=port,
            protocol=protocol,
            third_party=third_party,
            task_id=task_id,
        )
        process = await self._executor.execute(command, context=context)
        try:
            observations = self._adapter.parse_output(process, target=normalized)
            parse_error = None
        except ValueError as exc:
            observations = ()
            parse_error = str(exc)
        return HttpxExecutionResult(
            preflight_decision=decision,
            process=process,
            observations=observations,
            parse_error=parse_error,
            task_id=task_id,
            tool_version=availability.version,
        )
