"""Core service for a fully scope-gated Nmap execution workflow."""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass
from uuid import uuid4

from vre.core.exceptions import ScanParseError
from vre.core.models import ParseResult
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
from vre.tools.nmap import NmapAdapter


@dataclass(frozen=True)
class NmapExecutionResult:
    """In-memory result with explicit scope and source provenance."""

    preflight_decision: ScopeDecision
    process: ProcessResult
    parsed: ParseResult | None
    parse_error: str | None
    task_id: str
    tool_version: str


class NmapExecutionService:
    """Execute the supported Nmap profile only after two persisted scope checks.

    The first check is a queue/preflight decision. SubprocessExecutor invokes
    the injected persistent gate immediately before process creation, which
    re-evaluates the latest policy and appends an execution-time decision.
    """

    def __init__(
        self,
        *,
        actor: str,
        gate: ExecutionGate,
        adapter: NmapAdapter | None = None,
        limits: ExecutionLimits | None = None,
    ) -> None:
        normalized_actor = actor.strip()
        if not normalized_actor or len(normalized_actor) > 256:
            raise ValueError("Execution actor must contain 1 to 256 characters.")
        self._actor = normalized_actor
        self._adapter = adapter or NmapAdapter()
        self._executor = SubprocessExecutor(gate, limits)

    async def run_quick_tcp(
        self,
        *,
        engagement_id: str,
        target: str,
        third_party: bool | None,
        task_id: str | None = None,
        attempt: int = 1,
    ) -> NmapExecutionResult:
        """Run one validated quick TCP scan under the engagement's current policy."""
        if not 1 <= attempt <= 10:
            raise ValueError("Nmap task attempt must be between 1 and 10.")
        normalized_target = self._adapter.normalize_target(target)
        try:
            ipaddress.ip_address(normalized_target)
        except ValueError as exc:
            raise ExecutionDenied(
                "Nmap quick_tcp currently requires a literal IP address. "
                "DNS resolution is not yet bound to Scope decisions, so hostnames "
                "and CIDR ranges are not executed."
            ) from exc
        availability = await self._adapter.detect()
        if not availability.available or availability.executable_path is None:
            raise ToolUnavailable(availability.reason)
        if availability.version is None or availability.version_supported is False:
            raise ToolUnavailable(
                "Nmap version could not be verified or is below the supported minimum: "
                + availability.reason
            )
        effective_task_id = task_id or str(uuid4())
        request = ScopeRequest(
            engagement_id=engagement_id,
            target=normalized_target,
            action=ScopeAction.ACTIVE_SCANNING,
            protocol="tcp",
            third_party=third_party,
        )
        preflight = await asyncio.to_thread(
            record_scope_decision,
            request,
            created_by=self._actor,
            task_id=effective_task_id,
        )
        if not preflight.allowed:
            raise ExecutionDenied(
                "Nmap preflight Scope decision denied execution: " + preflight.reason
            )

        command = self._adapter.build_command(
            target=normalized_target,
            options={"profile": "quick_tcp"},
            executable_path=availability.executable_path,
        )
        context = ExecutionContext(
            engagement_id=engagement_id,
            target=normalized_target,
            action=ScopeAction.ACTIVE_SCANNING.value,
            scope_decision_id=preflight.decision_id,
            protocol="tcp",
            third_party=third_party,
            task_id=effective_task_id,
        )
        process = await self._executor.execute(command, context=context)
        parsed: ParseResult | None = None
        parse_error: str | None = None
        try:
            parsed = self._adapter.parse_output(
                process, source_name=f"nmap-{effective_task_id}-attempt-{attempt}.xml"
            )
        except ScanParseError as exc:
            # Return the process output so the Worker can retain raw evidence
            # even when parsing fails or the scanner exits unsuccessfully.
            parse_error = str(exc)
        return NmapExecutionResult(
            preflight_decision=preflight,
            process=process,
            parsed=parsed,
            parse_error=parse_error,
            task_id=effective_task_id,
            tool_version=availability.version,
        )
