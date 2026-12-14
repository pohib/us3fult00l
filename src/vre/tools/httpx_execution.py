"""Scope-gated ProjectDiscovery HTTPX execution service."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from vre.core.scope import ScopeAction, ScopeDecision, ScopeRequest
from vre.storage import record_scope_decision
from vre.tools.adapter import (
    ExecutionContext,
    ExecutionDenied,
    ExecutionGate,
    ExecutionLimits,
    ExecutionPermit,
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
    resolved_targets: tuple[str, ...] = ()
    preflight_decisions: tuple[ScopeDecision, ...] = ()


class _PinnedAddressExecutionGate:
    """Revalidate the hostname and every pinned address before process launch."""

    def __init__(self, gate: ExecutionGate, contexts: tuple[ExecutionContext, ...]) -> None:
        if not contexts:
            raise ValueError("At least one pinned-address Scope context is required.")
        self._gate = gate
        self._contexts = contexts

    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        if context.scope_decision_id != self._contexts[0].scope_decision_id:
            raise ExecutionDenied("Pinned-address gate primary decision does not match.")
        permits = [await self._gate.authorize(item) for item in self._contexts]
        snapshots = {(item.scope_mode, item.policy_version) for item in permits}
        if len(snapshots) != 1:
            raise ExecutionDenied(
                "Scope policy changed while pinned HTTPX addresses were being revalidated."
            )
        return ExecutionPermit(
            scope_decision_id=context.scope_decision_id,
            expires_at=min(item.expires_at for item in permits),
            scope_mode=permits[0].scope_mode,
            policy_version=permits[0].policy_version,
        )


class HttpxExecutionService:
    """Probe one scoped HTTP origin with redirects disabled and DNS pinned."""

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
        self._gate = gate
        self._limits = limits or ExecutionLimits(timeout_seconds=30, max_output_bytes=2_000_000)
        self._executor = SubprocessExecutor(gate, self._limits)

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
            engagement_id=engagement_id, target=normalized,
            action=ScopeAction.LOW_IMPACT_DISCOVERY, port=port,
            protocol=protocol, third_party=third_party,
        )
        decision = await asyncio.to_thread(
            record_scope_decision, request, created_by=self._actor, task_id=task_id
        )
        if not decision.allowed:
            raise ExecutionDenied("HTTPX Scope decision denied probing: " + decision.reason)

        contexts = [
            ExecutionContext(
                engagement_id=engagement_id, target=normalized,
                action=ScopeAction.LOW_IMPACT_DISCOVERY.value,
                scope_decision_id=decision.decision_id, port=port,
                protocol=protocol, third_party=third_party, task_id=task_id,
            )
        ]
        decisions = [decision]
        parsed = urlsplit(normalized)
        try:
            ipaddress.ip_address(parsed.hostname or "")
            is_ip_literal = True
        except ValueError:
            is_ip_literal = False

        resolved_targets: tuple[str, ...] = ()
        if not is_ip_literal:
            try:
                records = await asyncio.to_thread(
                    socket.getaddrinfo, parsed.hostname, port,
                    socket.AF_UNSPEC, socket.SOCK_STREAM,
                )
            except OSError as exc:
                raise ExecutionDenied(
                    f"Could not resolve HTTPX target hostname {parsed.hostname!r}: {exc}"
                ) from exc
            addresses: set[str] = set()
            for record in records:
                try:
                    addresses.add(str(ipaddress.ip_address(record[4][0])))
                except (ValueError, IndexError, TypeError):
                    continue
            if not addresses:
                raise ExecutionDenied(
                    f"HTTPX target hostname {parsed.hostname!r} has no usable IP addresses."
                )
            if len(addresses) > 256:
                raise ExecutionDenied(
                    "HTTPX target hostname resolved to more than 256 IP addresses."
                )
            resolved_targets = tuple(sorted(addresses))
            for address in resolved_targets:
                ip_request = ScopeRequest(
                    engagement_id=engagement_id, target=address,
                    action=ScopeAction.LOW_IMPACT_DISCOVERY, port=port,
                    protocol=protocol, third_party=third_party,
                )
                ip_decision = await asyncio.to_thread(
                    record_scope_decision, ip_request,
                    created_by=self._actor, task_id=task_id,
                )
                decisions.append(ip_decision)
                if not ip_decision.allowed:
                    raise ExecutionDenied(
                        f"HTTPX resolved address {address!r} is not in Scope: {ip_decision.reason}"
                    )
                contexts.append(
                    ExecutionContext(
                        engagement_id=engagement_id, target=address,
                        action=ScopeAction.LOW_IMPACT_DISCOVERY.value,
                        scope_decision_id=ip_decision.decision_id, port=port,
                        protocol=protocol, third_party=third_party, task_id=task_id,
                    )
                )

        command = self._adapter.build_command(
            target=normalized, executable_path=availability.executable_path,
            resolved_targets=resolved_targets or None,
        )
        execution_gate: ExecutionGate = (
            _PinnedAddressExecutionGate(self._gate, tuple(contexts))
            if len(contexts) > 1 else self._gate
        )
        executor = (
            self._executor if len(contexts) == 1
            else SubprocessExecutor(execution_gate, self._limits)
        )
        process = await executor.execute(command, context=contexts[0])
        try:
            observations = self._adapter.parse_output(
                process, target=normalized, resolved_targets=resolved_targets
            )
            parse_error = None
        except ValueError as exc:
            observations = ()
            parse_error = str(exc)
        return HttpxExecutionResult(
            preflight_decision=decision, process=process,
            observations=observations, parse_error=parse_error,
            task_id=task_id, tool_version=availability.version,
            resolved_targets=resolved_targets, preflight_decisions=tuple(decisions),
        )
