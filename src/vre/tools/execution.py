"""Core service for a fully scope-gated Nmap execution workflow."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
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
    ExecutionPermit,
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
    resolved_targets: tuple[str, ...] = ()
    preflight_decisions: tuple[ScopeDecision, ...] = ()
    preflight_protocols: tuple[str, ...] = ()


@dataclass(frozen=True)
class NmapServiceDetectionResult:
    """One per-port-authorized service-version detection pass."""

    preflight_decisions: tuple[ScopeDecision, ...]
    process: ProcessResult | None
    parsed: ParseResult | None
    parse_error: str | None
    task_id: str
    tool_version: str
    authorized_ports: tuple[int, ...]
    denied_ports: tuple[tuple[int, str], ...]


class _MultiPortExecutionGate:
    """Require a fresh persistent Scope decision for every scanned port."""

    def __init__(
        self, gate: ExecutionGate, contexts: tuple[ExecutionContext, ...]
    ) -> None:
        if not contexts:
            raise ValueError("At least one per-port execution context is required.")
        self._gate = gate
        self._contexts = contexts

    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        if context.scope_decision_id != self._contexts[0].scope_decision_id:
            raise ExecutionDenied("Multi-port gate primary decision does not match.")
        permits = []
        for port_context in self._contexts:
            permits.append(await self._gate.authorize(port_context))
        policy_snapshots = {
            (item.scope_mode, item.policy_version) for item in permits
        }
        if len(policy_snapshots) != 1:
            raise ExecutionDenied(
                "Scope policy changed while per-port execution decisions were being revalidated."
            )
        return ExecutionPermit(
            scope_decision_id=context.scope_decision_id,
            expires_at=min(item.expires_at for item in permits),
            scope_mode=permits[0].scope_mode,
            policy_version=permits[0].policy_version,
        )


class _MultiProtocolExecutionGate:
    """Revalidate all protocol decisions immediately before a combined scan."""

    def __init__(self, gate: ExecutionGate, contexts: tuple[ExecutionContext, ...]) -> None:
        if not contexts:
            raise ValueError("At least one protocol execution context is required.")
        self._gate = gate
        self._contexts = contexts

    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        if context.scope_decision_id != self._contexts[0].scope_decision_id:
            raise ExecutionDenied("Multi-protocol gate primary decision does not match.")
        permits = [await self._gate.authorize(item) for item in self._contexts]
        snapshots = {(item.scope_mode, item.policy_version) for item in permits}
        if len(snapshots) != 1:
            raise ExecutionDenied(
                "Scope policy changed while protocol decisions were being revalidated."
            )
        return ExecutionPermit(
            scope_decision_id=context.scope_decision_id,
            expires_at=min(item.expires_at for item in permits),
            scope_mode=permits[0].scope_mode,
            policy_version=permits[0].policy_version,
        )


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
        self._gate = gate
        self._limits = limits or ExecutionLimits()
        self._executor = SubprocessExecutor(gate, self._limits)

    async def run_discovery_profile(
        self,
        *,
        engagement_id: str,
        target: str,
        profile: str,
        third_party: bool | None,
        task_id: str | None = None,
        attempt: int = 1,
        scripts: str | None = None,
        ports: str | None = None,
        timing: str | None = None,
        retries: int | str | None = None,
        service_version: bool | None = None,
        default_scripts: bool | None = None,
        os_detection: bool | None = None,
        arp_discovery: bool | None = None,
        host_timeout: str | None = None,
        scan_delay: str | None = None,
        max_rate: int | str | None = None,
        source_port: int | str | None = None,
        additional_args: str | None = None,
    ) -> NmapExecutionResult:
        """Run one supported discovery, OS-detection, or NSE profile under Scope."""
        if not 1 <= attempt <= 10:
            raise ValueError("Nmap task attempt must be between 1 and 10.")
        if not isinstance(profile, str) or profile not in {
            "quick_tcp", "top_tcp", "syn_tcp", "full_tcp",
            "os_detection", "nse", "top_udp", "common_udp", "tcp_udp"
        }:
            raise ValueError(f"Unsupported Nmap discovery profile: {profile!r}.")
        normalized_target = self._adapter.normalize_target(target)
        try:
            ipaddress.ip_network(normalized_target, strict=False)
            is_hostname = False
        except ValueError:
            is_hostname = True
        effective_task_id = task_id or str(uuid4())
        protocols = (
            ("tcp", "udp") if profile == "tcp_udp"
            else ("udp",) if profile in {"top_udp", "common_udp"}
            else ("tcp",)
        )
        resolved_targets: tuple[str, ...] = ()
        if is_hostname:
            try:
                records = await asyncio.to_thread(
                    socket.getaddrinfo,
                    normalized_target,
                    None,
                    socket.AF_UNSPEC,
                    socket.SOCK_STREAM,
                )
            except OSError as exc:
                raise ExecutionDenied(
                    f"Could not resolve Nmap target hostname {normalized_target!r}: {exc}"
                ) from exc
            addresses = set()
            for record in records:
                try:
                    addresses.add(str(ipaddress.ip_address(record[4][0])))
                except ValueError:
                    continue
            if not addresses:
                raise ExecutionDenied(
                    f"Nmap target hostname {normalized_target!r} has no usable IP addresses."
                )
            if len(addresses) > 256:
                raise ExecutionDenied(
                    "Nmap target hostname resolved to more than 256 IP addresses."
                )
            resolved_targets = tuple(sorted(addresses))

        availability = await self._adapter.detect()
        if not availability.available or availability.executable_path is None:
            raise ToolUnavailable(availability.reason)
        if availability.version is None or availability.version_supported is False:
            raise ToolUnavailable(
                "Nmap version could not be verified or is below the supported minimum: "
                + availability.reason
            )

        preflight_decisions = []
        authorized_protocols = []
        for protocol_item in protocols:
            request = ScopeRequest(
                engagement_id=engagement_id,
                target=normalized_target,
                action=ScopeAction.ACTIVE_SCANNING,
                protocol=protocol_item,
                third_party=third_party,
            )
            decision = await asyncio.to_thread(
                record_scope_decision, request, created_by=self._actor, task_id=effective_task_id
            )
            preflight_decisions.append(decision)
            if decision.allowed:
                authorized_protocols.append(protocol_item)
        if not authorized_protocols:
            raise ExecutionDenied(
                "Nmap preflight Scope decisions denied execution: "
                + "; ".join(
                    f"{protocol_item}: {decision.reason}"
                    for protocol_item, decision in zip(protocols, preflight_decisions, strict=True)
                )
            )
        if profile != "tcp_udp" and len(authorized_protocols) != len(protocols):
            denied = next(item for item in preflight_decisions if not item.allowed)
            raise ExecutionDenied(
                "Nmap preflight Scope decision denied execution: " + denied.reason
            )
        preflight = next(item for item in preflight_decisions if item.allowed)

        command = self._adapter.build_command(
            target=normalized_target,
            options={
                "profile": profile,
                **({"protocols": ",".join(authorized_protocols)} if profile == "tcp_udp" else {}),
                **({"scripts": scripts} if scripts is not None else {}),
                **({"ports": ports} if ports is not None else {}),
                **(
                    {"resolved_targets": ",".join(resolved_targets)}
                    if resolved_targets else {}
                ),
                "timing": timing,
                **({"retries": retries} if retries is not None else {}),
                "service_version": service_version,
                "default_scripts": default_scripts,
                "os_detection": os_detection,
                "arp_discovery": arp_discovery,
                "host_timeout": host_timeout,
                "scan_delay": scan_delay,
                "max_rate": max_rate,
                "source_port": source_port,
                "additional_args": additional_args,
            },
            executable_path=availability.executable_path,
        )
        contexts = tuple(
            ExecutionContext(
                engagement_id=engagement_id,
                target=normalized_target,
                action=ScopeAction.ACTIVE_SCANNING.value,
                scope_decision_id=decision.decision_id,
                protocol=protocol_item,
                third_party=third_party,
                task_id=effective_task_id,
            )
            for protocol_item, decision in zip(protocols, preflight_decisions, strict=True)
            if decision.allowed
        )
        context = contexts[0]
        execution_gate = (
            _MultiProtocolExecutionGate(self._gate, contexts)
            if len(contexts) > 1
            else self._gate
        )
        executor = (
            self._executor
            if len(contexts) == 1
            else SubprocessExecutor(execution_gate, self._limits)
        )
        process = await executor.execute(command, context=context)
        parsed: ParseResult | None = None
        parse_error: str | None = None
        try:
            parsed = self._adapter.parse_output(
                process, source_name=f"nmap-{effective_task_id}-attempt-{attempt}.xml"
            )
        except ScanParseError as exc:
            parse_error = str(exc)
        return NmapExecutionResult(
            preflight_decision=preflight,
            process=process,
            parsed=parsed,
            parse_error=parse_error,
            task_id=effective_task_id,
            tool_version=availability.version,
            resolved_targets=resolved_targets,
            preflight_decisions=tuple(preflight_decisions),
            preflight_protocols=protocols,
        )

    async def run_quick_tcp(
        self,
        *,
        engagement_id: str,
        target: str,
        third_party: bool | None,
        task_id: str | None = None,
        attempt: int = 1,
        scripts: str | None = None,
        ports: str | None = None,
        timing: str | None = None,
        retries: int | str | None = None,
        service_version: bool | None = None,
        default_scripts: bool | None = None,
        os_detection: bool | None = None,
        arp_discovery: bool | None = None,
        host_timeout: str | None = None,
        scan_delay: str | None = None,
        max_rate: int | str | None = None,
        source_port: int | str | None = None,
        additional_args: str | None = None,
    ) -> NmapExecutionResult:
        """Backward-compatible entry point for the original quick TCP profile."""
        return await self.run_discovery_profile(
            engagement_id=engagement_id,
            target=target,
            profile="quick_tcp",
            third_party=third_party,
            task_id=task_id,
            attempt=attempt,
            scripts=scripts,
            ports=ports,
            timing=timing,
            retries=retries,
            service_version=service_version,
            default_scripts=default_scripts,
            os_detection=os_detection,
            arp_discovery=arp_discovery,
            host_timeout=host_timeout,
            scan_delay=scan_delay,
            max_rate=max_rate,
            source_port=source_port,
            additional_args=additional_args,
        )

    async def run_service_detection(
        self,
        *,
        engagement_id: str,
        target: str,
        ports: tuple[int, ...] | list[int],
        third_party: bool | None,
        task_id: str,
        attempt: int = 1,
        resolved_targets: tuple[str, ...] = (),
    ) -> NmapServiceDetectionResult:
        """Fingerprint only discovered ports with independent Scope checks.

        Each requested port gets its own persisted preflight decision. Only
        allowed ports are included in the Nmap argv, and the composite execution
        gate revalidates every included port immediately before process launch.
        """
        if not task_id or len(task_id) > 36:
            raise ValueError("Service detection requires a valid task ID.")
        if not 1 <= attempt <= 10:
            raise ValueError("Nmap task attempt must be between 1 and 10.")
        normalized_target = self._adapter.normalize_target(target)
        try:
            ipaddress.ip_network(normalized_target, strict=False)
            is_hostname = False
        except ValueError:
            is_hostname = True
        if is_hostname and not resolved_targets:
            try:
                records = await asyncio.to_thread(
                    socket.getaddrinfo,
                    normalized_target,
                    None,
                    socket.AF_UNSPEC,
                    socket.SOCK_STREAM,
                )
            except OSError as exc:
                raise ExecutionDenied(
                    f"Could not resolve Nmap target hostname {normalized_target!r}: {exc}"
                ) from exc
            addresses = set()
            for record in records:
                try:
                    addresses.add(str(ipaddress.ip_address(record[4][0])))
                except ValueError:
                    continue
            if not addresses:
                raise ExecutionDenied(
                    f"Nmap target hostname {normalized_target!r} has no usable IP addresses."
                )
            if len(addresses) > 256:
                raise ExecutionDenied(
                    "Nmap target hostname resolved to more than 256 IP addresses."
                )
            resolved_targets = tuple(sorted(addresses))
        if not is_hostname and resolved_targets:
            raise ValueError("Resolved addresses can only be used with DNS hostname targets.")
        if not ports or len(ports) > 65535:
            raise ValueError("Service detection requires between 1 and 65535 ports.")
        if any(
            isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            for port in ports
        ):
            raise ValueError("Service detection ports must be integers from 1 to 65535.")
        normalized_ports = tuple(sorted(set(ports)))
        if len(normalized_ports) != len(ports):
            raise ValueError("Service detection ports must be unique.")

        availability = await self._adapter.detect()
        if not availability.available or availability.executable_path is None:
            raise ToolUnavailable(availability.reason)
        if availability.version is None or availability.version_supported is False:
            raise ToolUnavailable(
                "Nmap version could not be verified or is below the supported minimum: "
                + availability.reason
            )

        preflight_decisions: list[ScopeDecision] = []
        allowed_ports: list[int] = []
        denied_ports: list[tuple[int, str]] = []
        for port in normalized_ports:
            request = ScopeRequest(
                engagement_id=engagement_id,
                target=normalized_target,
                action=ScopeAction.ACTIVE_SCANNING,
                port=port,
                protocol="tcp",
                third_party=third_party,
            )
            decision = await asyncio.to_thread(
                record_scope_decision,
                request,
                created_by=self._actor,
                task_id=task_id,
            )
            preflight_decisions.append(decision)
            if decision.allowed:
                allowed_ports.append(port)
            else:
                denied_ports.append((port, decision.reason))

        if not allowed_ports:
            return NmapServiceDetectionResult(
                preflight_decisions=tuple(preflight_decisions),
                process=None,
                parsed=None,
                parse_error=None,
                task_id=task_id,
                tool_version=availability.version,
                authorized_ports=(),
                denied_ports=tuple(denied_ports),
            )

        command_options = {
            "target": normalized_target,
            "ports": tuple(allowed_ports),
            "executable_path": availability.executable_path,
        }
        if resolved_targets:
            command_options["resolved_targets"] = ",".join(resolved_targets)
        command = self._adapter.build_service_detection_command(**command_options)
        contexts = tuple(
            ExecutionContext(
                engagement_id=engagement_id,
                target=normalized_target,
                action=ScopeAction.ACTIVE_SCANNING.value,
                scope_decision_id=decision.decision_id,
                port=port,
                protocol="tcp",
                third_party=third_party,
                task_id=task_id,
            )
            for port, decision in zip(
                normalized_ports, preflight_decisions, strict=True
            )
            if decision.allowed
        )
        composite_gate = _MultiPortExecutionGate(self._gate, contexts)
        executor = SubprocessExecutor(composite_gate, self._limits)
        process = await executor.execute(command, context=contexts[0])
        parsed: ParseResult | None = None
        parse_error: str | None = None
        try:
            parsed = self._adapter.parse_output(
                process,
                source_name=(
                    f"nmap-service-detection-{task_id}-attempt-{attempt}.xml"
                ),
            )
        except ScanParseError as exc:
            parse_error = str(exc)
        return NmapServiceDetectionResult(
            preflight_decisions=tuple(preflight_decisions),
            process=process,
            parsed=parsed,
            parse_error=parse_error,
            task_id=task_id,
            tool_version=availability.version,
            authorized_ports=tuple(allowed_ports),
            denied_ports=tuple(denied_ports),
        )
