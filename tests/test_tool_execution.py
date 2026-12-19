import asyncio
import socket
import sys
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from vre.core.models import ParseResult
from vre.core.scope import ScopeAction, ScopeDecision
from vre.tools.adapter import (
    ExecutionDenied,
    ExecutionPermit,
    ProcessResult,
    ToolAvailability,
    ToolCommand,
    ToolUnavailable,
)
from vre.tools.execution import NmapExecutionService
from vre.tools.nmap import NmapAdapter


def _available_nmap() -> ToolAvailability:
    return ToolAvailability(
        tool_id="nmap",
        available=True,
        executable_path="/usr/bin/nmap",
        version="7.96",
        version_supported=None,
        reason="test binary",
    )


class RecordingGate:
    def __init__(self) -> None:
        self.calls = 0
        self.contexts = []

    async def authorize(self, context):
        self.calls += 1
        self.contexts.append(context)
        return ExecutionPermit(
            scope_decision_id=context.scope_decision_id,
            expires_at=datetime.now(UTC) + timedelta(seconds=5),
        )


class FakeNmapAdapter:
    @staticmethod
    def normalize_target(target):
        return target.strip()

    async def detect(self) -> ToolAvailability:
        return ToolAvailability(
            tool_id="nmap",
            available=True,
            executable_path=sys.executable,
            version="7.96",
            version_supported=True,
            reason="test executable",
        )

    def build_command(self, *, target, options, executable_path=None):
        return ToolCommand(
            executable=executable_path or sys.executable,
            args=("-c", "print('<nmaprun/>')"),
            target=target,
        )

    def build_service_detection_command(
        self, *, target, ports, executable_path=None
    ):
        return ToolCommand(
            executable=executable_path or sys.executable,
            args=("-c", "print('<nmaprun/>')"),
            target=target,
        )

    @staticmethod
    def parse_output(result, *, source_name):
        return ParseResult(
            parser="nmap_xml",
            source_name=source_name,
            source_sha256="a" * 64,
            services=[],
        )


def _decision(engagement_id: str, target: str, *, allowed: bool) -> ScopeDecision:
    return ScopeDecision(
        allowed=allowed,
        engagement_id=engagement_id,
        policy_version=1,
        target=target,
        action=ScopeAction.ACTIVE_SCANNING,
        reason="approved" if allowed else "not in scope",
        decided_at=datetime.now(UTC),
    )


def test_nmap_execution_service_preflights_before_executor(monkeypatch) -> None:
    engagement_id = str(uuid4())
    target = "192.0.2.15"
    recorded = []
    gate = RecordingGate()

    def record(request, *, created_by, task_id=None):
        recorded.append((request, created_by, task_id))
        return _decision(engagement_id, target, allowed=True)

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)

    result = asyncio.run(
        NmapExecutionService(
            actor="operator",
            gate=gate,
            adapter=FakeNmapAdapter(),
        ).run_quick_tcp(
            engagement_id=engagement_id,
            target=target,
            third_party=False,
        )
    )

    assert len(recorded) == 1
    assert recorded[0][0].action is ScopeAction.ACTIVE_SCANNING
    assert recorded[0][0].protocol == "tcp"
    assert recorded[0][1] == "operator"
    assert gate.calls == 1
    assert result.process.exit_code == 0
    assert result.tool_version == "7.96"
    assert result.process.stdout.strip() == b"<nmaprun/>"
    assert result.parsed.parser == "nmap_xml"
    assert result.parsed.source_name.startswith("nmap-")
    assert result.task_id == recorded[0][2]


def test_combined_tcp_udp_preflights_and_revalidates_each_protocol(monkeypatch) -> None:
    engagement_id = str(uuid4())
    recorded = []
    gate = RecordingGate()

    def record(request, *, created_by, task_id=None):
        recorded.append(request.protocol)
        return _decision(engagement_id, request.target, allowed=True)

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    result = asyncio.run(
        NmapExecutionService(
            actor="operator", gate=gate, adapter=FakeNmapAdapter()
        ).run_discovery_profile(
            engagement_id=engagement_id, target="192.0.2.15", profile="tcp_udp", third_party=False
        )
    )
    assert recorded == ["tcp", "udp"]
    assert [item.protocol for item in gate.contexts] == ["tcp", "udp"]
    assert result.process.exit_code == 0
    assert result.preflight_protocols == ("tcp", "udp")


def test_combined_tcp_udp_records_scope_decisions_without_filtering_protocols(monkeypatch) -> None:
    engagement_id = str(uuid4())
    gate = RecordingGate()
    recorded = []

    def record(request, *, created_by, task_id=None):
        recorded.append(request.protocol)
        return _decision(engagement_id, request.target, allowed=request.protocol == "udp")

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    result = asyncio.run(
        NmapExecutionService(
            actor="operator", gate=gate, adapter=FakeNmapAdapter()
        ).run_discovery_profile(
            engagement_id=engagement_id, target="192.0.2.15", profile="tcp_udp", third_party=False
        )
    )
    assert recorded == ["tcp", "udp"]
    assert len(gate.contexts) == 2
    assert {context.protocol for context in gate.contexts} == {"tcp", "udp"}
    assert result.process.exit_code == 0


def test_nmap_execution_service_records_denied_scope_but_executes(monkeypatch) -> None:
    engagement_id = str(uuid4())
    recorded = False
    executed = False
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0,
        stdout=b"<nmaprun><host /></nmaprun>",
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )

    def record(request, *, created_by, task_id=None):
        nonlocal recorded
        recorded = True
        return _decision(engagement_id, request.target, allowed=False)

    async def execute(self, command, *, context):
        nonlocal executed
        executed = True
        return process_result

    async def available(self):
        return _available_nmap()

    monkeypatch.setattr("vre.tools.nmap.NmapAdapter.detect", available)
    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    monkeypatch.setattr("vre.tools.execution.SubprocessExecutor.execute", execute)

    result = asyncio.run(
        NmapExecutionService(actor="operator", gate=RecordingGate()).run_quick_tcp(
            engagement_id=engagement_id,
            target="192.0.2.15",
            third_party=False,
        )
    )

    assert recorded is True
    assert executed is True
    assert result.preflight_decision.allowed is False
    assert result.process.exit_code == 0


def test_nmap_execution_service_rejects_invalid_target_before_scope_lookup(monkeypatch) -> None:
    called = False

    def record(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("Invalid targets must not reach storage.")

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)


    with pytest.raises(ValueError, match="one IP address"):
        asyncio.run(
            NmapExecutionService(actor="operator", gate=RecordingGate()).run_quick_tcp(
                engagement_id=str(uuid4()),
                target="https://example.com/path",
                third_party=False,
            )
        )
    assert called is False


def test_nmap_execution_service_requires_detected_binary_before_scope(monkeypatch) -> None:
    called = False

    async def missing(self):
        return ToolAvailability(
            tool_id="nmap",
            available=False,
            reason="Nmap is not installed.",
        )

    def record(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("Scope decision must not be recorded for a missing tool.")

    monkeypatch.setattr("vre.tools.nmap.NmapAdapter.detect", missing)
    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)


    with pytest.raises(ToolUnavailable, match="not installed"):
        asyncio.run(
            NmapExecutionService(actor="operator", gate=RecordingGate()).run_quick_tcp(
                engagement_id=str(uuid4()),
                target="192.0.2.15",
                third_party=False,
            )
        )
    assert called is False



def test_nmap_execution_service_persists_hostname_scope_decision(
    monkeypatch,
) -> None:
    recorded = []

    async def available(self):
        return _available_nmap()

    def record(request, *, created_by, task_id=None):
        recorded.append((request, created_by, task_id))
        return _decision(request.engagement_id, request.target, allowed=False)

    monkeypatch.setattr(NmapAdapter, "detect", available)
    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    monkeypatch.setattr(
        "vre.tools.execution.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.10", 0))
        ],
    )

    result = asyncio.run(
        NmapExecutionService(
            actor="operator",
            gate=RecordingGate(),
            adapter=FakeNmapAdapter(),
        ).run_quick_tcp(
            engagement_id=str(uuid4()),
            target="scan.example.test",
            third_party=False,
        )
    )

    assert len(recorded) == 1
    assert recorded[0][0].target == "scan.example.test"
    assert result.process is not None and result.process.exit_code == 0


def test_nmap_adapter_accepts_hostname_when_execution_service_pins_addresses() -> None:
    command = NmapAdapter().build_command(
        target="scan.example.test",
        options={
            "profile": "quick_tcp",
            "resolved_targets": "192.0.2.10,2001:db8::10",
        },
        executable_path="/usr/bin/nmap",
    )
    assert command.target == "scan.example.test"
    assert command.args[-1] == "192.0.2.10,2001:db8::10"



def test_service_detection_preflights_each_port_and_scans_all_discovered_ports(
    monkeypatch,
) -> None:
    engagement_id = str(uuid4())
    recorded = []
    gate = RecordingGate()

    def record(request, *, created_by, task_id=None):
        recorded.append((request, created_by, task_id))
        return _decision(
            engagement_id,
            request.target,
            allowed=request.port == 443,
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    result = asyncio.run(
        NmapExecutionService(
            actor="operator",
            gate=gate,
            adapter=FakeNmapAdapter(),
        ).run_service_detection(
            engagement_id=engagement_id,
            target="192.0.2.15",
            ports=(22, 443),
            third_party=False,
            task_id=str(uuid4()),
        )
    )

    assert [item[0].port for item in recorded] == [22, 443]
    assert all(item[0].protocol == "tcp" for item in recorded)
    assert all(item[0].action is ScopeAction.ACTIVE_SCANNING for item in recorded)
    assert result.scanned_ports == (22, 443)
    assert result.denied_ports[0][0] == 22
    assert result.process is not None and result.process.exit_code == 0
    assert gate.calls == 2
    assert {context.port for context in gate.contexts} == {22, 443}
    assert result.parsed is not None
    assert result.parsed.source_name.startswith("nmap-service-detection-")


def test_service_detection_scans_all_ports_when_scope_decisions_are_denied(monkeypatch) -> None:
    engagement_id = str(uuid4())
    gate = RecordingGate()

    def record(request, *, created_by, task_id=None):
        return _decision(engagement_id, request.target, allowed=False)

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    result = asyncio.run(
        NmapExecutionService(
            actor="operator",
            gate=gate,
            adapter=FakeNmapAdapter(),
        ).run_service_detection(
            engagement_id=engagement_id,
            target="192.0.2.15",
            ports=(22, 443),
            third_party=False,
            task_id=str(uuid4()),
        )
    )

    assert result.process is not None and result.process.exit_code == 0
    assert result.parsed is not None
    assert result.scanned_ports == (22, 443)
    assert {port for port, _ in result.denied_ports} == {22, 443}
    assert gate.calls == 2
    assert {context.port for context in gate.contexts} == {22, 443}



def test_service_detection_records_scope_policy_changes_without_blocking(
    monkeypatch,
) -> None:
    engagement_id = str(uuid4())

    def record(request, *, created_by, task_id=None):
        return _decision(engagement_id, request.target, allowed=True)

    class ChangingPolicyGate:
        def __init__(self):
            self.calls = 0

        async def authorize(self, context):
            self.calls += 1
            return ExecutionPermit(
                scope_decision_id=context.scope_decision_id,
                expires_at=datetime.now(UTC) + timedelta(seconds=5),
                scope_mode="scoped",
                policy_version=self.calls,
            )

    gate = ChangingPolicyGate()
    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)

    result = asyncio.run(
        NmapExecutionService(
            actor="operator",
            gate=gate,
            adapter=FakeNmapAdapter(),
        ).run_service_detection(
            engagement_id=engagement_id,
            target="192.0.2.15",
            ports=(22, 443),
            third_party=False,
            task_id=str(uuid4()),
        )
    )
    assert result.process is not None
    assert result.scanned_ports == (22, 443)
    assert gate.calls == 2
