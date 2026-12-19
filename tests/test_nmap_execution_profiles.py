from __future__ import annotations

import asyncio
import socket
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from vre.tools.adapter import ProcessResult, ToolAvailability
from vre.tools.execution import NmapExecutionService
from vre.tools.nmap import NmapAdapter


def test_top_udp_execution_uses_udp_scope_and_expected_argv(monkeypatch) -> None:
    adapter = NmapAdapter()

    async def detect():
        return ToolAvailability(
            tool_id="nmap",
            available=True,
            executable_path="/usr/bin/nmap",
            version="7.99",
            version_supported=True,
            reason="detected",
        )

    monkeypatch.setattr(adapter, "detect", detect)
    recorded = []

    def record_decision(request, *, created_by, task_id):
        recorded.append((request, created_by, task_id))
        return SimpleNamespace(
            allowed=True,
            decision_id="scope-decision-1",
            reason="authorized",
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0,
        stdout=b"<nmaprun><host /></nmaprun>",
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    executions = []

    class FakeExecutor:
        async def execute(self, command, *, context):
            executions.append((command, context))
            return process_result

    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    service._executor = FakeExecutor()

    result = asyncio.run(
        service.run_discovery_profile(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="192.0.2.10",
            profile="top_udp",
            third_party=False,
            task_id="12345678-1234-5678-1234-567812345679",
        )
    )

    assert result.parsed is not None
    assert len(recorded) == 1
    request, actor, task_id = recorded[0]
    assert request.protocol == "udp"
    assert request.port is None
    assert actor == "profile-test"
    assert task_id == "12345678-1234-5678-1234-567812345679"
    command, context = executions[0]
    assert command.args == (
        "-sU",
        "-sV",
        "--version-light",
        "-T2",
        "--max-retries",
        "2",
        "--top-ports",
        "100",
        "-oX",
        "-",
        "--reason",
        "192.0.2.10",
    )
    assert context.protocol == "udp"
    assert context.scope_decision_id == "scope-decision-1"

def test_syn_tcp_execution_uses_tcp_scope_and_syn_argv(monkeypatch) -> None:
    adapter = NmapAdapter()

    async def detect():
        return ToolAvailability(
            tool_id="nmap", available=True, executable_path="/usr/bin/nmap",
            version="7.99", version_supported=True, reason="detected",
        )

    monkeypatch.setattr(adapter, "detect", detect)
    recorded = []

    def record_decision(request, *, created_by, task_id):
        recorded.append((request, created_by, task_id))
        return SimpleNamespace(
            allowed=True, decision_id="scope-decision-syn", reason="authorized"
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0, stdout=b"<nmaprun><host /></nmaprun>", stderr=b"",
        started_at=now, finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    executions = []

    class FakeExecutor:
        async def execute(self, command, *, context):
            executions.append((command, context))
            return process_result

    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    service._executor = FakeExecutor()
    result = asyncio.run(service.run_discovery_profile(
        engagement_id="12345678-1234-5678-1234-567812345678",
        target="192.0.2.10", profile="syn_tcp", third_party=False,
        task_id="12345678-1234-5678-1234-567812345679",
    ))

    assert result.parsed is not None
    request, _, _ = recorded[0]
    assert request.protocol == "tcp"
    command, context = executions[0]
    assert command.args == (
        "-sS", "-T2", "--top-ports", "1000", "-oX", "-", "--reason", "192.0.2.10",
    )
    assert context.protocol == "tcp"


def test_os_detection_execution_uses_tcp_scope_and_os_flag(monkeypatch) -> None:
    _assert_profile_execution(
        monkeypatch, "os_detection", ("-sS", "-T2", "--top-ports", "1000", "-O"), "tcp"
    )


def test_nse_execution_uses_tcp_scope_and_script_selector(monkeypatch) -> None:
    _assert_profile_execution(
        monkeypatch,
        "nse",
        ("-sT", "-T2", "--top-ports", "1000", "--script", "default,safe"),
        "tcp",
    )


def _assert_profile_execution(
    monkeypatch, profile, expected_prefix, protocol, extra_options=None
) -> None:
    adapter = NmapAdapter()
    async def detect():
        return ToolAvailability(
            tool_id="nmap",
            available=True,
            executable_path="/usr/bin/nmap",
            version="7.99",
            version_supported=True,
            reason="detected",
        )
    monkeypatch.setattr(adapter, "detect", detect)
    recorded = []
    def record_decision(request, *, created_by, task_id):
        recorded.append(request)
        return SimpleNamespace(
            allowed=True, decision_id="scope-decision", reason="authorized"
        )
    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0,
        stdout=b"<nmaprun><host /></nmaprun>",
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    executions = []
    class FakeExecutor:
        async def execute(self, command, *, context):
            executions.append((command, context))
            return process_result
    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    service._executor = FakeExecutor()
    result = asyncio.run(
        service.run_discovery_profile(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="192.0.2.10",
            profile=profile,
            third_party=False,
            task_id="12345678-1234-5678-1234-567812345679",
            **(extra_options or {}),
        )
    )
    assert result.parsed is not None
    assert recorded[0].protocol == protocol
    command, context = executions[0]
    assert command.args == (*expected_prefix, "-oX", "-", "--reason", "192.0.2.10")
    assert context.protocol == protocol


def test_full_tcp_execution_uses_tcp_scope_and_all_ports(monkeypatch) -> None:
    adapter = NmapAdapter()

    async def detect():
        return ToolAvailability(
            tool_id="nmap",
            available=True,
            executable_path="/usr/bin/nmap",
            version="7.99",
            version_supported=True,
            reason="detected",
        )

    monkeypatch.setattr(adapter, "detect", detect)
    recorded = []

    def record_decision(request, *, created_by, task_id):
        recorded.append((request, created_by, task_id))
        return SimpleNamespace(
            allowed=True, decision_id="scope-decision-full", reason="authorized"
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0,
        stdout=b"<nmaprun><host /></nmaprun>",
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    executions = []

    class FakeExecutor:
        async def execute(self, command, *, context):
            executions.append((command, context))
            return process_result

    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    service._executor = FakeExecutor()
    result = asyncio.run(
        service.run_discovery_profile(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="192.0.2.10",
            profile="full_tcp",
            third_party=False,
            task_id="12345678-1234-5678-1234-567812345679",
        )
    )

    assert result.parsed is not None
    request, _, _ = recorded[0]
    assert request.protocol == "tcp"
    command, context = executions[0]
    assert command.args == (
        "-sT", "-T2", "-p-", "-oX", "-", "--reason", "192.0.2.10"
    )
    assert context.protocol == "tcp"



def test_cidr_execution_is_bound_to_the_network_scope_target(monkeypatch) -> None:
    adapter = NmapAdapter()

    async def detect():
        return ToolAvailability(
            tool_id="nmap", available=True, executable_path="/usr/bin/nmap",
            version="7.99", version_supported=True, reason="detected",
        )

    monkeypatch.setattr(adapter, "detect", detect)
    recorded = []

    def record_decision(request, *, created_by, task_id):
        recorded.append(request)
        return SimpleNamespace(
            allowed=True, decision_id="scope-cidr", reason="authorized"
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0, stdout=b"<nmaprun><host /></nmaprun>", stderr=b"",
        started_at=now, finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )

    class FakeExecutor:
        async def execute(self, command, *, context):
            assert command.args[-1] == "192.0.2.0/24"
            assert context.target == "192.0.2.0/24"
            return process_result

    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    service._executor = FakeExecutor()
    result = asyncio.run(
        service.run_discovery_profile(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="192.0.2.0/24", profile="top_tcp", third_party=False,
            task_id="12345678-1234-5678-1234-567812345679",
        )
    )

    assert result.parsed is not None
    assert recorded[0].target == "192.0.2.0/24"


def test_hostname_execution_pins_dns_addresses_and_keeps_scope_on_hostname(monkeypatch) -> None:
    adapter = NmapAdapter()

    async def detect():
        return ToolAvailability(
            tool_id="nmap", available=True, executable_path="/usr/bin/nmap",
            version="7.99", version_supported=True, reason="detected",
        )

    monkeypatch.setattr(adapter, "detect", detect)
    monkeypatch.setattr(
        "vre.tools.execution.socket.getaddrinfo",
        lambda *args: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.20", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::20", 0, 0, 0)),
        ],
    )
    recorded = []

    def record_decision(request, *, created_by, task_id):
        recorded.append(request)
        return SimpleNamespace(
            allowed=True, decision_id="scope-hostname", reason="authorized"
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0, stdout=b"<nmaprun><host /></nmaprun>", stderr=b"",
        started_at=now, finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    executions = []

    class FakeExecutor:
        async def execute(self, command, *, context):
            executions.append((command, context))
            return process_result

    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    service._executor = FakeExecutor()
    result = asyncio.run(
        service.run_discovery_profile(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="scanner.example.test", profile="top_tcp", third_party=False,
            task_id="12345678-1234-5678-1234-567812345679",
        )
    )

    assert result.resolved_targets == ("192.0.2.20", "2001:db8::20")
    assert recorded[0].target == "scanner.example.test"
    command, context = executions[0]
    assert command.args[-1] == "192.0.2.20,2001:db8::20"
    assert context.target == "scanner.example.test"


def test_quick_tcp_wrapper_forwards_custom_scan_options(monkeypatch) -> None:
    service = NmapExecutionService(actor="profile-test", gate=object())
    captured = {}

    async def run_profile(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace()

    monkeypatch.setattr(service, "run_discovery_profile", run_profile)
    asyncio.run(
        service.run_quick_tcp(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="192.0.2.10",
            third_party=False,
            ports="22,443",
            timing="T4",
            retries="3",
        )
    )

    assert captured["profile"] == "quick_tcp"
    assert captured["ports"] == "22,443"
    assert captured["timing"] == "T4"
    assert captured["retries"] == "3"


def test_service_detection_reuses_pinned_hostname_addresses(monkeypatch) -> None:
    adapter = NmapAdapter()

    async def detect():
        return ToolAvailability(
            tool_id="nmap", available=True, executable_path="/usr/bin/nmap",
            version="7.99", version_supported=True, reason="detected",
        )

    monkeypatch.setattr(adapter, "detect", detect)
    recorded = []

    def record_decision(request, *, created_by, task_id):
        recorded.append(request)
        return SimpleNamespace(
            allowed=True, decision_id=f"scope-{request.port}", reason="authorized"
        )

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record_decision)
    now = datetime.now(UTC)
    process_result = ProcessResult(
        exit_code=0, stdout=b"<nmaprun><host /></nmaprun>", stderr=b"",
        started_at=now, finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )

    class FakeExecutor:
        async def execute(self, command, *, context):
            assert command.args[-1] == "192.0.2.20,2001:db8::20"
            assert context.target == "scanner.example.test"
            return process_result

    monkeypatch.setattr(
        "vre.tools.execution.SubprocessExecutor",
        lambda *args, **kwargs: FakeExecutor(),
    )
    service = NmapExecutionService(actor="profile-test", gate=object(), adapter=adapter)
    result = asyncio.run(
        service.run_service_detection(
            engagement_id="12345678-1234-5678-1234-567812345678",
            target="scanner.example.test",
            ports=(443,),
            third_party=False,
            task_id="12345678-1234-5678-1234-567812345679",
            resolved_targets=("192.0.2.20", "2001:db8::20"),
        )
    )

    assert result.process is process_result
    assert recorded[0].target == "scanner.example.test"


def test_explicit_native_flags_reach_the_nmap_execution_argv(monkeypatch) -> None:
    _assert_profile_execution(
        monkeypatch,
        "top_tcp",
        ("-sT", "-T2", "--top-ports", "1000", "-sV", "-sC", "-O"),
        "tcp",
        extra_options={
            "service_version": True,
            "default_scripts": True,
            "os_detection": True,
        },
    )

def test_nmap_execution_service_forwards_arp_discovery_and_host_timeout(monkeypatch):
    _assert_profile_execution(
        monkeypatch,
        "top_tcp",
        (
            "-sT", "-T2", "--top-ports", "1000",
            "--host-timeout", "2m", "-PR",
        ),
        "tcp",
        extra_options={"arp_discovery": True, "host_timeout": "2m"},
    )



def test_advanced_nmap_tuning_options_reach_the_execution_argv(monkeypatch) -> None:
    _assert_profile_execution(
        monkeypatch,
        "top_tcp",
        (
            "-sT", "-T2", "--top-ports", "1000",
            "--host-timeout", "2m", "--scan-delay", "250ms",
            "--max-rate", "120", "-g", "53000",
            "--data-length", "24", "--ttl", "64",
        ),
        "tcp",
        extra_options={
            "host_timeout": "2m",
            "scan_delay": "250ms",
            "max_rate": 120,
            "source_port": 53000,
            "additional_args": '["--data-length","24","--ttl","64"]',
        },
    )
