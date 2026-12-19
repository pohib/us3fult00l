from __future__ import annotations

import asyncio
import json
import socket
import sys
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from vre.core.scope import ScopeAction, ScopeDecision
from vre.tools.adapter import (
    ExecutionDenied,
    ExecutionPermit,
    ProcessResult,
    ToolAvailability,
)
from vre.tools.httpx import HttpxAdapter
from vre.tools.httpx_execution import HttpxExecutionService


class RecordingGate:
    def __init__(self) -> None:
        self.contexts = []

    async def authorize(self, context):
        self.contexts.append(context)
        return ExecutionPermit(
            scope_decision_id=context.scope_decision_id,
            expires_at=datetime.now(UTC) + timedelta(seconds=5),
        )


class FakeHttpxAdapter(HttpxAdapter):
    async def detect(self):
        return ToolAvailability(
            tool_id="httpx", available=True, executable_path=sys.executable,
            version="1.6.0", version_supported=True, reason="test binary",
        )

    def build_command(self, *, target, executable_path=None, resolved_targets=None):
        from vre.tools.adapter import ToolCommand
        observation = {
            "url": target, "status_code": 200, "title": "Example",
            "webserver": "test-server", "content_type": "text/html",
            "tech": ["Python"],
        }
        if resolved_targets:
            observation["host_ip"] = resolved_targets[0]
        return ToolCommand(
            executable=executable_path or sys.executable,
            args=("-c", "print(" + repr(json.dumps(observation)) + ")"),
            target=target,
        )


def _decision(engagement_id: str, target: str, *, allowed: bool) -> ScopeDecision:
    return ScopeDecision(
        allowed=allowed,
        engagement_id=engagement_id,
        policy_version=1,
        target=target,
        action=ScopeAction.LOW_IMPACT_DISCOVERY,
        reason="approved" if allowed else "not in scope",
        decided_at=datetime.now(UTC),
    )


def test_httpx_adapter_uses_unambiguous_projectdiscovery_binary_name() -> None:
    assert HttpxAdapter().binary_name == "pd-httpx"


def test_httpx_target_normalization_and_hostname_pinning() -> None:
    assert HttpxAdapter.normalize_target("https://192.0.2.20") == (
        "https://192.0.2.20/", 443, "https"
    )
    assert HttpxAdapter.normalize_target("http://[2001:db8::20]:8080") == (
        "http://[2001:db8::20]:8080/", 8080, "http"
    )
    assert HttpxAdapter.normalize_target("https://Example.Test.") == (
        "https://example.test/", 443, "https"
    )
    adapter = HttpxAdapter()
    command = adapter.build_command(
        target="https://example.test",
        resolved_targets=("192.0.2.20", "2001:db8::20"),
    )
    assert command.target == "https://example.test/"
    assert "-u" not in command.args
    assert "-no-stdin" not in command.args
    assert "-ip" in command.args
    assert command.stdin_data == (
        b'{"target":"https://example.test/","ip":"192.0.2.20"}\n'
        b'{"target":"https://example.test/","ip":"2001:db8::20"}\n'
    )
    for target in (
        "https://192.0.2.20/path", "https://user@192.0.2.20",
        "https://192.0.2.20/?q=1", "file:///etc/passwd", "https://bad host.test",
    ):
        with pytest.raises(ValueError):
            HttpxAdapter.normalize_target(target)
    with pytest.raises(ValueError, match="requires pinned"):
        adapter.build_command(target="https://example.test")

def test_httpx_command_is_bounded_and_disables_redirects() -> None:
    command = HttpxAdapter().build_command(target="https://192.0.2.20")
    assert command.target == "https://192.0.2.20/"
    assert "-fr" not in command.args
    assert "-retries" in command.args
    assert command.args[command.args.index("-retries") + 1] == "0"
    assert command.args[command.args.index("-x") + 1] == "GET"
    assert {"-sc", "-title", "-server", "-ct", "-td", "-no-stdin"} <= set(command.args)
    assert command.args[command.args.index("-threads") + 1] == "1"
    assert command.args[command.args.index("-rstr") + 1] == "1048576"
    assert command.args[command.args.index("-rsts") + 1] == "1048576"
    assert command.environment["NO_PROXY"] == "*"
    assert command.environment["no_proxy"] == "*"
    assert command.environment["HTTP_PROXY"] == ""
    assert command.environment["HTTPS_PROXY"] == ""


def test_httpx_parser_discards_other_origins_and_rejects_malformed_jsonl() -> None:
    adapter = HttpxAdapter()
    now = datetime.now(UTC)
    process = ProcessResult(
        exit_code=0,
        stdout=(
            json.dumps({"url": "https://192.0.2.20/", "status_code": 200}) + "\n"
            + json.dumps({"url": "https://192.0.2.21/", "status_code": 200}) + "\n"
        ).encode(),
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    parsed = adapter.parse_output(process, target="https://192.0.2.20")
    assert len(parsed) == 1
    assert parsed[0].status_code == 200
    hostname_output = ProcessResult(
        exit_code=0,
        stdout=(
            json.dumps(
                {"url": "https://example.test/", "host_ip": "192.0.2.20", "status_code": 200}
            ) + "\n"
            + json.dumps(
                {"url": "https://example.test/", "host_ip": "127.0.0.1", "status_code": 200}
            ) + "\n"
            + json.dumps(
                {"url": "https://example.test/", "host_ip": "2001:db8::20", "status_code": 204}
            ) + "\n"
        ).encode(),
        stderr=b"",
        started_at=now,
        finished_at=now + timedelta(milliseconds=1),
        duration_seconds=0.001,
    )
    pinned = adapter.parse_output(
        hostname_output, target="https://example.test",
        resolved_targets=("192.0.2.20", "2001:db8::20"),
    )
    assert len(pinned) == 2
    assert {item.host_ip for item in pinned} == {"192.0.2.20", "2001:db8::20"}
    assert {item.status_code for item in pinned} == {200, 204}
    malformed = process.model_copy(update={"stdout": b"{broken}\n"})
    with pytest.raises(ValueError, match="Invalid HTTPX JSONL"):
        adapter.parse_output(malformed, target="https://192.0.2.20")

def test_httpx_execution_persists_scope_and_rechecks_before_launch(monkeypatch) -> None:
    engagement_id = str(uuid4())
    target = "https://192.0.2.20/"
    task_id = str(uuid4())
    recorded = []

    def record(request, *, created_by, task_id=None):
        recorded.append((request, created_by, task_id))
        return _decision(engagement_id, target, allowed=True)

    monkeypatch.setattr("vre.tools.httpx_execution.record_scope_decision", record)
    gate = RecordingGate()
    result = asyncio.run(
        HttpxExecutionService(
            actor="operator",
            gate=gate,
            adapter=FakeHttpxAdapter(),
        ).run(
            engagement_id=engagement_id,
            target=target,
            third_party=False,
            task_id=task_id,
        )
    )
    assert len(recorded) == 1
    request, actor, recorded_task = recorded[0]
    assert request.action is ScopeAction.LOW_IMPACT_DISCOVERY
    assert request.port == 443
    assert request.protocol == "https"
    assert actor == "operator"
    assert recorded_task == task_id
    assert len(gate.contexts) == 1
    assert gate.contexts[0].target == target
    assert gate.contexts[0].port == 443
    assert result.observations[0].status_code == 200


def test_httpx_hostname_execution_pins_all_dns_answers_and_scope_checks_them(monkeypatch) -> None:
    engagement_id = str(uuid4())
    target = "https://scanner.example.test/"
    task_id = str(uuid4())
    recorded = []
    monkeypatch.setattr(
        "vre.tools.httpx_execution.socket.getaddrinfo",
        lambda *args: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.20", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::20", 443, 0, 0)),
        ],
    )
    def record(request, *, created_by, task_id=None):
        recorded.append((request, created_by, task_id))
        return _decision(engagement_id, request.target, allowed=True)
    monkeypatch.setattr("vre.tools.httpx_execution.record_scope_decision", record)
    gate = RecordingGate()
    result = asyncio.run(
        HttpxExecutionService(
            actor="operator", gate=gate, adapter=FakeHttpxAdapter()
        ).run(
            engagement_id=engagement_id, target=target,
            third_party=False, task_id=task_id,
        )
    )
    assert result.resolved_targets == ("192.0.2.20", "2001:db8::20")
    assert [item[0].target for item in recorded] == [
        target, "192.0.2.20", "2001:db8::20"
    ]
    assert [item[0].port for item in recorded] == [443, 443, 443]
    assert [item[0].protocol for item in recorded] == ["https", "https", "https"]
    assert [item[2] for item in recorded] == [task_id, task_id, task_id]
    assert [item.target for item in gate.contexts] == [
        target, "192.0.2.20", "2001:db8::20"
    ]
    assert result.observations[0].host_ip == "192.0.2.20"
    assert len(result.preflight_decisions) == 3


def test_httpx_hostname_execution_denies_any_unscoped_dns_address(monkeypatch) -> None:
    engagement_id = str(uuid4())
    task_id = str(uuid4())
    calls = []
    monkeypatch.setattr(
        "vre.tools.httpx_execution.socket.getaddrinfo",
        lambda *args: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.20", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ],
    )
    def record(request, *, created_by, task_id=None):
        calls.append(request.target)
        return _decision(
            engagement_id, request.target,
            allowed=request.target != "127.0.0.1",
        )
    monkeypatch.setattr("vre.tools.httpx_execution.record_scope_decision", record)
    gate = RecordingGate()
    with pytest.raises(ExecutionDenied, match="127.0.0.1.*not in Scope"):
        asyncio.run(
            HttpxExecutionService(
                actor="operator", gate=gate, adapter=FakeHttpxAdapter()
            ).run(
                engagement_id=engagement_id, target="https://scanner.example.test",
                third_party=False, task_id=task_id,
            )
        )
    assert "127.0.0.1" in calls
    assert gate.contexts == []


def test_httpx_execution_stops_when_preflight_scope_denies(monkeypatch) -> None:
    engagement_id = str(uuid4())
    target = "http://192.0.2.20/"
    task_id = str(uuid4())

    def record(request, *, created_by, task_id=None):
        return _decision(engagement_id, target, allowed=False)

    monkeypatch.setattr("vre.tools.httpx_execution.record_scope_decision", record)
    gate = RecordingGate()
    with pytest.raises(ExecutionDenied, match="not in scope"):
        asyncio.run(
            HttpxExecutionService(
                actor="operator",
                gate=gate,
                adapter=FakeHttpxAdapter(),
            ).run(
                engagement_id=engagement_id,
                target=target,
                third_party=False,
                task_id=task_id,
            )
        )
    assert gate.contexts == []



def test_httpx_applies_saved_origin_probe_profile(tmp_path) -> None:
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    capability = create_default_tool_registry().get("httpx")
    assert capability is not None
    store = ToolOptionProfileStore(tmp_path / "profiles.json")
    store.save_profile(capability, {
        "status_code": False, "title": False, "webserver": True,
        "content_type": False, "technologies": True, "host_ip": True,
        "method": "HEAD", "timeout": 20, "threads": 3,
        "retries": 2, "rate_limit": 15,
    })
    command = HttpxAdapter(profile_store=store).build_command(target="https://192.0.2.20")
    assert command.args[command.args.index("-x") + 1] == "HEAD"
    assert "-sc" not in command.args and "-title" not in command.args
    assert "-server" in command.args and "-td" in command.args
    assert command.args[command.args.index("-timeout") + 1] == "20"
    assert command.args[command.args.index("-threads") + 1] == "3"
    assert command.args[command.args.index("-retries") + 1] == "2"
    assert command.args[command.args.index("-rate-limit") + 1] == "15"
    assert "-fr" not in command.args
