from datetime import UTC, datetime
from uuid import uuid4

import pytest

from vre.core.models import ParseResult
from vre.core.scope import ScopeAction, ScopeDecision
from vre.tools.adapter import ExecutionDenied, ProcessResult, ToolAvailability, ToolUnavailable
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
    async def authorize(self, context):
        raise AssertionError("The mocked executor must own gate invocation.")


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
    executed = []

    def record(request, *, created_by, task_id=None):
        recorded.append((request, created_by, task_id))
        return _decision(engagement_id, target, allowed=True)

    async def execute(self, command, *, context):
        executed.append((command, context))
        assert context.scope_decision_id == recorded[0][0].model_dump().get(
            "decision_id", context.scope_decision_id
        )
        return ProcessResult(
            exit_code=0,
            stdout=b"<nmaprun></nmaprun>",
            stderr=b"",
            started_at=datetime.now(UTC),
            finished_at=datetime.now(UTC),
            duration_seconds=0.01,
        )

    monkeypatch.setattr("vre.tools.nmap.NmapAdapter.detect", lambda self: _available_nmap())
    monkeypatch.setattr("vre.tools.nmap.NmapAdapter.detect", lambda self: _available_nmap())
    monkeypatch.setattr("vre.tools.nmap.NmapAdapter.detect", lambda self: _available_nmap())
    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    monkeypatch.setattr("vre.tools.execution.SubprocessExecutor.execute", execute)
    monkeypatch.setattr(
        "vre.tools.nmap.NmapAdapter.parse_output",
        lambda result, source_name: ParseResult(
            parser="nmap_xml",
            source_name=source_name,
            source_sha256="a" * 64,
            services=[],
        ),
    )

    import asyncio

    result = asyncio.run(
        NmapExecutionService(actor="operator", gate=RecordingGate()).run_quick_tcp(
            engagement_id=engagement_id,
            target=target,
            third_party=False,
        )
    )

    assert len(recorded) == 1
    assert recorded[0][0].action is ScopeAction.ACTIVE_SCANNING
    assert recorded[0][0].protocol == "tcp"
    assert recorded[0][1] == "operator"
    assert len(executed) == 1
    assert executed[0][0].target == target
    assert executed[0][0].executable == "/usr/bin/nmap"
    assert result.parsed.parser == "nmap_xml"
    assert result.parsed.source_name.startswith("nmap-")
    assert result.task_id == recorded[0][2]


def test_nmap_execution_service_does_not_execute_denied_target(monkeypatch) -> None:
    engagement_id = str(uuid4())
    recorded = False
    executed = False

    def record(request, *, created_by, task_id=None):
        nonlocal recorded
        recorded = True
        return _decision(engagement_id, request.target, allowed=False)

    async def execute(self, command, *, context):
        nonlocal executed
        executed = True
        raise AssertionError("Denied targets must never reach the executor.")

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)
    monkeypatch.setattr("vre.tools.execution.SubprocessExecutor.execute", execute)

    import asyncio

    with pytest.raises(ExecutionDenied, match="not in scope"):
        asyncio.run(
            NmapExecutionService(actor="operator", gate=RecordingGate()).run_quick_tcp(
                engagement_id=engagement_id,
                target="192.0.2.15",
                third_party=False,
            )
        )

    assert recorded is True
    assert executed is False


def test_nmap_execution_service_rejects_invalid_target_before_scope_lookup(monkeypatch) -> None:
    called = False

    def record(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("Invalid targets must not reach storage.")

    monkeypatch.setattr("vre.tools.execution.record_scope_decision", record)

    import asyncio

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

    import asyncio

    with pytest.raises(ToolUnavailable, match="not installed"):
        asyncio.run(
            NmapExecutionService(actor="operator", gate=RecordingGate()).run_quick_tcp(
                engagement_id=str(uuid4()),
                target="192.0.2.15",
                third_party=False,
            )
        )
    assert called is False
