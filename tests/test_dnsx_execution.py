import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from vre.tools.adapter import ExecutionDenied, ProcessResult, ToolAvailability
from vre.tools.dnsx import DnsxAdapter
from vre.tools.dnsx_execution import DnsxExecutionService


def test_dnsx_execution_persists_scope_decision_before_process_launch(monkeypatch) -> None:
    calls = []
    decision = SimpleNamespace(allowed=True, decision_id="scope-dnsx", reason="allowed")
    monkeypatch.setattr(
        "vre.tools.dnsx_execution.record_scope_decision",
        lambda request, **kwargs: calls.append((request, kwargs)) or decision,
    )

    async def detect(self):
        return ToolAvailability(
            tool_id="dnsx",
            available=True,
            executable_path="/usr/bin/dnsx",
            version="1.3.1",
            version_supported=True,
            reason="ok",
        )

    async def execute(self, command, *, context):
        assert context.scope_decision_id == "scope-dnsx"
        assert command.target == "example.com"
        now = datetime.now(UTC)
        return ProcessResult(
            exit_code=0,
            stdout=b'{"host":"example.com","a":["192.0.2.10"]}',
            stderr=b"",
            started_at=now,
            finished_at=now + timedelta(milliseconds=1),
            duration_seconds=0.001,
        )

    monkeypatch.setattr(DnsxAdapter, "detect", detect)
    monkeypatch.setattr("vre.tools.dnsx_execution.SubprocessExecutor.execute", execute)
    service = DnsxExecutionService(actor="dnsx-test", gate=SimpleNamespace())
    result = asyncio.run(
        service.run(
            engagement_id="00000000-0000-0000-0000-000000000001",
            target="EXAMPLE.com",
            third_party=False,
            task_id="00000000-0000-0000-0000-000000000002",
        )
    )
    assert len(calls) == 1
    assert calls[0][0].target == "example.com"
    assert calls[0][0].action.value == "low_impact_discovery"
    assert result.observations[0].a == ("192.0.2.10",)


def test_dnsx_execution_refuses_a_denied_scope_decision(monkeypatch) -> None:
    decision = SimpleNamespace(allowed=False, decision_id="scope-denied", reason="outside")
    monkeypatch.setattr(
        "vre.tools.dnsx_execution.record_scope_decision",
        lambda request, **kwargs: decision,
    )

    async def detect(self):
        return ToolAvailability(
            tool_id="dnsx",
            available=True,
            executable_path="/usr/bin/dnsx",
            version="1.3.1",
            version_supported=True,
            reason="ok",
        )

    monkeypatch.setattr(DnsxAdapter, "detect", detect)
    service = DnsxExecutionService(actor="dnsx-test", gate=SimpleNamespace())
    with pytest.raises(ExecutionDenied, match="Scope decision denied"):
        asyncio.run(
            service.run(
                engagement_id="00000000-0000-0000-0000-000000000001",
                target="example.com",
                third_party=False,
                task_id="00000000-0000-0000-0000-000000000002",
            )
        )
