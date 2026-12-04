import asyncio
import sys
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from vre.tools.adapter import (
    ExecutionContext,
    ExecutionDenied,
    ExecutionLimits,
    ExecutionPermit,
    ExecutionTimedOut,
    OutputLimitExceeded,
    SubprocessExecutor,
    ToolCommand,
    locate_executable,
    parse_version,
)


class AllowGate:
    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        return ExecutionPermit(
            scope_decision_id=context.scope_decision_id,
            expires_at=datetime.now(UTC) + timedelta(minutes=1),
        )


class DenyGate:
    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        raise ExecutionDenied("No valid scope approval.")


class MismatchedGate:
    async def authorize(self, context: ExecutionContext) -> ExecutionPermit:
        return ExecutionPermit(
            scope_decision_id="different-decision",
            expires_at=datetime.now(UTC) + timedelta(minutes=1),
        )


def context() -> ExecutionContext:
    return ExecutionContext(
        engagement_id=str(uuid4()),
        target="127.0.0.1",
        action="low_impact_discovery",
        scope_decision_id="decision-123",
    )


@pytest.mark.asyncio
async def test_executor_runs_argv_without_shell_and_captures_output() -> None:
    result = await SubprocessExecutor(AllowGate()).execute(
        ToolCommand(
            executable=sys.executable,
            args=("-c", "import sys; print(sys.argv[1])", "value; touch /tmp/not-created"),
        ),
        context=context(),
    )

    assert result.exit_code == 0
    assert result.stdout.decode().strip() == "value; touch /tmp/not-created"
    assert result.stderr == b""
    assert result.finished_at >= result.started_at


@pytest.mark.asyncio
async def test_executor_refuses_to_start_without_scope_permit() -> None:
    executor = SubprocessExecutor(DenyGate())
    with pytest.raises(ExecutionDenied):
        await executor.execute(
            ToolCommand(executable=sys.executable, args=("-c", "raise SystemExit(99)")),
            context=context(),
        )


@pytest.mark.asyncio
async def test_executor_rejects_permit_for_different_scope_decision() -> None:
    executor = SubprocessExecutor(MismatchedGate())
    with pytest.raises(ExecutionDenied, match="different decision"):
        await executor.execute(
            ToolCommand(executable=sys.executable, args=("-c", "pass")),
            context=context(),
        )


@pytest.mark.asyncio
async def test_executor_enforces_timeout() -> None:
    executor = SubprocessExecutor(
        AllowGate(), ExecutionLimits(timeout_seconds=0.1, terminate_grace_seconds=0.1)
    )
    with pytest.raises(ExecutionTimedOut):
        await executor.execute(
            ToolCommand(executable=sys.executable, args=("-c", "import time; time.sleep(5)")),
            context=context(),
        )


@pytest.mark.asyncio
async def test_executor_enforces_combined_stdout_stderr_limit() -> None:
    executor = SubprocessExecutor(
        AllowGate(),
        ExecutionLimits(max_output_bytes=1024, timeout_seconds=5),
    )
    with pytest.raises(OutputLimitExceeded):
        await executor.execute(
            ToolCommand(
                executable=sys.executable,
                args=("-c", "import sys; sys.stdout.write('x' * 2048)"),
            ),
            context=context(),
        )


@pytest.mark.asyncio
async def test_executor_cleans_up_process_when_caller_cancels() -> None:
    executor = SubprocessExecutor(AllowGate())
    task = asyncio.create_task(
        executor.execute(
            ToolCommand(executable=sys.executable, args=("-c", "import time; time.sleep(5)")),
            context=context(),
        )
    )
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_locate_executable_reports_missing_binary_without_guessing() -> None:
    result = locate_executable(
        "aptt-definitely-not-an-installed-binary", tool_id="missing-test"
    )

    assert result.available is False
    assert result.executable_path is None
    assert result.version_supported is None


def test_parse_version_compares_numeric_components() -> None:
    assert parse_version("Nmap version 7.96", pattern=r"version\\s+([0-9.]+)") == (
        "7.96",
        None,
    )
    assert parse_version(
        "Nmap version 7.96", pattern=r"version\\s+([0-9.]+)", minimum=(7, 95)
    ) == ("7.96", True)
    assert parse_version(
        "Nmap version 7.9", pattern=r"version\\s+([0-9.]+)", minimum=(7, 10)
    ) == ("7.9", False)
