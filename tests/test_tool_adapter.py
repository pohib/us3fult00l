import asyncio
import sys
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from vre.tools.adapter import (
    ExecutionCancelled,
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
    probe_tool_version,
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
            scope_decision_id=str(uuid4()),
            expires_at=datetime.now(UTC) + timedelta(minutes=1),
        )


def make_context() -> ExecutionContext:
    return ExecutionContext(
        engagement_id=str(uuid4()),
        target="127.0.0.1",
        action="low_impact_discovery",
        scope_decision_id="decision-123",
    )


def make_command(*, args: tuple[str, ...]) -> ToolCommand:
    return ToolCommand(executable=sys.executable, args=args, target="127.0.0.1")


def test_executor_runs_argv_without_shell_and_captures_output() -> None:
    async def run():
        return await SubprocessExecutor(AllowGate()).execute(
            make_command(
                args=("-c", "import sys; print(sys.argv[1])", "value; touch /tmp/not-created")
            ),
            context=make_context(),
        )

    result = asyncio.run(run())
    assert result.exit_code == 0
    assert result.stdout.decode().strip() == "value; touch /tmp/not-created"
    assert result.stderr == b""
    assert result.finished_at >= result.started_at


def test_executor_passes_explicit_bounded_stdin_without_shell() -> None:
    command = ToolCommand(
        executable=sys.executable,
        args=("-c", "import sys; print(sys.stdin.read(), end='')"),
        target="127.0.0.1",
        stdin_data=b"pinned-target\n",
    )
    result = asyncio.run(
        SubprocessExecutor(AllowGate()).execute(command, context=make_context())
    )
    assert result.exit_code == 0
    assert result.stdout == b"pinned-target\n"


def test_executor_refuses_to_start_without_scope_permit() -> None:
    async def run():
        await SubprocessExecutor(DenyGate()).execute(
            make_command(args=("-c", "raise SystemExit(99)")),
            context=make_context(),
        )

    with pytest.raises(ExecutionDenied):
        asyncio.run(run())


def test_executor_rejects_permit_for_different_scope_decision() -> None:
    async def run():
        await SubprocessExecutor(MismatchedGate()).execute(
            make_command(args=("-c", "pass")),
            context=make_context(),
        )

    with pytest.raises(ExecutionDenied, match="different decision"):
        asyncio.run(run())


def test_executor_enforces_timeout() -> None:
    async def run():
        executor = SubprocessExecutor(
            AllowGate(), ExecutionLimits(timeout_seconds=0.1, terminate_grace_seconds=0.1)
        )
        await executor.execute(
            make_command(args=("-c", "import time; time.sleep(5)")),
            context=make_context(),
        )

    with pytest.raises(ExecutionTimedOut):
        asyncio.run(run())


def test_executor_enforces_combined_stdout_stderr_limit() -> None:
    async def run():
        executor = SubprocessExecutor(
            AllowGate(), ExecutionLimits(max_output_bytes=1024, timeout_seconds=5)
        )
        await executor.execute(
            make_command(args=("-c", "import sys; sys.stdout.write('x' * 2048)")),
            context=make_context(),
        )

    with pytest.raises(OutputLimitExceeded):
        asyncio.run(run())


def test_executor_cleans_up_process_when_caller_cancels() -> None:
    async def run():
        executor = SubprocessExecutor(AllowGate())
        task = asyncio.create_task(
            executor.execute(
                make_command(args=("-c", "import time; time.sleep(5)")),
                context=make_context(),
            )
        )
        await asyncio.sleep(0.1)
        task.cancel()
        await task

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(run())


def test_locate_executable_reports_missing_binary_without_guessing() -> None:
    result = locate_executable(
        "aptt-definitely-not-an-installed-binary", tool_id="missing-test"
    )

    assert result.available is False
    assert result.executable_path is None
    assert result.version_supported is None


def test_parse_version_compares_numeric_components() -> None:
    pattern = r"version\s+([0-9.]+)"
    assert parse_version("Nmap version 7.96", pattern=pattern) == ("7.96", None)
    assert parse_version("Nmap version 7.96", pattern=pattern, minimum=(7, 95)) == (
        "7.96",
        True,
    )
    assert parse_version("Nmap version 7.9", pattern=pattern, minimum=(7, 10)) == (
        "7.9",
        False,
    )



def test_version_probe_detects_binary_and_checks_minimum_version() -> None:
    async def run():
        return await probe_tool_version(
            sys.executable,
            tool_id="python-test",
            version_args=("-c", "print('Nmap version 7.96')"),
            version_pattern=r"version\s+([0-9.]+)",
            minimum_version=(7, 95),
        )

    result = asyncio.run(run())
    assert result.available is True
    assert result.version == "7.96"
    assert result.version_supported is True

def test_executor_timeout_retains_partial_stdout_and_stderr() -> None:
    async def run():
        executor = SubprocessExecutor(
            AllowGate(),
            ExecutionLimits(
                timeout_seconds=0.3,
                terminate_grace_seconds=0.1,
            ),
        )
        await executor.execute(
            make_command(args=(
                "-c",
                "import sys, time; "
                "print('partial-out', flush=True); "
                "print('partial-err', file=sys.stderr, flush=True); "
                "time.sleep(5)",
            )),
            context=make_context(),
        )

    with pytest.raises(ExecutionTimedOut) as caught:
        asyncio.run(run())

    partial = caught.value.partial_result
    assert partial is not None
    assert partial.timed_out is True
    assert b"partial-out" in partial.stdout
    assert b"partial-err" in partial.stderr


def test_executor_output_limit_retains_already_captured_output() -> None:
    async def run():
        executor = SubprocessExecutor(
            AllowGate(),
            ExecutionLimits(max_output_bytes=1024, timeout_seconds=5),
        )
        await executor.execute(
            make_command(args=(
                "-c",
                "import sys; "
                "print('captured-before-limit', flush=True); "
                "sys.stdout.write('x' * 4096)",
            )),
            context=make_context(),
        )

    with pytest.raises(OutputLimitExceeded) as caught:
        asyncio.run(run())

    partial = caught.value.partial_result
    assert partial is not None
    assert b"captured-before-limit" in partial.stdout

def test_executor_cancellation_retains_partial_stdout_and_stderr() -> None:
    async def run():
        executor = SubprocessExecutor(AllowGate())
        task = asyncio.create_task(
            executor.execute(
                make_command(args=(
                    "-c",
                    "import sys, time; "
                    "print('cancel-out', flush=True); "
                    "print('cancel-err', file=sys.stderr, flush=True); "
                    "time.sleep(5)",
                )),
                context=make_context(),
            )
        )
        await asyncio.sleep(0.2)
        task.cancel()
        await task

    with pytest.raises(ExecutionCancelled) as caught:
        asyncio.run(run())

    partial = caught.value.partial_result
    assert partial is not None
    assert b"cancel-out" in partial.stdout
    assert b"cancel-err" in partial.stderr
