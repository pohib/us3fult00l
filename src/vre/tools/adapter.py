"""Execution adapter contracts and a bounded subprocess runner.

The runner is deliberately not wired to the planner or CLI yet. A concrete,
trusted Scope Gate must be injected before any external process can start.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import signal
from datetime import UTC, datetime
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from vre.tools.registry import ToolCapability


class ToolAvailability(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool_id: str
    available: bool
    executable_path: str | None = None
    version: str | None = None
    version_supported: bool | None = None
    reason: str


class ToolCommand(BaseModel):
    """An argv vector; shell strings are intentionally unsupported."""

    model_config = ConfigDict(frozen=True)

    executable: str = Field(min_length=1, max_length=4096)
    args: tuple[str, ...] = ()
    target: str | None = None
    cwd: str | None = None
    environment: dict[str, str] = Field(default_factory=dict)
    stdin_data: bytes | None = Field(default=None, max_length=65536)


class ExecutionLimits(BaseModel):
    model_config = ConfigDict(frozen=True)

    timeout_seconds: float = Field(default=60, gt=0, le=3600)
    max_output_bytes: int = Field(default=4_000_000, ge=1024, le=64_000_000)
    terminate_grace_seconds: float = Field(default=2, gt=0, le=30)


class ExecutionContext(BaseModel):
    """Identity and scope decision reference for one proposed invocation."""

    model_config = ConfigDict(frozen=True)

    engagement_id: str = Field(min_length=36, max_length=36)
    target: str = Field(min_length=1, max_length=2048)
    action: str = Field(min_length=1, max_length=64)
    scope_decision_id: str = Field(min_length=1, max_length=128)
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = None
    third_party: bool | None = None
    task_id: str | None = Field(default=None, min_length=1, max_length=36)


class ExecutionPermit(BaseModel):
    model_config = ConfigDict(frozen=True)

    scope_decision_id: str = Field(min_length=1, max_length=128)
    expires_at: datetime
    scope_mode: str | None = None
    policy_version: int | None = Field(default=None, ge=1)


class ProcessResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    exit_code: int
    stdout: bytes
    stderr: bytes
    started_at: datetime
    finished_at: datetime
    duration_seconds: float = Field(ge=0)
    timed_out: bool = False


class ExecutionGate(Protocol):
    async def authorize(self, context: ExecutionContext) -> ExecutionPermit: ...


class ToolAdapter(Protocol):
    """Contract implemented by each concrete external-tool adapter."""

    @property
    def capability(self) -> ToolCapability: ...

    async def detect(self) -> ToolAvailability: ...

    def build_command(self, *, target: str, options: dict[str, str]) -> ToolCommand: ...


class ExecutionError(RuntimeError):
    """Base error for controlled process execution."""


class ExecutionDenied(ExecutionError):
    pass


class ToolUnavailable(ExecutionError):
    pass


class ExecutionTimedOut(ExecutionError):
    """A process timeout with bounded output captured before termination."""

    def __init__(self, message: str, *, partial_result: ProcessResult | None = None) -> None:
        super().__init__(message)
        self.partial_result = partial_result


class OutputLimitExceeded(ExecutionError):
    """An output-limit failure with bounded output captured before termination."""

    def __init__(self, message: str, *, partial_result: ProcessResult | None = None) -> None:
        super().__init__(message)
        self.partial_result = partial_result


class ExecutionCancelled(asyncio.CancelledError):
    """Cancellation carrying the bounded output captured before process termination."""

    def __init__(
        self, message: str, *, partial_result: ProcessResult | None = None
    ) -> None:
        super().__init__(message)
        self.partial_result = partial_result


def locate_executable(binary_name: str, *, tool_id: str) -> ToolAvailability:
    """Resolve an executable without invoking a shell or guessing install paths."""
    path = shutil.which(binary_name)
    if path is None:
        return ToolAvailability(
            tool_id=tool_id,
            available=False,
            reason=f"Executable {binary_name!r} was not found on PATH.",
        )
    return ToolAvailability(
        tool_id=tool_id,
        available=True,
        executable_path=path,
        reason="Executable resolved through PATH; version compatibility is unknown.",
    )


def parse_version(
    output: str, *, pattern: str, minimum: tuple[int, ...] | None = None
) -> tuple[str | None, bool | None]:
    """Extract a version and optionally compare its numeric components."""
    match = re.search(pattern, output, flags=re.IGNORECASE | re.MULTILINE)
    if match is None:
        return None, None
    version = match.group(1)
    if minimum is None:
        return version, None
    try:
        actual = tuple(int(part) for part in version.split("."))
    except ValueError:
        return version, None
    width = max(len(actual), len(minimum))
    normalized_actual = actual + (0,) * (width - len(actual))
    normalized_minimum = minimum + (0,) * (width - len(minimum))
    return version, normalized_actual >= normalized_minimum


async def probe_tool_version(
    binary_name: str,
    *,
    tool_id: str,
    version_args: tuple[str, ...],
    version_pattern: str,
    minimum_version: tuple[int, ...] | None = None,
    timeout_seconds: float = 5,
    max_output_bytes: int = 65536,
) -> ToolAvailability:
    """Resolve a local binary and inspect its version using a bounded argv call."""
    resolved = locate_executable(binary_name, tool_id=tool_id)
    if not resolved.available or resolved.executable_path is None:
        return resolved
    if not 0 < timeout_seconds <= 30 or not 1024 <= max_output_bytes <= 1_000_000:
        raise ValueError("Version probe limits are outside the supported range.")

    process = await asyncio.create_subprocess_exec(
        resolved.executable_path,
        *version_args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    assert process.stdout is not None

    async def read_version_output() -> bytes:
        chunks: list[bytes] = []
        total = 0
        while chunk := await process.stdout.read(min(4096, max_output_bytes + 1 - total)):
            total += len(chunk)
            if total > max_output_bytes:
                process.kill()
                await process.wait()
                raise OutputLimitExceeded("Version probe output exceeded its size limit.")
            chunks.append(chunk)
        await process.wait()
        return b"".join(chunks)

    try:
        output = await asyncio.wait_for(read_version_output(), timeout=timeout_seconds)
    except TimeoutError:
        if process.returncode is None:
            process.kill()
            await process.wait()
        return resolved.model_copy(
            update={"reason": "Version probe timed out; compatibility is unknown."}
        )
    except OutputLimitExceeded:
        return resolved.model_copy(
            update={"reason": "Version probe output exceeded its size limit."}
        )
    text_output = output.decode("utf-8", errors="replace")
    version, supported = parse_version(
        text_output, pattern=version_pattern, minimum=minimum_version
    )
    if process.returncode != 0:
        return resolved.model_copy(
            update={
                "version": version,
                "version_supported": supported,
                "reason": f"Version probe exited with status {process.returncode}.",
            }
        )
    if version is None:
        return resolved.model_copy(
            update={"reason": "Executable found, but its version could not be parsed."}
        )
    reason = (
        "Executable and version detected."
        if supported is not False
        else "Detected version is below the configured minimum."
    )
    return resolved.model_copy(
        update={
            "version": version,
            "version_supported": supported,
            "reason": reason,
        }
    )


class SubprocessExecutor:
    """Run argv-only commands after a fresh external scope authorization."""

    def __init__(self, gate: ExecutionGate, limits: ExecutionLimits | None = None) -> None:
        self._gate = gate
        self._limits = limits or ExecutionLimits()

    async def execute(
        self, command: ToolCommand, *, context: ExecutionContext
    ) -> ProcessResult:
        if command.target is None or command.target != context.target:
            raise ExecutionDenied(
                "Command target must exactly match the scope-authorized target."
            )
        permit = await self._gate.authorize(context)
        now = datetime.now(UTC)
        if permit.scope_decision_id != context.scope_decision_id:
            raise ExecutionDenied("Scope gate returned a permit for a different decision.")
        if permit.expires_at.tzinfo is None or permit.expires_at <= now:
            raise ExecutionDenied("Scope permit is expired or has no timezone.")

        argv = (command.executable, *command.args)
        if any("\x00" in item for item in argv):
            raise ValueError("Command arguments must not contain NUL bytes.")
        started_at = datetime.now(UTC)
        loop = asyncio.get_running_loop()
        start_clock = loop.time()
        kwargs: dict[str, object] = {
            "cwd": command.cwd,
            "env": {**os.environ, **command.environment},
            "stdin": (
                asyncio.subprocess.PIPE
                if command.stdin_data is not None
                else asyncio.subprocess.DEVNULL
            ),
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
        }
        if os.name == "posix":
            kwargs["start_new_session"] = True
        process = await asyncio.create_subprocess_exec(*argv, **kwargs)
        assert process.stdout is not None
        assert process.stderr is not None

        total = 0
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []

        async def read_bounded(
            stream: asyncio.StreamReader, chunks: list[bytes]
        ) -> bytes:
            nonlocal total
            while chunk := await stream.read(65536):
                remaining = self._limits.max_output_bytes - total
                if len(chunk) > remaining:
                    if remaining > 0:
                        chunks.append(chunk[:remaining])
                        total += remaining
                    raise OutputLimitExceeded(
                        f"Process output exceeded {self._limits.max_output_bytes} bytes."
                    )
                chunks.append(chunk)
                total += len(chunk)
            return b"".join(chunks)

        def partial_result(*, timed_out: bool = False) -> ProcessResult:
            finished_at = datetime.now(UTC)
            return ProcessResult(
                exit_code=process.returncode if process.returncode is not None else -1,
                stdout=b"".join(stdout_chunks),
                stderr=b"".join(stderr_chunks),
                started_at=started_at,
                finished_at=finished_at,
                duration_seconds=max(0.0, loop.time() - start_clock),
                timed_out=timed_out,
            )

        async def stop_process() -> None:
            if process.returncode is not None:
                return
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
            except ProcessLookupError:
                return
            try:
                await asyncio.wait_for(
                    process.wait(), timeout=self._limits.terminate_grace_seconds
                )
            except TimeoutError:
                try:
                    if os.name == "posix":
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()

        stdout_task = asyncio.create_task(read_bounded(process.stdout, stdout_chunks))
        stderr_task = asyncio.create_task(read_bounded(process.stderr, stderr_chunks))
        wait_task = asyncio.create_task(process.wait())
        stdin_task: asyncio.Task[None] | None = None
        if command.stdin_data is not None:
            assert process.stdin is not None

            async def write_stdin() -> None:
                try:
                    process.stdin.write(command.stdin_data)
                    await process.stdin.drain()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    process.stdin.close()
                    try:
                        await process.stdin.wait_closed()
                    except (BrokenPipeError, ConnectionResetError):
                        pass

            stdin_task = asyncio.create_task(write_stdin())
        tasks = [stdout_task, stderr_task, wait_task]
        if stdin_task is not None:
            tasks.append(stdin_task)
        try:
            await asyncio.wait_for(
                asyncio.gather(*tasks),
                timeout=self._limits.timeout_seconds,
            )
        except TimeoutError as exc:
            await stop_process()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise ExecutionTimedOut(
                f"Process exceeded {self._limits.timeout_seconds} seconds.",
                partial_result=partial_result(timed_out=True),
            ) from exc
        except OutputLimitExceeded as exc:
            await stop_process()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            exc.partial_result = partial_result()
            raise
        except asyncio.CancelledError as exc:
            await stop_process()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise ExecutionCancelled(
                "Process execution was cancelled.",
                partial_result=partial_result(),
            ) from exc

        finished_at = datetime.now(UTC)
        return ProcessResult(
            exit_code=process.returncode or 0,
            stdout=stdout_task.result(),
            stderr=stderr_task.result(),
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=max(0.0, loop.time() - start_clock),
        )
