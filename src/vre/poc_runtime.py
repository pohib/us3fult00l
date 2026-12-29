"""Operator-invoked local execution for an exact PoC source revision."""

import asyncio
import hashlib
import math
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace


def _default_runtimes() -> dict[str, str]:
    return {
        "python": sys.executable,
        "py": sys.executable,
        "python3": sys.executable,
        "bash": "bash",
        "powershell": "pwsh",
        "javascript": "node",
        "typescript": "tsx",
        "php": "php",
        "ruby": "ruby",
        "go": "go run",
        "java": "java",
    }


_EXTENSIONS = {
    "python": ".py", "py": ".py", "python3": ".py",
    "bash": ".sh", "powershell": ".ps1", "javascript": ".js",
    "typescript": ".ts", "php": ".php", "ruby": ".rb",
    "go": ".go", "java": ".java", "csharp": ".cs",
}


def resolve_poc_runtime(language: str, runtime_command: str | None = None) -> list[str]:
    """Resolve a runtime command without corrupting Windows executable paths."""
    selected_runtime = runtime_command or _default_runtimes().get(language.strip().lower())
    if not selected_runtime:
        raise ValueError(
            "No default runtime is registered for this language; "
            "provide a runtime command."
        )
    if runtime_command is None and selected_runtime == sys.executable:
        return [sys.executable]
    runtime_argv = shlex.split(selected_runtime, posix=os.name != "nt")
    if os.name == "nt":
        runtime_argv = [
            token[1:-1]
            if len(token) >= 2 and token.startswith('"') and token.endswith('"')
            else token
            for token in runtime_argv
        ]
    if not runtime_argv:
        raise ValueError("Runtime command cannot be empty.")
    return runtime_argv


DEFAULT_POC_OUTPUT_LIMIT_BYTES = 4 * 1024 * 1024
MAX_POC_OUTPUT_LIMIT_BYTES = 256 * 1024 * 1024


def _validate_output_limit(value: int) -> int:
    if (
        isinstance(value, bool) or not isinstance(value, int)
        or not 1 <= value <= MAX_POC_OUTPUT_LIMIT_BYTES
    ):
        raise ValueError(
            "PoC output limit must be an integer between 1 byte and 256 MiB per stream."
        )
    return value


def _drain_sync_stream(stream, sink: bytearray, limit: int, state: dict[str, object]) -> None:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", errors="replace")
        digest.update(chunk)
        total += len(chunk)
        remaining = max(0, limit - len(sink))
        if remaining:
            sink.extend(chunk[:remaining])
    state["bytes"] = total
    state["sha256"] = digest.hexdigest()
    state["truncated"] = total > limit


def _terminate_windows_process_tree(pid: int) -> bool:
    """Use the Windows process-tree terminator; return whether it succeeded."""
    try:
        result = subprocess.run(
            ["taskkill.exe", "/PID", str(pid), "/T", "/F"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def _terminate_process_tree(
    process: subprocess.Popen[bytes] | asyncio.subprocess.Process,
) -> None:
    """Terminate the complete PoC process tree where the platform supports it."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    elif os.name == "nt" and _terminate_windows_process_tree(process.pid):
        return
    try:
        process.kill()
    except ProcessLookupError:
        pass


async def _terminate_process_tree_async(process: asyncio.subprocess.Process) -> None:
    """Terminate a PoC tree without blocking the Worker event loop on Windows."""
    if os.name != "nt":
        _terminate_process_tree(process)
        return
    try:
        killer = await asyncio.create_subprocess_exec(
            "taskkill.exe",
            "/PID",
            str(process.pid),
            "/T",
            "/F",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(killer.wait(), timeout=10)
        except TimeoutError:
            killer.kill()
            await killer.wait()
        if killer.returncode == 0:
            return
    except OSError:
        pass
    try:
        process.kill()
    except ProcessLookupError:
        pass


def _safe_filename_stem(value: str) -> str:
    """Keep generated source files inside their temporary execution directory."""
    normalized = "".join(
        character if character.isalnum() or character in {"-", "_"} else "_"
        for character in value
    )[:80]
    return normalized or "poc"


def execute_poc_source(
    *,
    source_code: str,
    language: str,
    runtime_command: str | None = None,
    arguments: list[str] | None = None,
    cwd: str | None = None,
    timeout_seconds: float | None = None,
    filename_stem: str = "poc",
    max_output_bytes: int = DEFAULT_POC_OUTPUT_LIMIT_BYTES,
) -> dict[str, object]:
    """Run a PoC locally while bounding retained output and hashing every byte.

    Both pipes are drained concurrently so a noisy child cannot deadlock. Output
    beyond the per-stream retention limit is discarded, but its byte count and
    SHA-256 are retained. No timeout is imposed unless the operator supplies one.
    """
    normalized_language = language.strip().lower()
    runtime_argv = resolve_poc_runtime(normalized_language, runtime_command)
    output_limit = _validate_output_limit(max_output_bytes)
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("Timeout must be a finite positive number.")
    suffix = _EXTENSIONS.get(normalized_language, ".txt")
    command_arguments = list(arguments or [])
    execution_error: BaseException | None = None
    execution_started = False
    stdout = bytearray()
    stderr = bytearray()
    stdout_state: dict[str, object] = {}
    stderr_state: dict[str, object] = {}
    exit_code = None
    safe_stem = _safe_filename_stem(filename_stem)

    with tempfile.TemporaryDirectory(prefix="aptt-poc-run-") as directory:
        source_path = Path(directory) / f"{safe_stem}{suffix}"
        source_path.write_text(source_code, encoding="utf-8")
        command = [*runtime_argv, str(source_path), *command_arguments]
        process: subprocess.Popen[bytes] | None = None
        popen_options: dict[str, object] = {
            "cwd": cwd,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": False,
        }
        if os.name == "posix":
            popen_options["start_new_session"] = True
        elif os.name == "nt":
            popen_options["creationflags"] = getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
        try:
            process = subprocess.Popen(command, **popen_options)
            execution_started = True
            readers = [
                threading.Thread(
                    target=_drain_sync_stream,
                    args=(process.stdout, stdout, output_limit, stdout_state),
                    daemon=True,
                ),
                threading.Thread(
                    target=_drain_sync_stream,
                    args=(process.stderr, stderr, output_limit, stderr_state),
                    daemon=True,
                ),
            ]
            for reader in readers:
                reader.start()
            try:
                process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired as exc:
                execution_error = exc
                _terminate_process_tree(process)
                process.wait()
            finally:
                for reader in readers:
                    reader.join()
            exit_code = process.returncode
        except OSError as exc:
            execution_error = exc

    return {
        "performed": execution_started,
        "runtime_argv": runtime_argv,
        "arguments": command_arguments,
        "exit_code": exit_code,
        "error": str(execution_error) if execution_error else None,
        "timed_out": isinstance(execution_error, subprocess.TimeoutExpired),
        "stdout": bytes(stdout).decode("utf-8", errors="replace"),
        "stderr": bytes(stderr).decode("utf-8", errors="replace"),
        "stdout_bytes": int(stdout_state.get("bytes", len(stdout))),
        "stderr_bytes": int(stderr_state.get("bytes", len(stderr))),
        "stdout_sha256": str(stdout_state.get("sha256") or hashlib.sha256(stdout).hexdigest()),
        "stderr_sha256": str(stderr_state.get("sha256") or hashlib.sha256(stderr).hexdigest()),
        "stdout_truncated": bool(stdout_state.get("truncated", False)),
        "stderr_truncated": bool(stderr_state.get("truncated", False)),
        "output_limit_bytes_per_stream": output_limit,
    }


def classify_poc_process_result(process_result: dict[str, object]) -> tuple[str, str]:
    """Classify process completion separately from whether the PoC proved its claim."""
    if process_result.get("timed_out") is True:
        return "inconclusive", "PoC process timed out; its result is inconclusive."
    if process_result.get("performed") is not True:
        error = str(process_result.get("error") or "unknown runtime error")
        return "inconclusive", f"PoC runtime could not start or complete: {error}"
    if process_result.get("exit_code") == 0:
        return "succeeded", "PoC process exited with code 0."
    error = str(process_result.get("error") or "see captured process output")
    return "failed", f"PoC process exited with code {process_result.get('exit_code')}; {error}"


async def execute_poc_source_async(
    *, source_code: str, language: str, runtime_command: str | None = None,
    arguments: list[str] | None = None, cwd: str | None = None,
    timeout_seconds: float | None = None, filename_stem: str = "poc",
    on_output: Callable[[str, str], Awaitable[None]] | None = None,
    max_output_bytes: int = DEFAULT_POC_OUTPUT_LIMIT_BYTES,
) -> dict[str, object]:
    """Run a PoC asynchronously with bounded capture and optional live streaming.

    Both streams are always drained, including bytes beyond the retained-output
    limit. Full-stream byte counts and SHA-256 digests survive truncation.
    Callback failures are isolated from the child process to avoid pipe deadlocks.
    """
    normalized_language = language.strip().lower()
    runtime_argv = resolve_poc_runtime(normalized_language, runtime_command)
    output_limit = _validate_output_limit(max_output_bytes)
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("Timeout must be a finite positive number.")
    if on_output is not None and not callable(on_output):
        raise ValueError("Output callback must be callable.")
    suffix = _EXTENSIONS.get(normalized_language, ".txt")
    command_arguments = list(arguments or [])
    safe_stem = _safe_filename_stem(filename_stem)
    execution_error: BaseException | None = None
    execution_started = False
    stdout = bytearray()
    stderr = bytearray()
    stream_state = {
        "stdout": {"digest": hashlib.sha256(), "bytes": 0},
        "stderr": {"digest": hashlib.sha256(), "bytes": 0},
    }
    exit_code = None
    callback_errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="aptt-poc-run-") as directory:
        source_path = Path(directory) / f"{safe_stem}{suffix}"
        source_path.write_text(source_code, encoding="utf-8")
        command = [*runtime_argv, str(source_path), *command_arguments]
        options: dict[str, object] = {
            "cwd": cwd, "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
        }
        if os.name == "posix":
            options["start_new_session"] = True
        elif os.name == "nt":
            options["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            process = await asyncio.create_subprocess_exec(*command, **options)
            execution_started = True
        except OSError as exc:
            execution_error = exc
        else:
            async def drain(
                stream_name: str, reader: asyncio.StreamReader, sink: bytearray
            ) -> None:
                state = stream_state[stream_name]
                digest = state["digest"]
                while True:
                    chunk = await reader.read(4096)
                    if not chunk:
                        return
                    digest.update(chunk)
                    state["bytes"] = int(state["bytes"]) + len(chunk)
                    remaining = max(0, output_limit - len(sink))
                    if remaining:
                        sink.extend(chunk[:remaining])
                    if on_output is not None:
                        try:
                            await on_output(stream_name, chunk.decode("utf-8", errors="replace"))
                        except Exception as exc:
                            callback_errors.append(
                                f"{stream_name}: {type(exc).__name__}: {exc}"[:500]
                            )

            readers = [
                asyncio.create_task(drain("stdout", process.stdout, stdout)),
                asyncio.create_task(drain("stderr", process.stderr, stderr)),
            ]
            communication = asyncio.gather(process.wait(), *readers)
            try:
                if timeout_seconds is None:
                    await asyncio.shield(communication)
                else:
                    await asyncio.wait_for(
                        asyncio.shield(communication), timeout=timeout_seconds
                    )
            except TimeoutError as exc:
                execution_error = exc
                await _terminate_process_tree_async(process)
                await communication
            except asyncio.CancelledError as exc:
                await _terminate_process_tree_async(process)
                try:
                    await asyncio.shield(communication)
                except (asyncio.CancelledError, OSError):
                    pass
                exc.partial_result = SimpleNamespace(
                    stdout=bytes(stdout), stderr=bytes(stderr)
                )
                raise
            exit_code = process.returncode

    stdout_state = stream_state["stdout"]
    stderr_state = stream_state["stderr"]
    return {
        "performed": execution_started, "runtime_argv": runtime_argv,
        "arguments": command_arguments, "exit_code": exit_code,
        "error": str(execution_error) if execution_error else None,
        "timed_out": isinstance(execution_error, TimeoutError),
        "stdout": bytes(stdout).decode("utf-8", errors="replace"),
        "stderr": bytes(stderr).decode("utf-8", errors="replace"),
        "stdout_bytes": int(stdout_state["bytes"]),
        "stderr_bytes": int(stderr_state["bytes"]),
        "stdout_sha256": stdout_state["digest"].hexdigest(),
        "stderr_sha256": stderr_state["digest"].hexdigest(),
        "stdout_truncated": int(stdout_state["bytes"]) > output_limit,
        "stderr_truncated": int(stderr_state["bytes"]) > output_limit,
        "output_limit_bytes_per_stream": output_limit,
        "output_callback_errors": callback_errors,
    }
