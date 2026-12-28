"""Operator-invoked local execution for an exact PoC source revision."""

import asyncio
import math
import os
import shlex
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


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
    """Resolve the configured or default runtime before an attempt is recorded."""
    selected_runtime = runtime_command or _default_runtimes().get(language.strip().lower())
    if not selected_runtime:
        raise ValueError(
            "No default runtime is registered for this language; "
            "provide a runtime command."
        )
    runtime_argv = shlex.split(selected_runtime)
    if not runtime_argv:
        raise ValueError("Runtime command cannot be empty.")
    return runtime_argv


def _terminate_process_tree(process: subprocess.Popen[str]) -> None:
    """Terminate the process group created for this PoC, not only its parent."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    process.kill()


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
) -> dict[str, object]:
    """Run the selected source locally and return the process outcome.

    No shell is used. Runtime selection is configurable, arguments are passed
    verbatim, and no timeout is imposed unless the operator supplies one.
    On POSIX, each run owns a process group so timeout cleanup also terminates
    child processes spawned by the PoC.
    """
    normalized_language = language.strip().lower()
    runtime_argv = resolve_poc_runtime(normalized_language, runtime_command)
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
    stdout = ""
    stderr = ""
    exit_code = None
    safe_stem = _safe_filename_stem(filename_stem)

    with tempfile.TemporaryDirectory(prefix="aptt-poc-run-") as directory:
        source_path = Path(directory) / f"{safe_stem}{suffix}"
        source_path.write_text(source_code, encoding="utf-8")
        command = [*runtime_argv, str(source_path), *command_arguments]
        process: subprocess.Popen[str] | None = None
        popen_options: dict[str, object] = {
            "cwd": cwd,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "start_new_session": os.name == "posix",
        }
        if os.name == "nt":
            popen_options["creationflags"] = getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
        try:
            process = subprocess.Popen(command, **popen_options)
            execution_started = True
            try:
                stdout, stderr = process.communicate(timeout=timeout_seconds)
            except subprocess.TimeoutExpired as exc:
                execution_error = exc
                _terminate_process_tree(process)
                stdout, stderr = process.communicate()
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
        "stdout": stdout,
        "stderr": stderr,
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
) -> dict[str, object]:
    """Run a PoC without blocking the Worker loop; cancellation kills its process tree."""
    normalized_language = language.strip().lower()
    runtime_argv = resolve_poc_runtime(normalized_language, runtime_command)
    if timeout_seconds is not None and (
        isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("Timeout must be a finite positive number.")
    suffix = _EXTENSIONS.get(normalized_language, ".txt")
    command_arguments = list(arguments or [])
    safe_stem = _safe_filename_stem(filename_stem)
    execution_error: BaseException | None = None
    execution_started = False
    stdout = b""
    stderr = b""
    exit_code = None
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
            communication = asyncio.create_task(process.communicate())
            try:
                if timeout_seconds is None:
                    stdout, stderr = await communication
                else:
                    stdout, stderr = await asyncio.wait_for(
                        asyncio.shield(communication), timeout=timeout_seconds
                    )
            except TimeoutError as exc:
                execution_error = exc
                _terminate_process_tree(process)  # type: ignore[arg-type]
                stdout, stderr = await communication
            except asyncio.CancelledError:
                _terminate_process_tree(process)  # type: ignore[arg-type]
                try:
                    await asyncio.shield(communication)
                except (asyncio.CancelledError, OSError):
                    pass
                raise
            exit_code = process.returncode
    return {
        "performed": execution_started, "runtime_argv": runtime_argv,
        "arguments": command_arguments, "exit_code": exit_code,
        "error": str(execution_error) if execution_error else None,
        "timed_out": isinstance(execution_error, TimeoutError),
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
    }
