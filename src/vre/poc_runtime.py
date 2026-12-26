"""Operator-invoked local execution for an exact PoC source revision."""

from __future__ import annotations



def _default_runtimes() -> dict[str, str]:
    import sys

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
    import shlex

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
    """
    import pathlib
    import subprocess
    import tempfile

    normalized_language = language.strip().lower()
    runtime_argv = resolve_poc_runtime(normalized_language, runtime_command)
    if timeout_seconds is not None and timeout_seconds <= 0:
        raise ValueError("Timeout must be positive.")
    suffix = _EXTENSIONS.get(normalized_language, ".txt")
    command_arguments = list(arguments or [])
    completed = None
    execution_error: BaseException | None = None
    execution_started = False
    with tempfile.TemporaryDirectory(prefix="aptt-poc-run-") as directory:
        source_path = pathlib.Path(directory) / f"{filename_stem}{suffix}"
        source_path.write_text(source_code, encoding="utf-8")
        command = [*runtime_argv, str(source_path), *command_arguments]
        try:
            completed = subprocess.run(
                command,
                cwd=cwd,
                timeout=timeout_seconds,
                capture_output=True,
                text=True,
                check=False,
            )
            execution_started = True
        except subprocess.TimeoutExpired as exc:
            execution_started = True
            execution_error = exc
        except OSError as exc:
            execution_error = exc

    stdout = (
        completed.stdout if completed is not None
        else str(getattr(execution_error, "stdout", "") or "")
    )
    stderr = (
        completed.stderr if completed is not None
        else str(getattr(execution_error, "stderr", "") or "")
    )
    exit_code = completed.returncode if completed is not None else None
    return {
        "performed": execution_started,
        "runtime_argv": runtime_argv,
        "arguments": command_arguments,
        "exit_code": exit_code,
        "error": str(execution_error) if execution_error else None,
        "stdout": stdout,
        "stderr": stderr,
    }
