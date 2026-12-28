from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

import pytest

from vre import poc_runtime
from vre.poc_runtime import (
    classify_poc_process_result,
    execute_poc_source,
    execute_poc_source_async,
)


def test_runtime_executes_selected_source_and_passes_arguments_without_shell(
    monkeypatch,
) -> None:
    captured = {}

    class FakeProcess:
        pid = 123
        returncode = 0

        def communicate(self, timeout=None):
            captured["timeout"] = timeout
            return "ok", ""

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["source"] = Path(command[1]).read_text(encoding="utf-8")
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr("vre.poc_runtime.subprocess.Popen", fake_popen)
    result = execute_poc_source(
        source_code="print('ok')",
        language="python",
        arguments=["--url", "https://example.test/a b"],
        filename_stem="revision-2",
    )

    assert result["performed"] is True
    assert result["exit_code"] == 0
    assert result["timed_out"] is False
    assert captured["source"] == "print('ok')"
    assert captured["command"][-2:] == ["--url", "https://example.test/a b"]
    assert captured["timeout"] is None
    assert captured["kwargs"]["stdout"] == subprocess.PIPE
    assert captured["kwargs"]["stderr"] == subprocess.PIPE
    assert captured["kwargs"]["text"] is True
    assert "shell" not in captured["kwargs"]


@pytest.mark.skipif(poc_runtime.os.name != "posix", reason="POSIX process groups only")
def test_runtime_timeout_terminates_the_entire_process_group(monkeypatch) -> None:
    captured = {}

    class FakeProcess:
        pid = 456
        returncode = None
        calls = 0

        def communicate(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise subprocess.TimeoutExpired("poc", timeout, output="partial")
            self.returncode = -9
            return "partial", "terminated"

    process = FakeProcess()

    def fake_popen(command, **kwargs):
        captured["kwargs"] = kwargs
        return process

    def fake_killpg(pid, sig):
        captured["killpg"] = (pid, sig)

    monkeypatch.setattr("vre.poc_runtime.subprocess.Popen", fake_popen)
    monkeypatch.setattr("vre.poc_runtime.os.killpg", fake_killpg)

    result = execute_poc_source(
        source_code="import time; time.sleep(60)",
        language="python",
        timeout_seconds=0.1,
    )

    assert captured["kwargs"]["start_new_session"] is True
    assert captured["killpg"] == (456, poc_runtime.signal.SIGKILL)
    assert result["performed"] is True
    assert result["timed_out"] is True
    assert result["exit_code"] == -9
    assert result["stdout"] == "partial"
    assert result["stderr"] == "terminated"


def test_runtime_sanitizes_filename_stem_and_rejects_invalid_timeouts(monkeypatch) -> None:
    captured = {}

    class FakeProcess:
        pid = 789
        returncode = 0

        def communicate(self, timeout=None):
            return "", ""

    def fake_popen(command, **kwargs):
        captured["source_path"] = Path(command[1])
        return FakeProcess()

    monkeypatch.setattr("vre.poc_runtime.subprocess.Popen", fake_popen)
    result = execute_poc_source(
        source_code="pass",
        language="python",
        filename_stem="../../outside/name",
    )
    assert result["performed"] is True
    assert captured["source_path"].name == "______outside_name.py"

    for timeout in (0, -1, float("inf"), float("nan"), True):
        with pytest.raises(ValueError, match="finite positive"):
            execute_poc_source(
                source_code="pass", language="python", timeout_seconds=timeout
            )


def test_runtime_supports_custom_command_and_reports_missing_runtime(monkeypatch) -> None:
    result = execute_poc_source(
        source_code="echo ready",
        language="custom",
        runtime_command="bash -e",
    )
    assert result["runtime_argv"] == ["bash", "-e"]
    assert result["performed"] is True or result["error"] is not None

    with pytest.raises(ValueError, match="No default runtime"):
        execute_poc_source(source_code="source", language="unknown")


def test_process_result_classification_treats_timeout_as_inconclusive() -> None:
    assert classify_poc_process_result({
        "performed": True, "timed_out": True, "exit_code": -9, "error": "timeout"
    }) == ("inconclusive", "PoC process timed out; its result is inconclusive.")
    assert classify_poc_process_result({
        "performed": True, "timed_out": False, "exit_code": 0, "error": None
    }) == ("succeeded", "PoC process exited with code 0.")
    outcome, summary = classify_poc_process_result({
        "performed": True, "timed_out": False, "exit_code": 2, "error": None
    })
    assert outcome == "failed" and "exited with code 2" in summary


def test_async_poc_runtime_enforces_timeout_and_returns_partial_streams() -> None:
    result = asyncio.run(execute_poc_source_async(
        source_code="import time; print('started', flush=True); time.sleep(10)",
        language="python", timeout_seconds=0.1,
    ))
    assert result["performed"] is True
    assert result["timed_out"] is True
    assert result["exit_code"] is not None
    assert "started" in result["stdout"]
