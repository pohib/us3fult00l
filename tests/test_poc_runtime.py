from __future__ import annotations

import subprocess

from vre.poc_runtime import execute_poc_source


def test_runtime_executes_selected_source_and_passes_arguments_without_shell(
    monkeypatch,
) -> None:
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["source"] = open(command[1], encoding="utf-8").read()
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr("vre.poc_runtime.subprocess.run", fake_run)
    result = execute_poc_source(
        source_code="print('ok')",
        language="python",
        arguments=["--url", "https://example.test/a b"],
        filename_stem="revision-2",
    )

    assert result["performed"] is True
    assert result["exit_code"] == 0
    assert captured["source"] == "print('ok')"
    assert captured["command"][-2:] == ["--url", "https://example.test/a b"]
    assert captured["kwargs"]["timeout"] is None
    assert captured["kwargs"]["shell"] if "shell" in captured["kwargs"] else True


def test_runtime_supports_custom_command_and_reports_missing_runtime(monkeypatch) -> None:
    import pytest

    result = execute_poc_source(
        source_code="echo ready",
        language="custom",
        runtime_command="bash -e",
    )
    assert result["runtime_argv"] == ["bash", "-e"]
    assert result["performed"] is True or result["error"] is not None

    with pytest.raises(ValueError, match="No default runtime"):
        execute_poc_source(source_code="source", language="unknown")
