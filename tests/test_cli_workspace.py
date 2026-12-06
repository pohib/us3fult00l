"""Tests for the interactive terminal workspace."""

from __future__ import annotations

from vre.cli.workspace import run_interactive_workspace


def test_workspace_exits_cleanly() -> None:
    output: list[str] = []
    answers = iter(["0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )
    assert any("APTT — Operator Workspace" in line for line in output)
    assert output[-1] == "Workspace closed."


def test_workspace_guides_project_and_engagement_creation() -> None:
    from vre.storage import list_projects

    output: list[str] = []
    answers = iter([
        "1", "n", "CLI workspace project", "0",
        "2", "n", "External assessment",
        "1", "1", "1", "1", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )
    projects = list_projects()
    assert any(item.name == "CLI workspace project" for item in projects)
    assert any("Created engagement: External assessment" in line for line in output)
    assert any("Project: CLI workspace project" in line for line in output)


def test_bare_cli_opens_workspace_only_when_both_streams_are_tty(monkeypatch) -> None:
    from io import StringIO

    from vre import main

    class TTYStringIO(StringIO):
        def isatty(self) -> bool:
            return True

    called: list[bool] = []
    monkeypatch.setattr(
        "vre.cli.workspace.run_interactive_workspace",
        lambda: called.append(True),
    )
    monkeypatch.setattr(main.sys, "stdin", TTYStringIO())
    monkeypatch.setattr(main.sys, "stdout", TTYStringIO())

    main.run([])

    assert called == [True]


def test_bare_cli_non_tty_prints_help_without_starting_workspace(monkeypatch) -> None:
    from io import StringIO

    from vre import main

    class NonTTYStringIO(StringIO):
        def isatty(self) -> bool:
            return False

    called: list[bool] = []
    output = NonTTYStringIO()
    monkeypatch.setattr(
        "vre.cli.workspace.run_interactive_workspace",
        lambda: called.append(True),
    )
    monkeypatch.setattr(main.sys, "stdin", NonTTYStringIO())
    monkeypatch.setattr(main.sys, "stdout", output)

    main.run([])

    assert called == []
    assert "usage: aptt" in output.getvalue()


def test_explicit_help_remains_non_interactive(capsys) -> None:
    import pytest

    from vre.main import run

    with pytest.raises(SystemExit) as exc_info:
        run(["--help"])

    assert exc_info.value.code == 0
    assert "usage: aptt" in capsys.readouterr().out


def test_tool_catalog_supports_search_and_capability_details(monkeypatch) -> None:
    from vre.cli.workspace import run_interactive_workspace

    output: list[str] = []
    answers = iter(["3", "nmap", "1", "", "", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("1 matching capabilities" in line for line in output)
    assert any("Nmap (nmap)" in line for line in output)
    assert any("Execution adapter: yes" in line for line in output)
    assert any("quick_tcp" in line for line in output)
