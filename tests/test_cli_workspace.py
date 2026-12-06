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
