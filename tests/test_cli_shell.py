from __future__ import annotations

import io

from prompt_toolkit.document import Document

from vre.cli.branding import print_tui_banner
from vre.cli.shell import _STYLE, _command_tree, _CommandLexer
from vre.main import _build_parser


def test_shell_command_tree_tracks_regular_cli_commands() -> None:
    tree = _command_tree(_build_parser())

    assert "projects" in tree
    assert "engagements" in tree
    assert "operations" in tree
    assert "evidence" in tree
    assert "shell" in tree
    assert "tui" in tree
    assert "plan" in tree["operations"]


def test_shell_lexer_marks_valid_invalid_commands_and_options() -> None:
    tree = _command_tree(_build_parser())
    lexer = _CommandLexer(tree)
    get_line = lexer.lex_document(Document("projects list --json"))
    tokens = get_line(0)

    assert ("class:command", "projects") in tokens
    assert ("class:command", "list") in tokens
    assert ("class:option", "--json") in tokens

    invalid = _CommandLexer(tree).lex_document(Document("madeup list"))(0)
    assert ("class:invalid", "madeup") in invalid
    invalid_subcommand = _CommandLexer(tree).lex_document(Document("projects not-a-command"))(0)
    assert ("class:invalid", "not-a-command") in invalid_subcommand


def test_tui_banner_has_distinct_workspace_identity() -> None:
    output = io.StringIO()
    print_tui_banner(stream=output, theme="crimson")
    rendered = output.getvalue()

    assert "APTT // OFFENSIVE CORE" in rendered
    assert "TUI // OPERATOR WORKSPACE" in rendered
    assert "READY // ASSESSMENT" not in rendered


def test_shell_uses_cream_input_and_light_green_valid_commands() -> None:
    assert _STYLE.get_attrs_for_style_str("").color == "f2ead8"
    assert _STYLE.get_attrs_for_style_str("class:argument").color == "f2ead8"
    assert _STYLE.get_attrs_for_style_str("class:command").color == "9be6a8"


def test_shell_completion_exposes_builtins_only_at_root() -> None:
    tree = _command_tree(_build_parser())

    assert {"help", "clear", "exit", "quit", "update", "self-update"} <= set(tree)
    assert "help" not in tree["projects"]


def test_shell_prompt_uses_active_engagement_name(monkeypatch) -> None:
    from types import SimpleNamespace

    import vre.application.context_store as context_store
    import vre.storage as storage
    from vre.cli.shell import _workspace_prompt_label

    class FakeStore:
        def load(self):
            return SimpleNamespace(
                project_id="project-id",
                engagement_id="engagement-id",
            )

    monkeypatch.setattr(context_store, "WorkspaceContextStore", FakeStore)
    monkeypatch.setattr(
        storage, "get_engagement",
        lambda _identifier: SimpleNamespace(name="Internal audit"),
    )
    monkeypatch.setattr(
        storage, "get_project",
        lambda _identifier: SimpleNamespace(name="Security project"),
    )

    assert _workspace_prompt_label() == "Internal audit"


def test_shell_completion_exposes_tool_option_schema_command() -> None:
    tree = _command_tree(_build_parser())

    assert "options" in tree["tools"]
