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
    assert "campaign" in tree
    assert "operations" in tree
    assert "evidence" in tree
    assert "shell" in tree
    assert "tui" in tree
    assert "plan" in tree["operations"]


def test_shell_stage_shortcut_exposes_all_twelve_stage_entry_points() -> None:
    tree = _command_tree(_build_parser())

    expected = {
        "engagement_setup", "external_reconnaissance", "vulnerability_research",
        "poc_engineering", "initial_access", "internal_reconnaissance",
        "privilege_escalation_research", "persistence_research",
        "post_exploitation_research", "lateral_movement_pivot_research",
        "cleanup_recovery", "reporting",
    }
    assert expected <= set(tree["stage"])
    assert "list" in tree["stage"]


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
    assert _STYLE.get_attrs_for_style_str("class:command").color.lower() == "9be6a8"


def test_shell_completion_exposes_builtins_only_at_root() -> None:
    tree = _command_tree(_build_parser())

    assert {"help", "clear", "exit", "quit", "update", "self-update"} <= set(tree)
    assert "help" not in tree["projects"]
    assert "projects" in tree["help"]
    assert "list" in tree["help"]["projects"]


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
    assert "nmap" in tree["tools"]["options"]
    assert "dnsx" in tree["tools"]["options"]


def test_cli_tool_options_and_preview_are_available_from_shell_grammar(capsys) -> None:
    import json

    from vre.main import run

    tree = _command_tree(_build_parser())
    assert {"list", "status", "options", "configure", "preview"} <= set(tree["tools"])

    run(["tools", "options", "nmap"])
    options_output = capsys.readouterr().out
    assert "-sV" in options_output
    assert "-sC" in options_output
    assert "-O" in options_output
    assert "scope=required" in options_output
    assert "approval=not required" in options_output

    run([
        "tools", "preview", "nmap", "--target", "192.0.2.10",
        "--profile", "top_tcp", "--service-version", "--default-scripts",
        "--os-detection", "--ports", "22,80,443", "--timing", "T4",
    ])
    argv = json.loads(capsys.readouterr().out)
    assert argv.count("-sV") == 1
    assert argv.count("-sC") == 1
    assert argv.count("-O") == 1
    assert argv[argv.index("-p") + 1] == "22,80,443"
    assert "-T4" in argv

    run([
        "tools", "preview", "nmap", "--target", "192.0.2.10",
        "--profile", "top_udp", "--no-service-version",
    ])
    overridden_argv = json.loads(capsys.readouterr().out)
    assert "-sV" not in overridden_argv



def test_bare_campaign_shell_command_starts_guided_campaign(monkeypatch, tmp_path) -> None:
    from vre.cli import shell as shell_module

    commands = iter(["campaign", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []

    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [["campaign", "start"]]


def test_cli_tool_profile_configuration_persists_and_affects_preview(
    monkeypatch, tmp_path, capsys
) -> None:
    import json

    from vre.main import run

    profile_path = tmp_path / "tool-profiles.json"
    monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(profile_path))

    run([
        "tools",
        "configure",
        "nmap",
        "--options-json",
        '{"timing": "T4", "service_version": true}',
        "--json",
    ])
    configured = json.loads(capsys.readouterr().out)
    assert configured["tool_id"] == "nmap"
    assert configured["profile"] == {"service_version": True, "timing": "T4"}

    run(["tools", "options", "nmap"])
    assert "Saved profile" in capsys.readouterr().out

    run(["tools", "preview", "nmap", "--target", "192.0.2.10", "--json"])
    preview = json.loads(capsys.readouterr().out)["argv"]
    assert "-T4" in preview
    assert preview.count("-sV") == 1

    run([
        "tools",
        "preview",
        "nmap",
        "--target",
        "192.0.2.10",
        "--timing",
        "T1",
        "--no-service-version",
        "--json",
    ])
    overridden = json.loads(capsys.readouterr().out)["argv"]
    assert "-T1" in overridden
    assert "-sV" not in overridden


def test_cli_tool_configure_interactively_prompts_and_saves_profile(
    monkeypatch, tmp_path, capsys
) -> None:
    import io
    import json

    from vre.main import run

    class TTYInput(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(tmp_path / "profiles.json"))
    monkeypatch.setattr(
        "sys.stdin",
        TTYInput("true\n\n\n22,80\n3\nT4\n\n"),
    )

    run(["tools", "configure", "nmap", "--json"])
    result = json.loads(capsys.readouterr().out)
    assert result["tool_id"] == "nmap"
    assert result["profile"] == {
        "service_version": True,
        "ports": "22,80",
        "retries": 3,
        "timing": "T4",
    }
