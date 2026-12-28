from __future__ import annotations

import io
import re

from prompt_toolkit.document import Document

from vre.cli.branding import print_tui_banner
from vre.cli.shell import (
    _STYLE,
    _command_tree,
    _CommandLexer,
    _guided_evidence_action,
    _guided_stage_plan,
    _guided_stage_task,
    _guided_task_action,
    _list_stage_activity,
    _list_stage_operations,
    _terminal_color_enabled,
    _with_active_engagement_id,
)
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
    assert "open" in tree["stage"]
    assert "external_reconnaissance" in tree["stage"]["open"]
    assert "--json" in tree["stage"]["open"]["external_reconnaissance"]
    assert "operations" in tree["stage"]["external_reconnaissance"]
    assert "plan" in tree["stage"]["external_reconnaissance"]
    assert "run" in tree["stage"]["external_reconnaissance"]
    assert "task" in tree["stage"]["external_reconnaissance"]
    assert {"back", "plan", "run", "activity"} <= set(tree)
    expected_task_commands = {
        "list", "start", "approve", "cancel", "retry", "show", "events",
        "artifacts", "results", "refresh", "help",
    }
    assert expected_task_commands <= set(tree["task"])


def test_shell_task_completion_includes_dependency_and_queue_views():
    tree = _command_tree(_build_parser())
    assert {"graph", "queue", "dependencies"} <= set(tree["task"])


def test_shell_highlights_only_recognized_command_tokens() -> None:
    tree = _command_tree(_build_parser())
    lexer = _CommandLexer(tree)

    assert lexer.lex_document(Document("projects"))(0) == [
        ("class:command", "projects")
    ]
    assert lexer.lex_document(Document("stages list --json"))(0) == [
        ("class:command", "stages"),
        ("class:argument", " "),
        ("class:command", "list"),
        ("class:argument", " "),
        ("class:command", "--json"),
    ]
    assert lexer.lex_document(
        Document("tools preview nmap --timing T4")
    )(0) == [
        ("class:command", "tools"),
        ("class:argument", " "),
        ("class:command", "preview"),
        ("class:argument", " "),
        ("class:command", "nmap"),
        ("class:argument", " "),
        ("class:command", "--timing"),
        ("class:argument", " "),
        ("class:command", "T4"),
    ]
    assert lexer.lex_document(Document("stages open external_reconnaissance"))(0) == [
        ("class:command", "stages"),
        ("class:argument", " "),
        ("class:command", "open"),
        ("class:argument", " "),
        ("class:command", "external_reconnaissance"),
    ]



def test_shell_injects_active_engagement_for_required_nested_commands(monkeypatch):
    from types import SimpleNamespace

    from vre.application import context

    class ContextService:
        def restore(self):
            return SimpleNamespace(
                engagement=SimpleNamespace(engagement_id="active-engagement")
            )

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    parser = _build_parser()

    assert _with_active_engagement_id(parser, ["findings", "list"]) == [
        "findings", "list", "--engagement-id", "active-engagement"
    ]
    assert _with_active_engagement_id(
        parser, ["findings", "list", "--engagement-id", "explicit-engagement"]
    ) == ["findings", "list", "--engagement-id", "explicit-engagement"]

def test_shell_keeps_partial_and_unknown_input_cream_until_enter() -> None:
    tree = _command_tree(_build_parser())
    lexer = _CommandLexer(tree)

    assert lexer.lex_document(Document("proj"))(0) == [
        ("class:argument", "proj")
    ]
    assert lexer.lex_document(Document("madeup"))(0) == [
        ("class:argument", "madeup")
    ]
    assert lexer.lex_document(Document("projects not-a-command"))(0) == [
        ("class:command", "projects"),
        ("class:argument", " not-a-command"),
    ]



def test_tui_banner_has_distinct_workspace_identity() -> None:
    output = io.StringIO()
    print_tui_banner(stream=output, theme="crimson")
    rendered = output.getvalue()

    assert "APTT // OFFENSIVE CORE" in rendered
    assert "TUI // OPERATOR WORKSPACE" in rendered
    assert "READY // ASSESSMENT" not in rendered


def test_shell_uses_bold_white_input_red_aptt_and_distinct_context() -> None:
    default_style = _STYLE.get_attrs_for_style_str("")
    input_style = _STYLE.get_attrs_for_style_str("class:argument")
    command_style = _STYLE.get_attrs_for_style_str("class:command")
    prompt_style = _STYLE.get_attrs_for_style_str("class:prompt")
    context_style = _STYLE.get_attrs_for_style_str("class:context")

    assert default_style.color == "ffffff"
    assert default_style.bold is True
    assert input_style.color == "ffffff"
    assert input_style.bold is True
    assert command_style.color.lower() == "9be6a8"
    assert command_style.bold is True
    assert prompt_style.color.lower() == "b3263e"
    assert prompt_style.bold is True
    assert context_style.color.lower() == "c9a66b"
    assert context_style.color != prompt_style.color
    separator_style = _STYLE.get_attrs_for_style_str("class:prompt.separator")
    assert separator_style.color == "f2ead8"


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


def test_shell_completion_includes_argparse_options_and_enum_values() -> None:
    tree = _command_tree(_build_parser())

    assert {"-h", "--help"} <= set(tree["projects"])
    assert "--json" in tree["stages"]["open"]["external_reconnaissance"]
    assert "--json" in tree["stages"]["open"]["4"]
    assert "4" in tree["stage"]["open"]
    assert "4" not in tree["stage"]["history"]
    assert _build_parser().parse_args(["stages", "open", "4"]).stage_id == "4"
    preview = tree["tools"]["preview"]["nmap"]
    assert "--target" in preview
    assert preview["--timing"] == {
        "T0": None, "T1": None, "T2": None,
        "T3": None, "T4": None, "T5": None,
    }
    assert "--options-json" in tree["tools"]["configure"]["nmap"]
    assert "--json" in tree["tools"]["options"]["nmap"]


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

    run([
        "tools", "preview", "nmap", "--target", "192.0.2.10",
        "--profile", "top_tcp", "--scan-delay", "250ms",
        "--max-rate", "120", "--source-port", "53000",
        "--additional-args", '["--data-length","24"]',
    ])
    advanced_argv = json.loads(capsys.readouterr().out)
    assert advanced_argv[advanced_argv.index("--scan-delay") + 1] == "250ms"
    assert advanced_argv[advanced_argv.index("--max-rate") + 1] == "120"
    assert advanced_argv[advanced_argv.index("-g") + 1] == "53000"
    assert advanced_argv[advanced_argv.index("--data-length") + 1] == "24"



def test_bare_campaign_shell_command_starts_guided_campaign(monkeypatch, tmp_path) -> None:
    from vre.cli import shell as shell_module

    commands = iter(["campaign", "exit"])
    prompts = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, message, **_kwargs):
            prompts.append(message)
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []

    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [["campaign", "start"]]
    assert prompts[0] == [
        ("class:prompt", "aptt"),
        ("class:context", "[host]"),
        ("class:prompt.separator", " > "),
    ]


def test_shell_guides_stage_operation_planning_without_uuid_or_json_flags(monkeypatch):
    from vre.core import operations

    monkeypatch.setattr(
        operations,
        "list_core_operations",
        lambda: [{
            "operation_id": "network.service_inventory",
            "title": "Network service inventory",
            "phase": "external_reconnaissance",
            "entry_points": ["network_target", "ip"],
            "prerequisites": [{
                "kind": "input",
                "key": "target",
                "description": "One IP, CIDR, or hostname.",
            }],
        }],
    )

    class FakeSession:
        def __init__(self):
            self.answers = iter(["1", "1", "192.0.2.10"])

        def prompt(self, *_args, **_kwargs):
            return next(self.answers)

    dispatched = []
    _guided_stage_plan(
        "external_reconnaissance",
        FakeSession(),
        lambda arguments: dispatched.append(list(arguments)),
    )

    assert dispatched == [[
        "operations", "plan",
        "--operation-id", "network.service_inventory",
        "--entry-point", "network_target",
        "--inputs-json", '{"target": "192.0.2.10"}',
    ]]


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
        TTYInput("true\n\n\n22,80\n3\nT4\n\n\n\n\n\n\n\n\n"),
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


def test_shell_guides_task_handoff_from_ready_stage_plan(monkeypatch, capsys):
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context
    from vre.core import operations, task_handoff

    engagement = SimpleNamespace(
        engagement_id="engagement-1",
        status="active",
    )
    plan_record = {
        "plan_id": "plan-internal-uuid",
        "operation_id": "network.service_inventory",
        "request": {"inputs": {"target": "192.0.2.10"}},
        "plan": {
            "status": "ready_for_analysis",
            "execution_gate": {"action_category": "active_scanning"},
        },
    }
    operation = {
        "operation_id": "network.service_inventory",
        "phase": "external_reconnaissance",
        "title": "Network service inventory",
    }

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def __init__(self):
            self.answers = iter(["1"])

        def prompt(self, *_args, **_kwargs):
            return next(self.answers)

    captured = {}
    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(vre.storage, "get_engagement", lambda _id: engagement)
    monkeypatch.setattr(
        vre.storage, "list_core_operation_plans",
        lambda _id, limit: [plan_record],
    )
    monkeypatch.setattr(operations, "list_core_operations", lambda: [operation])
    monkeypatch.setattr(
        task_handoff,
        "handoff_core_operation_plan",
        lambda **kwargs: (
            captured.update(kwargs)
            or {"task": {"task_id": "task-1", "status": "awaiting_operator"}}
        ),
    )

    _guided_stage_task("external_reconnaissance", FakeSession())

    assert captured["engagement_id"] == "engagement-1"
    assert captured["stored_plan"] is plan_record
    assert captured["target"] == "192.0.2.10"
    assert captured["tool_id"] == "nmap"
    assert captured["created_by"] == "cli"
    assert captured["third_party"] is None
    assert captured["approval_required"] is False
    assert len(captured["idempotency_key"]) == 36
    output = capsys.readouterr().out
    assert "Created Task: task-1" in output
    assert "Worker was not started" in output
    assert "Require explicit approval" not in output
    assert "Third-party target?" not in output


def test_shell_task_start_selects_by_number_without_uuid(monkeypatch, capsys):
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context
    from vre.core.tasks import TaskAction

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="task-internal-uuid",
        task_type="network_scan",
        target="192.0.2.10",
        tool_id="nmap",
        status="awaiting_operator",
        priority=50,
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return "1"

    captured = {}
    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(vre.storage, "list_tasks", lambda _id, **_kwargs: [task])
    monkeypatch.setattr(
        vre.storage,
        "transition_task_record",
        lambda task_id, action, actor: (
            captured.update(task_id=task_id, action=action, actor=actor)
            or SimpleNamespace(status="queued")
        ),
    )

    _guided_task_action("start", FakeSession(), lambda _args: None)

    assert captured == {
        "task_id": "task-internal-uuid",
        "action": TaskAction.OPERATOR_START,
        "actor": "cli",
    }
    output = capsys.readouterr().out
    assert "Task 1 is now queued." in output
    assert "Worker was not started" not in output
    assert "task-internal-uuid" not in output




def test_shell_task_artifacts_are_metadata_only_and_do_not_download(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    import pytest

    import vre.storage
    from vre.application import context

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="task-internal-id",
        task_type="network_scan",
        target="192.0.2.10",
        tool_id="nmap",
        status="succeeded",
        priority=50,
    )
    artifact = {
        "artifact_id": "artifact-internal-id",
        "name": "nmap-output.xml",
        "media_type": "application/xml",
        "size_bytes": 100,
        "sha256": "a" * 64,
    }

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class NoPromptSession:
        def prompt(self, *_args, **_kwargs):
            pytest.fail("Artifact metadata listing must not prompt for preview or download.")

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(vre.storage, "list_tasks", lambda _id, **_kwargs: [task])
    monkeypatch.setattr(vre.storage, "list_task_artifacts", lambda _id: [artifact])
    dispatched = []

    _guided_task_action(
        "artifacts", NoPromptSession(), lambda args: dispatched.append(list(args))
    )

    output = capsys.readouterr().out
    assert dispatched == []
    assert "TASK ARTIFACTS // METADATA ONLY" in output
    assert "nmap-output.xml" in output
    assert "task export <task-number> <artifact-number>" in output


def test_shell_stage_open_accepts_number_and_rejects_unknown_stage(
    monkeypatch, tmp_path, capsys
):
    from vre.cli import shell as shell_module

    commands = iter([
        "stage open 4 --json", "stage 4", "stage open random_stage", "exit"
    ])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []
    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [
        ["stages", "open", "poc_engineering", "--json"],
        ["stages", "open", "poc_engineering"],
    ]
    assert "Unknown stage 'random_stage'" in capsys.readouterr().out


def test_shell_poc_template_generation_selects_finding_by_number(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre import poc_engine, storage
    from vre.application import context
    from vre.cli import shell as shell_module

    records = [
        SimpleNamespace(
            finding_id="finding-1",
            finding=SimpleNamespace(
                title="SQL injection", severity="high",
                cve_ids=["CVE-2025-12345"], cwe_ids=["CWE-89"],
            ),
        ),
        SimpleNamespace(
            finding_id="finding-2",
            finding=SimpleNamespace(
                title="Authorization issue", severity="medium",
                cve_ids=[], cwe_ids=["CWE-639"],
            ),
        ),
    ]
    monkeypatch.setattr(
        context, "WorkspaceContextService",
        lambda: SimpleNamespace(restore=lambda: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        )),
    )
    monkeypatch.setattr(storage, "get_engagement_findings", lambda _id: records)
    captured = {}
    monkeypatch.setattr(
        poc_engine,
        "generate_vulnerability_poc_templates_for_finding",
        lambda **kwargs: captured.update(kwargs) or {
            "generated_count": 2,
            "generated": [
                {"template": "cwe_89", "poc": {"title": "SQL injection — CWE-89"},
                 "validation": {"status": "passed"}},
                {"template": "cve_2025_12345", "poc": {"title": "SQL injection — CVE"},
                 "validation": {"status": "passed"}},
            ],
        },
    )

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return "1"

    shell_module._guided_poc_template_generation(FakeSession())
    output = capsys.readouterr().out
    assert captured == {
        "engagement_id": "engagement-1",
        "finding_id": "finding-1",
        "author": "operator",
    }
    assert "01. SQL injection" in output
    assert "cwe_89" in output
    assert "cve_2025_12345" in output


def test_shell_stage_open_explicit_form_dispatches_stage_id(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter(["stage open external_reconnaissance", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []

    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [["stages", "open", "external_reconnaissance"]]


def test_shell_stage_open_poc_engineering_enters_the_poc_workbench(
    monkeypatch, tmp_path, capsys
):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="poc-stage-engagement", status="active")
    state = {"stage_id": None}
    commands = iter(["stage open poc_engineering", "exit"])

    class ContextService:
        def restore(self):
            return SimpleNamespace(
                engagement=engagement,
                context=SimpleNamespace(stage_id=state["stage_id"]),
            )

        def select_stage(self, stage_id):
            state["stage_id"] = stage_id

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [])
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []

    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    output = capsys.readouterr().out
    assert dispatched == [["stages", "open", "poc_engineering"]]
    assert state["stage_id"] == "poc_engineering"
    assert "POC WORKBENCH // poc_engineering" in output
    assert "No PoCs are linked to the active Engagement yet." in output


def test_shell_guides_evidence_add_with_human_readable_subject_selection(monkeypatch):
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context

    engagement = SimpleNamespace(engagement_id="engagement-1", status="active")
    asset = SimpleNamespace(
        asset_id="asset-1", asset_type="hostname", canonical_value="app.example.test"
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def __init__(self):
            self.answers = iter([
                "1", "1", "observation", "observed", "manual", "operator",
                "", "", "", "", "", "", "{}", "",
            ])

        def prompt(self, *_args, **_kwargs):
            return next(self.answers)

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(
        vre.storage, "list_assets",
        lambda _engagement_id: [{"asset": asset}],
    )
    monkeypatch.setattr(vre.storage, "list_asset_relationships", lambda _id: [])
    monkeypatch.setattr(vre.storage, "get_engagement_findings", lambda _id: [])
    monkeypatch.setattr(
        vre.storage, "list_engagement_attack_path_claims", lambda _id: []
    )
    captured = []
    _guided_evidence_action("add", FakeSession(), lambda args: captured.append(list(args)))

    assert captured
    arguments = captured[0]
    assert arguments[arguments.index("--subject-kind") + 1] == "asset"
    assert arguments[arguments.index("--subject-id") + 1] == "asset-1"
    assert arguments[arguments.index("--context-json") + 1] == "{}"


def test_shell_restores_and_persists_campaign_stage_across_sessions(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from vre.application import context
    from vre.cli import shell as shell_module

    state = {"stage_id": None}
    engagement = SimpleNamespace(status="active", engagement_id="engagement-1")

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(
                engagement=engagement,
                context=SimpleNamespace(stage_id=state["stage_id"]),
            )

        def select_stage(self, stage_id):
            state["stage_id"] = stage_id

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    prompts = []
    commands = iter(["stage open reporting", "exit"])
    shell_module.run_shell(_build_parser(), lambda _args: None)
    assert state["stage_id"] == "reporting"
    assert ("class:context", "[reporting]") in prompts[1]

    prompts.clear()
    commands = iter(["exit"])
    shell_module.run_shell(_build_parser(), lambda _args: None)
    assert ("class:context", "[reporting]") in prompts[0]


def test_shell_stage_context_is_persisted_in_prompt_until_back(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter(["stage open external_reconnaissance", "back", "exit"])
    prompts = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(
        _build_parser(),
        lambda _arguments: None,
    )

    assert ("class:context", "[external_reconnaissance]") in prompts[1]
    assert ("class:context", "[host]") in prompts[2]


def test_shell_guides_poc_start_without_manual_ids_or_source_execution(
    monkeypatch, tmp_path, capsys
):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="engagement-1")
    poc = SimpleNamespace(
        poc_id="poc-1", title="Diagnostic check", poc_type="diagnostic",
        current_revision=2,
    )
    created = {}
    prompts = iter(["1", "yes", "authorized validation in the lab"])

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return next(prompts)

    def start(poc_id, **kwargs):
        created.update(poc_id=poc_id, **kwargs)
        return SimpleNamespace(attempt_id="attempt-1")

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [poc])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(poc_engine, "start_poc_execution_attempt", start)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    shell_module._guided_poc_workbench(FakeSession(), action="start")

    output = capsys.readouterr().out
    assert created["poc_id"] == "poc-1"
    assert created["risk_acknowledged"] is True
    assert created["acknowledgement_reason"] == "authorized validation in the lab"
    assert len(created["idempotency_key"]) == 36
    assert "did not execute the source" in output


def test_shell_guides_direct_poc_run_and_persists_process_output(
    monkeypatch, capsys, tmp_path
):
    from types import SimpleNamespace

    from vre import poc_engine, poc_runtime
    from vre.application import context
    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="engagement-run")
    poc = SimpleNamespace(
        poc_id="poc-run", title="Operator PoC", poc_type="exploit",
        current_revision=2, language="python", runtime=None,
    )
    revision = SimpleNamespace(
        revision_number=2, source_code="print('revision two')",
        source_sha256="a" * 64,
    )
    prompts = iter(["1", "2", "", "--target example.test", "", "", "yes", "approved run"])
    started = {}
    finalized = {}

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return next(prompts)

    def start(poc_id, **kwargs):
        started.update(poc_id=poc_id, **kwargs)
        return SimpleNamespace(attempt_id="attempt-run", task_id=None)

    def finish(attempt_id, **kwargs):
        finalized.update(attempt_id=attempt_id, **kwargs)
        return SimpleNamespace(
            attempt_id=attempt_id, status=kwargs["outcome"],
            evidence_record_ids=["evidence-run"], task_id=None,
        )

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [poc])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(poc_engine, "get_poc_revision", lambda *_args: revision)
    monkeypatch.setattr(poc_engine, "start_poc_execution_attempt", start)
    monkeypatch.setattr(poc_engine, "record_poc_execution_result", finish)
    monkeypatch.setattr(poc_runtime, "resolve_poc_runtime", lambda *_args: ["python"])
    monkeypatch.setattr(
        poc_runtime,
        "execute_poc_source",
        lambda **_kwargs: {
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": ["--target", "example.test"],
            "exit_code": 0,
            "error": None,
            "stdout": "revision two\n",
            "stderr": "",
        },
    )
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    shell_module._guided_poc_workbench(FakeSession(), action="run")

    output = capsys.readouterr().out
    assert started["revision_number"] == 2
    assert started["risk_acknowledged"] is True
    assert finalized["process_result"]["stdout"] == "revision two\n"
    assert finalized["outcome"] == "succeeded"
    assert "Evidence records linked: 1" in output
    assert "revision two" in output


def test_shell_queues_acknowledged_poc_revision_for_worker(
    monkeypatch, capsys, tmp_path
):
    from types import SimpleNamespace

    from vre import poc_engine, poc_runtime
    from vre.application import context
    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="engagement-queue")
    poc = SimpleNamespace(
        poc_id="poc-queue", title="Queued PoC", poc_type="diagnostic",
        current_revision=2, language="python", runtime=None,
        engagement_id=engagement.engagement_id, finding_id="finding-queue",
    )
    revision = SimpleNamespace(
        revision_number=2, source_code="print('queued')", source_sha256="c" * 64,
    )
    prompts = iter([
        "1", "2", "python3", "--target example.test", "/tmp", "15",
        "yes", "approved queued validation",
    ])
    started = {}

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return next(prompts)

    def start(poc_id, **kwargs):
        started.update(poc_id=poc_id, **kwargs)
        return SimpleNamespace(attempt_id="attempt-queue", task_id="task-queue")

    def reject_local_execution(**_kwargs):
        raise AssertionError("Queue mode must not execute locally.")

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [poc])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(poc_engine, "get_poc_revision", lambda *_args: revision)
    monkeypatch.setattr(poc_engine, "start_poc_execution_attempt", start)
    monkeypatch.setattr(poc_runtime, "resolve_poc_runtime", lambda *_args: ["python3"])
    monkeypatch.setattr(poc_runtime, "execute_poc_source", reject_local_execution)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    shell_module._guided_poc_workbench(FakeSession(), action="queue")

    output = capsys.readouterr().out
    assert started["poc_id"] == poc.poc_id
    assert started["execution_mode"] == "worker_queued"
    assert started["revision_number"] == 2
    assert started["runtime_command"] == "python3"
    assert started["arguments"] == ["--target", "example.test"]
    assert started["working_directory"] == "/tmp"
    assert started["timeout_seconds"] == 15
    assert started["risk_acknowledged"] is True
    assert "Task task-queue" in output


def test_shell_poc_workbench_shows_active_and_unbound_pocs_only(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    def poc(poc_id, title, engagement_id):
        return SimpleNamespace(
            poc_id=poc_id, title=title, poc_type="diagnostic", current_revision=1,
            engagement_id=engagement_id,
        )

    records = [
        poc("poc-active", "Active PoC", "engagement-active"),
        poc("poc-standalone", "Standalone PoC", None),
        poc("poc-other", "Other campaign PoC", "engagement-other"),
    ]
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: records)
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(
        context,
        "WorkspaceContextService",
        lambda: SimpleNamespace(restore=lambda: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-active"),
            context=SimpleNamespace(stage_id="poc_engineering"),
        )),
    )

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            raise AssertionError("List view must not prompt for a PoC.")

    shell_module._guided_poc_workbench(FakeSession(), action="list")
    output = capsys.readouterr().out
    assert "Active PoC" in output
    assert "Standalone PoC" in output
    assert "Other campaign PoC" not in output


def test_shell_poc_workbench_lists_standalone_pocs_without_engagement(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    standalone = SimpleNamespace(
        poc_id="poc-standalone", title="Standalone diagnostic",
        poc_type="diagnostic", current_revision=1, engagement_id=None,
    )
    campaign = SimpleNamespace(
        poc_id="poc-campaign", title="Campaign-only PoC",
        poc_type="exploit", current_revision=1, engagement_id="engagement-other",
    )
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [standalone, campaign])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(
        context,
        "WorkspaceContextService",
        lambda: SimpleNamespace(restore=lambda: SimpleNamespace(
            engagement=None, context=SimpleNamespace(stage_id="poc_engineering"),
        )),
    )

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            raise AssertionError("Standalone list view must not prompt.")

    shell_module._guided_poc_workbench(FakeSession(), action="list")
    output = capsys.readouterr().out
    assert "Standalone diagnostic" in output
    assert "Campaign-only PoC" not in output
    assert "POC WORKBENCH // poc_engineering" in output


def test_shell_rejects_worker_queue_for_standalone_poc_before_configuration(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    standalone = SimpleNamespace(
        poc_id="poc-standalone", title="Standalone diagnostic",
        poc_type="diagnostic", current_revision=1, engagement_id=None,
    )
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [standalone])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(
        context,
        "WorkspaceContextService",
        lambda: SimpleNamespace(restore=lambda: SimpleNamespace(
            engagement=None, context=SimpleNamespace(stage_id="poc_engineering"),
        )),
    )

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return "1"

    shell_module._guided_poc_workbench(FakeSession(), action="queue")
    output = capsys.readouterr().out
    assert "Worker queue requires a PoC linked to a Finding" in output
    assert "run locally" in output


def test_shell_guides_poc_show_by_number_without_exposing_uuid(
    monkeypatch, capsys
):
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    poc = SimpleNamespace(
        poc_id="poc-show", title="Operator PoC", purpose="Validate behavior",
        poc_type="exploit", origin="generated_exploit", language="python",
        runtime=None, current_revision=2, cve_ids=["CVE-2025-1234"],
        cwe_ids=["CWE-639"], finding_id="finding-show",
    )
    revision = SimpleNamespace(
        revision_number=2, source_sha256="a" * 64, source_code="print('proof')",
        author="operator", created_at=datetime.now(UTC),
    )
    validation = SimpleNamespace(
        status="passed", revision_number=2, created_at=datetime.now(UTC),
        checks=[SimpleNamespace(
            status="passed", check_id="syntax", summary="Python syntax valid."
        )],
    )
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [poc])
    monkeypatch.setattr(poc_engine, "get_poc", lambda _id: poc)
    monkeypatch.setattr(poc_engine, "get_poc_revision", lambda *_args: revision)
    monkeypatch.setattr(poc_engine, "list_poc_revisions", lambda _id: [revision])
    monkeypatch.setattr(poc_engine, "list_poc_validations", lambda _id: [validation])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(poc_engine, "list_poc_execution_events", lambda _id: [])
    monkeypatch.setattr(
        context,
        "WorkspaceContextService",
        lambda: SimpleNamespace(restore=lambda: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-show"),
            context=SimpleNamespace(stage_id="poc_engineering"),
        )),
    )

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return "1"

    shell_module._guided_poc_workbench(FakeSession(), action="show")
    output = capsys.readouterr().out
    assert "Operator PoC" in output
    assert "CVE-2025-1234" in output
    assert "CWE-639" in output
    assert "Latest static validation: PASSED" in output
    assert "print('proof')" in output


def test_shell_guides_poc_result_for_running_attempt(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="engagement-1")
    poc = SimpleNamespace(
        poc_id="poc-1", title="Diagnostic check", poc_type="diagnostic",
        current_revision=2,
    )
    attempt = SimpleNamespace(
        attempt_id="attempt-1", status="running", revision_number=2,
        created_at="2026-12-25T10:00:00Z",
    )
    prompts = iter(["1", "1", "succeeded", "Observed expected behavior", ""])
    recorded = {}

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return next(prompts)

    def finish(attempt_id, **kwargs):
        recorded.update(attempt_id=attempt_id, **kwargs)
        return SimpleNamespace(
            attempt_id=attempt_id, status=kwargs["outcome"],
            evidence_record_ids=[],
        )

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [poc])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [attempt])
    monkeypatch.setattr(poc_engine, "record_poc_execution_result", finish)

    shell_module._guided_poc_workbench(FakeSession(), action="result")

    assert recorded["attempt_id"] == "attempt-1"
    assert recorded["outcome"] == "succeeded"
    assert recorded["summary"] == "Observed expected behavior"
    assert recorded["evidence_record_ids"] == []
    assert "succeeded" in capsys.readouterr().out


def test_stage_help_lists_context_commands_and_registered_operations(monkeypatch, capsys):
    from vre.cli import shell as shell_module
    from vre.core import operations

    monkeypatch.setattr(
        operations,
        "list_stage_operations",
        lambda _stage_id: [
            {"title": "Network service inventory", "operation_id": "network.service_inventory"}
        ],
    )

    shell_module._print_stage_help("external_reconnaissance")

    output = capsys.readouterr().out
    assert "APTT STAGE // external_reconnaissance" in output
    assert "operations" in output
    assert "plan" in output
    assert "run" in output
    assert "activity" in output
    assert "back" in output


def test_stage_help_can_show_focused_command_description(capsys):
    from vre.cli.shell import _print_stage_help

    _print_stage_help("reporting", "plan")

    output = capsys.readouterr().out
    assert "Select an operation" in output
    assert "operations" not in output


def test_shell_back_returns_to_global_command_context(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter([
        "stage open external_reconnaissance",
        "help",
        "back",
        "help",
        "projects list",
        "exit",
    ])
    prompts = []
    dispatched = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda args: dispatched.append(list(args or [])))

    assert ("class:context", "[external_reconnaissance]") in prompts[1]
    assert ("class:context", "[host]") in prompts[3]
    assert dispatched == [
        ["stages", "open", "external_reconnaissance"],
        ["projects", "list"],
    ]


def test_shell_back_persists_stage_clear_for_active_engagement(
    monkeypatch, tmp_path
):
    from types import SimpleNamespace

    from vre.application import context
    from vre.cli import shell as shell_module

    commands = iter(["stage open external_reconnaissance", "back", "exit"])
    prompts = []
    stage_updates = []
    state = {"stage_id": None}

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(
                engagement=SimpleNamespace(status="active"),
                context=SimpleNamespace(stage_id=state["stage_id"]),
            )

        def select_stage(self, stage_id):
            stage_updates.append(stage_id)
            state["stage_id"] = stage_id

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda _arguments: None)

    assert stage_updates == ["external_reconnaissance", None]
    assert state["stage_id"] is None
    assert ("class:context", "[host]") in prompts[2]


def test_shell_stage_open_without_stage_lists_available_stages(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter(["stage open", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []

    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [["stages", "list"]]


def test_stage_operation_discovery_filters_by_lifecycle_phase(monkeypatch, capsys):
    from vre.core import operations

    monkeypatch.setattr(
        operations,
        "list_core_operations",
        lambda: [
            {
                "operation_id": "network.service_inventory",
                "title": "Network service inventory",
                "description": "Identify exposed services.",
                "entry_points": ["network_target"],
                "prerequisites": [
                    {"kind": "input", "key": "network_target", "description": "Target network"}
                ],
                "assessment_profiles": ["black_box", "hybrid"],
                "action_category": "active_scanning",
                "expected_evidence": ["network.services"],
                "phase": "external_reconnaissance",
            },
            {
                "operation_id": "web.vulnerability_scan",
                "title": "Web vulnerability scan",
                "description": "Inspect web applications.",
                "phase": "vulnerability_research",
            },
        ],
    )

    _list_stage_operations("external_reconnaissance")

    output = capsys.readouterr().out
    assert "Network service inventory" in output
    assert "Identify exposed services." in output
    assert "Entry points: network_target" in output
    assert "Required inputs: network_target" in output
    assert "Assessment profiles: black_box, hybrid" in output
    assert "Action category: active_scanning" in output
    assert "Produces evidence: network.services" in output
    assert "Web vulnerability scan" not in output


def test_stage_activity_shows_stage_plans_and_shared_engagement_records(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    import vre.storage as storage
    from vre.application import context
    from vre.core import operations

    class FakeContext:
        def restore(self):
            return SimpleNamespace(
                engagement=SimpleNamespace(engagement_id="engagement-1")
            )

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContext)
    monkeypatch.setattr(
        operations,
        "list_stage_operations",
        lambda _stage_id: [
            {"operation_id": "network.service_inventory", "title": "Service inventory"}
        ],
    )
    monkeypatch.setattr(
        storage,
        "list_core_operation_plans",
        lambda _engagement_id, limit: [
            {
                "operation_id": "network.service_inventory",
                "plan": {
                    "status": "needs_prerequisites",
                    "missing_prerequisites": [{"key": "network_target"}],
                },
            }
        ],
    )
    activity_task = SimpleNamespace(
        task_id="task-1",
        input={
            "aptt_core_operation": {
                "operation_id": "network.service_inventory"
            }
        },
        target="192.0.2.10",
        tool_id="nmap",
        status="queued",
        result={"report_id": 42},
        worker_id="worker-1",
        heartbeat_at=None,
    )
    monkeypatch.setattr(
        storage, "list_tasks", lambda _engagement_id, limit: [activity_task]
    )
    monkeypatch.setattr(
        storage, "get_engagement_findings",
        lambda _engagement_id: [SimpleNamespace(last_report_id=42)],
    )
    monkeypatch.setattr(
        storage, "list_engagement_evidence_records",
        lambda _engagement_id, limit: [object(), object()],
    )
    monkeypatch.setattr(
        storage,
        "list_engagement_core_operation_refreshes",
        lambda _engagement_id, limit: [{
            "task_id": "task-1",
            "event_type": "core_operation_candidates_refreshed",
            "payload": {
                "candidate_count": 4,
                "summary": {"ready_count": 2},
                "candidates": [{
                    "operation_id": "network.dns_resolution",
                    "status": "ready_for_analysis",
                }],
            },
        }],
    )

    _list_stage_activity("external_reconnaissance")

    output = capsys.readouterr().out
    # Stage activity intentionally styles headings, labels and values separately.
    # Assert on the readable terminal text rather than ANSI escape boundaries.
    plain_output = re.sub(r"\x1b\[[0-9;]*m", "", output)
    assert "Plans: 1" in plain_output
    assert "Tasks: 1" in plain_output
    assert "Findings: 1" in plain_output
    assert "Engagement evidence records: 2" in plain_output
    assert "Latest plan: Service inventory · needs_prerequisites" in plain_output
    assert "Unresolved prerequisites: network_target" in plain_output
    assert "LATEST PLANNER REFRESH // WORKER COMPLETION" in plain_output
    assert "Candidates: 4  ·  Ready: 2" in plain_output
    assert "network.dns_resolution: ready_for_analysis" in plain_output


def test_shell_stage_completion_exposes_operation_discovery():
    tree = _command_tree(_build_parser())

    assert "operations" in tree["stage"]["external_reconnaissance"]
    assert "activity" in tree["stage"]["external_reconnaissance"]
    assert "history" in tree["stage"]["external_reconnaissance"]



def test_shell_renders_successful_command_output_in_green(monkeypatch, tmp_path):
    from prompt_toolkit.formatted_text import ANSI

    from vre.cli import shell as shell_module

    commands = iter(["projects list", "exit"])
    rendered = []
    monkeypatch.setattr(
        shell_module,
        "print_formatted_text",
        lambda value, **kwargs: rendered.append((value, kwargs)),
    )
    monkeypatch.setattr(shell_module, "_terminal_color_enabled", lambda *_args: True)

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    def dispatch(_arguments):
        print("PROJECTS")

    shell_module.run_shell(_build_parser(), dispatch)

    assert len(rendered) == 1
    assert isinstance(rendered[0][0], ANSI)
    assert rendered[0][1]["style"] is shell_module._STYLE
    assert rendered[0][1]["end"] == ""


def test_shell_info_dispatch_keeps_stdout_attached_for_banner_animation(
    monkeypatch, tmp_path, capsys
):
    import sys

    from vre.cli import shell as shell_module

    commands = iter(["info", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    attached_streams = []

    def dispatch(arguments):
        attached_streams.append(sys.stdout)
        print("INFO-OUTPUT")

    shell_module.run_shell(_build_parser(), dispatch)

    assert attached_streams
    assert not isinstance(attached_streams[0], io.StringIO)
    assert "INFO-OUTPUT" in capsys.readouterr().out


def test_bare_stages_shell_command_lists_stages_instead_of_help(
    monkeypatch, tmp_path
):
    from vre.cli import shell as shell_module

    commands = iter(["stages", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []
    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [["stages", "list"]]


def test_shell_ctrl_c_at_prompt_clears_input_without_exiting(
    monkeypatch, tmp_path
):
    from vre.cli import shell as shell_module

    responses = iter([KeyboardInterrupt(), "exit"])
    prompt_calls = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            prompt_calls.append(True)
            response = next(responses)
            if isinstance(response, BaseException):
                raise response
            return response

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda _arguments: None)

    assert len(prompt_calls) == 2


def test_shell_ctrl_c_during_stage_plan_returns_to_shell(
    monkeypatch, tmp_path, capsys
):
    from vre.cli import shell as shell_module

    commands = iter(["stage external_reconnaissance plan", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    def cancel_plan(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(shell_module, "_guided_stage_plan", cancel_plan)
    dispatched = []
    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [["stages", "open", "external_reconnaissance"]]
    assert "Cancelled; returning to APTT Shell." in capsys.readouterr().out


def test_shell_help_documents_update_builtin(monkeypatch, tmp_path, capsys):
    from vre.cli import shell as shell_module

    commands = iter(["help", "help update", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda _args: None)

    output = capsys.readouterr().out
    assert "CLI SHELL BUILT-INS" in output
    assert "Run scripts/update.sh" in output
    assert "APTT CLI SHELL // update" in output
    assert "not as 'aptt update'" in output


def test_shell_preserves_argparse_help_output_and_continues(monkeypatch, tmp_path, capsys):
    from vre.cli import shell as shell_module

    commands = iter(["projects -h", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    def dispatch(arguments):
        assert list(arguments) == ["projects", "-h"]
        print("usage: aptt projects")
        raise SystemExit(0)

    shell_module.run_shell(_build_parser(), dispatch)

    output = capsys.readouterr().out
    assert "usage: aptt projects" in output
    assert output.count("usage: aptt projects") == 1
    assert "\033[38;2;155;230;168m" not in output


def test_shell_stages_open_plural_form_enters_stage_context(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter(["stages open external_reconnaissance", "exit"])
    prompts = []
    dispatched = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass
        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    shell_module.run_shell(_build_parser(), lambda args: dispatched.append(list(args or [])))
    assert dispatched == [["stages", "open", "external_reconnaissance"]]
    assert ("class:context", "[external_reconnaissance]") in prompts[1]


def test_shell_output_preserves_command_colors_without_blanket_green(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module
    monkeypatch.setattr(shell_module, "_terminal_color_enabled", lambda *_args: True)
    commands = iter(["projects list", "exit"])
    rendered = []
    class FakeSession:
        def __init__(self, **_kwargs):
            pass
        def prompt(self, *_args, **_kwargs):
            return next(commands)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    monkeypatch.setattr(
        shell_module, "print_formatted_text",
        lambda value, **_kwargs: rendered.append(value),
    )
    def dispatch(_args):
        print("ordinary output")
        print("\033[31merror\033[0m")
    shell_module.run_shell(_build_parser(), dispatch)
    assert len(rendered) == 1
    output = rendered[0].value
    assert "COMMAND // projects list" in output
    assert "ordinary output" in output
    assert "\033[38;5;223m" in output
    assert "\033[38;5;196merror" in output
    assert "\033[38;5;114m" not in output

def test_shell_guides_review_of_completed_core_task_artifact(monkeypatch, capsys):
    import hashlib
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context
    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id='engagement-1')
    plan = {
        'plan_id': 'plan-1', 'plan_sha256': 'a' * 64,
        'operation_id': 'network.service_inventory', 'entry_point': 'network_target',
    }
    task = SimpleNamespace(
        task_id='task-1', task_type='network_scan', target='192.0.2.10',
        tool_id='nmap', status='succeeded', priority=50, attempt=2, result=None,
        input={'aptt_core_operation': dict(plan)},
    )
    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)
    class FakeSession:
        def __init__(self):
            self.answers = iter(['1', '1', 'accept', '1', 'Reviewed service inventory'])
        def prompt(self, *_args, **_kwargs):
            return next(self.answers)
    monkeypatch.setattr(context, 'WorkspaceContextService', ContextService)
    monkeypatch.setattr(vre.storage, 'list_tasks', lambda _id, **_kwargs: [task])
    artifact_content = b'<nmaprun><host /></nmaprun>'
    artifact_sha256 = hashlib.sha256(artifact_content).hexdigest()
    monkeypatch.setattr(vre.storage, 'list_task_artifacts', lambda _id: [{
        'artifact_id': 'artifact-1', 'name': 'nmap.xml', 'media_type': 'application/xml',
        'size_bytes': len(artifact_content), 'sha256': artifact_sha256, 'attempt': 2,
    }])
    monkeypatch.setattr(vre.storage, 'get_task_artifact', lambda _tid, _aid: {
        'content': artifact_content, 'media_type': 'application/xml',
        'attempt': 2, 'task_status': 'succeeded',
    })
    monkeypatch.setattr(vre.storage, 'get_core_operation_plan', lambda _eid, _pid: plan)
    monkeypatch.setattr(
        'vre.core.operations.list_core_operations',
        lambda: [{
            'operation_id': 'network.service_inventory',
            'title': 'Network service inventory',
            'expected_evidence': ['network.service_inventory'],
        }],
    )
    dispatched = []
    _guided_task_action('review', FakeSession(), lambda args: dispatched.append(list(args)))
    assert 'ARTIFACT CONTENT PREVIEW // INTEGRITY VERIFIED' in capsys.readouterr().out
    assert dispatched == [[
        'operations', 'review-artifact', '--engagement-id', 'engagement-1',
        '--plan-id', 'plan-1', '--artifact-id', 'artifact-1',
        '--decision', 'accepted', '--actor', 'cli',
        '--evidence-category', 'network.service_inventory',
        '--rationale', 'Reviewed service inventory',
    ]]

def test_shell_run_passes_the_newly_created_plan_to_task_handoff(
    monkeypatch, tmp_path
):
    from vre.cli import shell as shell_module

    commands = iter(["stages open external_reconnaissance", "run", "exit"])
    calls = []
    prompts = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    def fake_plan(stage_id, _session, _dispatch, *, plan_result):
        assert stage_id == "external_reconnaissance"
        plan_result.append("new-plan-id")

    def fake_task(stage_id, _session, *, start_after_handoff=False, plan_id=None):
        calls.append((stage_id, start_after_handoff, plan_id))

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    monkeypatch.setattr(shell_module, "_guided_stage_plan", fake_plan)
    monkeypatch.setattr(shell_module, "_guided_stage_task", fake_task)

    dispatched = []
    shell_module.run_shell(
        _build_parser(),
        lambda args: dispatched.append(list(args or [])),
    )

    assert dispatched == [["stages", "open", "external_reconnaissance"]]
    assert any(
        fragment == ("class:context", "[external_reconnaissance]")
        for fragment in prompts[1]
    )
    assert calls == [("external_reconnaissance", True, "new-plan-id")]


def test_shell_plan_output_is_a_short_human_readable_summary():
    import json

    from vre.cli.shell import _format_shell_result

    output = _format_shell_result(
        ["operations", "plan"],
        json.dumps({
            "selected_operation": "network.service_inventory",
            "selected_phase": "external_reconnaissance",
            "entry_point": "ip",
            "status": "ready_for_analysis",
            "execution_gate": {
                "action_category": "active_scanning",
                "scope_mode": "unscoped",
            },
            "missing_prerequisites": [],
            "expected_evidence": ["network.hosts", "network.services"],
            "stealth_strategy": {"large": "internal details"},
        }),
    )

    assert "PLAN SAVED // NOT EXECUTED" in output
    assert "network.service_inventory" in output
    assert "Scope mode: unscoped" in output
    assert "Next: run" in output
    assert "stealth_strategy" not in output


def test_shell_operations_list_renders_operation_cards():
    import json

    from vre.cli.shell import _format_shell_result

    output = _format_shell_result(
        ["operations", "list", "--stage", "external_reconnaissance"],
        json.dumps([{
            "operation_id": "network.service_inventory",
            "title": "Network service inventory",
            "summary": "Inventory reachable services.",
            "phase": "external_reconnaissance",
            "entry_points": ["ip", "cidr"],
            "expected_evidence": ["network.hosts", "network.services"],
        }]),
    )

    assert "OPERATIONS // 1 REGISTERED" in output
    assert "Network service inventory" in output
    assert "Inventory reachable services." in output
    assert "Evidence produced: network.hosts, network.services" in output


def test_shell_formats_artifact_review_and_planner_followups():
    import json

    from vre.cli.shell import _format_shell_result

    output = _format_shell_result(
        ["operations", "review-artifact", "--artifact-id", "artifact-secret"],
        json.dumps({
            "review": {
                "decision": "accepted",
                "evidence_category": "network.services",
                "rationale": "Reviewed the current Nmap output.",
            },
            "campaign_refresh": {
                "summary": {"operation_count": 8, "ready_count": 2},
                "candidates": [{
                    "phase": "internal_reconnaissance",
                    "operation_id": "network.dns_resolution",
                    "status": "ready_for_analysis",
                    "missing_prerequisites": [],
                }],
            },
        }),
    )

    assert "ARTIFACT REVIEW // RECORDED" in output
    assert "Decision: accepted" in output
    assert "Evidence category: network.services" in output
    assert "PLANNER REFRESH // AFTER ARTIFACT REVIEW" in output
    assert "network.dns_resolution: ready_for_analysis" in output
    assert "artifact-secret" not in output


def test_help_output_preserves_multiword_commands_and_aligns_columns():
    import re

    from vre.cli.shell import _format_help_output

    rendered = _format_help_output(
        "APTT CLI SHELL\n"
        "  poc generate-templates-from-finding  Generate templates for a Finding.\n"
        "  stage open                            Open a lifecycle stage.\n"
        "  help                                  Show help.\n"
    )
    plain = re.sub(r"\x1b\[[0-9;]*m", "", rendered)
    assert "\x1b[38;5;114mpoc generate-templates-from-finding\x1b[0m" in rendered
    assert "\x1b[38;5;114mstage open\x1b[0m" in rendered
    assert "\x1b[38;5;223mGenerate templates for a Finding." in rendered
    descriptions = [
        line.index(description)
        for line in plain.splitlines()
        for description in ("Generate templates", "Open a lifecycle", "Show help.")
        if description in line
    ]
    assert len(descriptions) == 3
    assert len(set(descriptions)) == 1


def test_stage_help_colors_complete_multiword_commands_and_aligns_columns():
    import re
    from contextlib import redirect_stdout
    from io import StringIO

    from vre.cli.shell import _format_help_output, _print_stage_help_plain

    output = StringIO()
    with redirect_stdout(output):
        _print_stage_help_plain("poc_engineering")
    rendered = _format_help_output(output.getvalue())
    plain = re.sub(r"\x1b\[[0-9;]*m", "", rendered)

    assert "\x1b[38;5;114mpoc generate-templates\x1b[0m" in rendered
    assert "\x1b[38;5;114moperations configure\x1b[0m" in rendered
    assert "\x1b[38;5;223mSelect a Finding by number" in rendered
    description_columns = [
        line.index(description)
        for line in plain.splitlines()
        for description in (
            "Select a Finding by number",
            "Choose an operation and configure",
            "Execute a selected editable PoC revision",
        )
        if description in line
    ]
    assert len(description_columns) == 4
    assert len(set(description_columns)) == 1


def test_stage_selector_resolves_only_registered_stages():
    from vre.cli.shell import _ASSESSMENT_STAGE_IDS, _resolve_stage_selector

    assert _resolve_stage_selector("1") == "engagement_setup"
    assert _resolve_stage_selector("12") == "reporting"
    assert _resolve_stage_selector("4") == "poc_engineering"
    assert _resolve_stage_selector("poc_engineering") == "poc_engineering"
    assert _resolve_stage_selector("0") is None
    assert _resolve_stage_selector("13") is None
    assert _resolve_stage_selector("made_up_stage") is None
    assert len(_ASSESSMENT_STAGE_IDS) == 12


def test_help_output_uses_distinct_command_and_description_styles():
    from vre.cli.shell import _format_help_output

    rendered = _format_help_output(
        "APTT STAGE // external_reconnaissance\n"
        "Available commands:\n"
        "  operations List registered operations.\n"
        "  plan       Save a plan without starting a Task.\n"
        "  run        Create and queue a Task.\n"
    )

    assert "\x1b[38;5;114moperations\x1b[0m" in rendered
    assert "\x1b[38;5;223mList registered operations." in rendered
    assert "\x1b[38;5;114mplan\x1b[0m" in rendered
    assert "\x1b[38;5;114mrun\x1b[0m" in rendered


def test_operation_status_lists_task_state_and_finding_details(monkeypatch, capsys):
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from vre.cli.shell import _list_operation_status_plain

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
        status=SimpleNamespace(value="running"),
        tool_id="nmap",
        target="192.0.2.10",
        attempt=1,
        worker_id="worker-1",
        heartbeat_at=datetime.now(UTC),
        error=None,
        result={"report_id": 42, "parsed": {
            "hosts": [{"address": "192.0.2.10"}],
            "services": [], "findings": [],
        }},
    )
    finding = SimpleNamespace(
        last_report_id=42,
        status="new",
        finding=SimpleNamespace(severity="high", title="Example finding"),
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr(
        "vre.core.operations.list_core_operations",
        lambda: [{
            "operation_id": "network.service_inventory",
            "title": "Network service inventory",
            "phase": "external_reconnaissance",
        }],
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr("vre.storage.list_core_operation_plans", lambda *_args, **_kwargs: [])
    monkeypatch.setattr("vre.storage.get_engagement_findings", lambda *_args: [finding])
    monkeypatch.setattr("vre.storage.list_task_artifacts", lambda *_args: [])
    monkeypatch.setattr("vre.storage.list_task_events", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(
        "vre.storage.get_engagement_report_source", lambda *_args: {"report_id": 42}
    )
    monkeypatch.setattr(
        "vre.storage.list_engagement_core_operation_refreshes", lambda *_args, **_kwargs: []
    )

    _list_operation_status_plain()
    output = capsys.readouterr().out
    assert "OPERATIONS STATUS // ALL STAGES" in output
    assert "Latest: running" in output
    assert "worker-1" in output
    assert "Findings from report 42: 1" in output
    assert "Example finding" in output


def test_operation_watch_rejects_unsafe_poll_intervals():
    import pytest

    from vre.cli.shell import _watch_operation_status

    with pytest.raises(ValueError, match="between 1 and 30"):
        _watch_operation_status(interval=0)


def test_operation_catalog_separates_title_identifier_and_purpose():
    from vre.cli.shell import _format_operation_catalog_output

    rendered = _format_operation_catalog_output(
        "OPERATIONS // SELECT ONE\n"
        "  1. Network service inventory [network.service_inventory]\n"
        "     Purpose: Prepare a bounded Nmap inventory.\n"
    )

    assert "\x1b[38;5;114mNetwork service inventory\x1b[0m" in rendered
    assert "\x1b[38;5;180m [network.service_inventory]\x1b[0m" in rendered
    assert "\x1b[38;5;223m     Purpose: Prepare a bounded Nmap inventory." in rendered


def test_task_results_show_hosts_services_and_scanner_findings_without_download(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context
    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="task-00000000-0000-0000-0000-000000000001",
        task_type="network_scan",
        target="192.0.2.10",
        tool_id="nmap",
        status="succeeded",
        attempt=1,
        input={},
        result={
            "report_id": 41,
            "parsed": {
                "hosts": [{"address": "192.0.2.10", "hostname": "edge.example.test",
                           "status": "up"}],
                "services": [{
                    "host": "192.0.2.10", "port": 443, "protocol": "tcp",
                    "service": "https", "product": "nginx", "version": "1.26",
                }],
                "findings": [{
                    "title": "TLS certificate observed", "severity": "info",
                    "host": "192.0.2.10", "port": 443,
                    "description": "Certificate metadata was collected.",
                }],
            },
        },
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(vre.storage, "list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(vre.storage, "get_engagement_findings", lambda *_args: [])

    _guided_task_action(
        "results", SimpleNamespace(prompt=lambda *_args, **_kwargs: "1"),
        lambda _args: None, selector="1",
    )

    output = capsys.readouterr().out
    assert "TASK RESULTS // NORMALIZED WORKER OUTPUT" in output
    assert "edge.example.test" in output
    assert "192.0.2.10:443/tcp" in output
    assert "TLS certificate observed" in output
    assert "Report: #41" in output


def test_task_start_explains_when_task_has_already_succeeded(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context
    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="task-00000000-0000-0000-0000-000000000001",
        task_type="network_scan",
        target="192.0.2.10",
        tool_id="nmap",
        status="succeeded",
        input={},
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(vre.storage, "list_tasks", lambda *_args, **_kwargs: [task])

    _guided_task_action(
        "start", SimpleNamespace(prompt=lambda *_args, **_kwargs: "1"),
        lambda _args: None, selector="1",
    )

    output = capsys.readouterr().out
    assert "already 'succeeded'" in output
    assert "task results" in output


def test_task_help_is_focused_and_does_not_open_task_selector(capsys):
    from vre.cli.shell import _print_task_help

    _print_task_help("results")
    output = capsys.readouterr().out
    assert "results" in output
    assert "normalized hosts, services, endpoints and scanner findings" in output
    assert "TASKS AVAILABLE" not in output


def test_task_selector_automatically_uses_the_only_task_without_prompting():
    from types import SimpleNamespace

    from vre.cli.shell import _select_task

    task = SimpleNamespace(task_id="task-123", target="192.0.2.10")
    selected = _select_task(
        [task],
        None,
        SimpleNamespace(prompt=lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("A single Task must not trigger an unnecessary prompt.")
        )),
        lambda item: item.target,
    )
    assert selected is task


def test_task_artifacts_selector_is_routed_inline_in_stage_shell():
    import inspect

    from vre.cli import shell as shell_module

    source = inspect.getsource(shell_module.run_shell)
    assert '"show", "results", "events", "artifacts", "refresh"' in source


def test_stage_activity_displays_latest_reconnaissance_result_without_export():
    import inspect

    from vre.cli import shell as shell_module

    source = inspect.getsource(shell_module._list_stage_activity_plain)
    assert "LATEST RECONNAISSANCE RESULT // NO DOWNLOAD REQUIRED" in source
    assert "_print_task_results(latest_task" in source


def test_guided_followups_rebuild_selected_candidate_and_handoff(monkeypatch):
    from types import SimpleNamespace

    from vre.application import context
    from vre.cli import shell as shell_module
    from vre.core import operations

    monkeypatch.setattr(
        context,
        "WorkspaceContextService",
        lambda: SimpleNamespace(
            restore=lambda: SimpleNamespace(
                engagement=SimpleNamespace(engagement_id="engagement-1")
            )
        ),
    )
    candidate = {
        "operation_id": "network.service_inventory",
        "phase": "external_reconnaissance",
        "entry_point": "ip",
        "status": "ready_for_analysis",
        "missing_prerequisites": [],
    }
    monkeypatch.setattr(
        "vre.storage.list_engagement_core_operation_refreshes",
        lambda *_args, **_kwargs: [{
            "event_type": "core_operation_candidates_refreshed",
            "payload": {"candidates": [candidate]},
        }],
    )
    monkeypatch.setattr(
        operations,
        "list_core_operations",
        lambda: [{
            "operation_id": "network.service_inventory",
            "title": "Network service inventory",
            "phase": "external_reconnaissance",
        }],
    )
    planned = {}
    handed_off = {}

    def fake_plan(stage_id, session, dispatch, **kwargs):
        planned.update(stage_id=stage_id, **kwargs)
        kwargs["plan_result"].append("plan-1")

    def fake_task(stage_id, session, **kwargs):
        handed_off.update(stage_id=stage_id, **kwargs)
    monkeypatch.setattr(shell_module, "_guided_stage_plan", fake_plan)
    monkeypatch.setattr(shell_module, "_guided_stage_task", fake_task)

    selected_stage = shell_module._guided_stage_followups(
        None,
        SimpleNamespace(prompt=lambda *_args, **_kwargs: "1"),
        lambda _args: None,
    )

    assert selected_stage == "external_reconnaissance"
    assert planned["selected_operation_id"] == "network.service_inventory"
    assert planned["selected_entry_point"] == "ip"
    assert handed_off == {
        "stage_id": "external_reconnaissance",
        "start_after_handoff": True,
        "plan_id": "plan-1",
    }


def test_stage_help_exposes_guided_planner_followups():
    from contextlib import redirect_stdout
    from io import StringIO

    from vre.cli.shell import _print_stage_help_plain

    output = StringIO()
    with redirect_stdout(output):
        _print_stage_help_plain("external_reconnaissance")
    rendered = output.getvalue()
    assert "followups" in rendered
    assert "latest successful Planner snapshot" in rendered


def test_followups_command_is_a_persistent_shell_builtin():
    import inspect

    from vre.cli.shell import run_shell

    source = inspect.getsource(run_shell)
    assert 'if command == "followups" and active_stage_id is None:' in source
    assert '"followups"' in source


def test_task_artifacts_help_flag_is_focused_without_selecting_a_task(
    monkeypatch, tmp_path, capsys
):
    import pytest

    from vre.cli import shell as shell_module

    commands = iter(["task artifacts -h", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    monkeypatch.setattr(
        shell_module,
        "_guided_task_action",
        lambda *_args, **_kwargs: pytest.fail("Help must not enter the Task selector."),
    )

    shell_module.run_shell(_build_parser(), lambda _args: None)

    output = capsys.readouterr().out
    assert "artifacts" in output
    assert "does not download files" in output
    assert "TASKS AVAILABLE" not in output


def test_stage_activity_uses_distinct_heading_and_field_styles(monkeypatch, capsys):
    from vre.cli import shell as shell_module

    monkeypatch.setattr(
        shell_module,
        "_list_stage_activity_plain",
        lambda _stage_id: print("STAGE ACTIVITY // external_reconnaissance\nPlans: 3"),
    )
    shell_module._list_stage_activity("external_reconnaissance")
    output = capsys.readouterr().out
    assert "\x1b[38;5;203mSTAGE ACTIVITY" in output
    assert "\x1b[38;5;180mPlans:" in output


def test_stage_findings_lists_unreviewed_scanner_observations(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.cli.shell import _list_stage_findings_plain

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
        result={
            "report_id": 7,
            "parsed": {
                "findings": [{
                    "severity": "high",
                    "title": "Exposed service",
                    "host": "192.0.2.10",
                    "port": 8443,
                    "description": "Service observation.",
                }]
            },
        },
        tool_id="nmap",
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations",
        lambda _stage: [{"operation_id": "network.service_inventory"}],
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr("vre.storage.get_engagement_findings", lambda *_args: [])

    _list_stage_findings_plain("external_reconnaissance")
    output = capsys.readouterr().out
    assert "unreviewed scanner observations: 1" in output
    assert "[high] Exposed service" in output
    assert "192.0.2.10:8443" in output
    assert "NOT AUTOMATICALLY CONFIRMED" in output


def test_stage_operations_distinguish_worker_adapters_from_review_workflows(
    monkeypatch, capsys
):
    from vre.cli.shell import _list_stage_operations_plain

    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations",
        lambda _stage: [
            {
                "operation_id": "network.service_inventory",
                "title": "Network service inventory",
                "summary": "Discover services.",
                "entry_points": ["ip"],
                "prerequisites": [],
                "expected_evidence": ["network.services"],
            },
            {
                "operation_id": "poc.engineering_review",
                "title": "PoC engineering review",
                "summary": "Review a PoC.",
                "entry_points": ["*"],
                "prerequisites": [],
                "expected_evidence": ["poc.static_validation"],
            },
        ],
    )

    _list_stage_operations_plain("external_reconnaissance")
    output = capsys.readouterr().out
    assert "Execution: Worker-backed (nmap)" in output
    assert "no executable Worker adapter" in output


def test_stage_guide_covers_all_lifecycle_stages(capsys):
    from vre.cli.shell import _STAGE_GUIDE_ENTRIES, _print_stage_guide_plain

    expected = {
        "engagement_setup",
        "external_reconnaissance",
        "vulnerability_research",
        "poc_engineering",
        "initial_access",
        "internal_reconnaissance",
        "privilege_escalation_research",
        "persistence_research",
        "post_exploitation_research",
        "lateral_movement_pivot_research",
        "cleanup_recovery",
        "reporting",
    }
    assert set(_STAGE_GUIDE_ENTRIES) == expected
    for stage_id in sorted(expected):
        _print_stage_guide_plain(stage_id)
        output = capsys.readouterr().out
        assert f"STAGE GUIDE // {stage_id}" in output
        assert "COMMAND FAMILY" in output


def test_engagement_setup_operations_explains_workspace_commands(monkeypatch, capsys):
    from vre.cli.shell import _list_stage_operations_plain

    monkeypatch.setattr("vre.core.operations.list_stage_operations", lambda _stage: [])
    _list_stage_operations_plain("engagement_setup")
    output = capsys.readouterr().out
    assert "ENGAGEMENT SETUP // WORKSPACE COMMANDS" in output
    assert "Scope" in output
    assert "no Core operation registry entries" in output


def test_cli_shell_settings_configure_standalone_assessment_without_campaign(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.cli import shell as shell_module
    from vre.core.models import StealthStrategy

    strategy = StealthStrategy()
    engagement = SimpleNamespace(
        engagement_id="12345678-1234-1234-1234-123456789012",
        project_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        name="Standalone · External Reconnaissance",
        objective="Independent assessment",
        status="active",
        assessment_profile="black_box",
        operating_mode="manual",
        execution_impact_profile="low_impact",
        scope_mode="unscoped",
        stealth_strategy=strategy,
        stealth_strategy_version=1,
        lifecycle_entry_point="external_reconnaissance",
    )
    updated = SimpleNamespace(
        **{
            **vars(engagement),
            "assessment_profile": "gray_box",
            "operating_mode": "assisted",
            "execution_impact_profile": "active",
            "scope_mode": "scoped",
            "stealth_strategy_version": 2,
        }
    )
    class FakeSession:
        def __init__(self):
            self.answers = iter([
                "gray_box", "assisted", "active", "scoped",
                "192.0.2.0/24", "cidr", "192.0.2.128/25",
                "22,80", "tcp",
                "passive_collection,low_impact_discovery,active_scanning", "", "",
                "standard", "controlled_validation", "10",
                "", "", "", "", "", "", "", "", "", "", "Test settings change",
            ])

        def prompt(self, _message):
            return next(self.answers)

    saved = {}
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement, project=None),
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.select",
        lambda _self, project_id, engagement_id: None,
    )
    monkeypatch.setattr("vre.storage.get_scope_policy", lambda _engagement_id: None)
    monkeypatch.setattr("vre.storage.list_scope_policy_history", lambda _engagement_id: [])
    monkeypatch.setattr(
        "vre.storage.update_engagement",
        lambda _engagement_id, _name, _objective, **kwargs: SimpleNamespace(
            **{**vars(engagement), **kwargs}
        ),
    )
    monkeypatch.setattr(
        "vre.storage.save_scope_policy",
        lambda policy, **_kwargs: saved.setdefault("policy", policy),
    )
    monkeypatch.setattr(
        "vre.storage.update_engagement_stealth_strategy",
        lambda *_args, **_kwargs: updated,
    )

    shell_module._guided_workspace_settings(FakeSession(), "external_reconnaissance")

    output = capsys.readouterr().out
    assert "SETTINGS SAVED // ACTIVE ASSESSMENT UPDATED" in output
    assert saved["policy"].inclusions[0].kind == "cidr"
    assert saved["policy"].inclusions[0].value == "192.0.2.0/24"
    assert saved["policy"].inclusions[0].ports == (22, 80)
    assert saved["policy"].inclusions[0].protocols == ("tcp",)
    assert saved["policy"].exclusions[0].value == "192.0.2.128/25"
    assert saved["policy"].permitted_actions
    assert "campaign" not in output.lower()


def test_stage_help_exposes_settings_and_operator_result_commands(capsys):
    from vre.cli.shell import _print_stage_help_plain

    _print_stage_help_plain("external_reconnaissance")
    output = capsys.readouterr().out
    assert "settings" in output
    assert "scope" in output
    assert "tools" in output
    assert "results" in output
    assert "findings" in output
    assert "watch" in output


def test_task_artifacts_are_listed_without_an_interactive_download_prompt(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        engagement_id="engagement-1",
        input={},
        status=SimpleNamespace(value="succeeded"),
        task_type=SimpleNamespace(value="core_operation"),
        target="192.0.2.10",
        tool_id="nmap",
        attempt=1,
    )

    class NoPromptSession:
        def prompt(self, _message):
            raise AssertionError("Listing artifact metadata must not ask to download.")

    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(
        "vre.storage.list_task_artifacts",
        lambda *_args: [{
            "artifact_id": "artifact-1", "name": "scan.xml",
            "media_type": "application/xml", "size_bytes": 100,
            "sha256": "a" * 64,
        }],
    )

    _guided_task_action("artifacts", NoPromptSession(), lambda _args: None, selector="1")
    output = capsys.readouterr().out
    assert "TASK ARTIFACTS // METADATA ONLY" in output
    assert "scan.xml" in output
    assert "task export <task-number> <artifact-number>" in output


def test_task_artifact_export_requires_explicit_command_and_path(
    monkeypatch, tmp_path, capsys
):
    from types import SimpleNamespace

    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        engagement_id="engagement-1",
        input={},
        status=SimpleNamespace(value="succeeded"),
        task_type=SimpleNamespace(value="core_operation"),
        target="192.0.2.10",
        tool_id="nmap",
        attempt=1,
    )
    destination = tmp_path / "scan.xml"

    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(
        "vre.storage.list_task_artifacts",
        lambda *_args: [{
            "artifact_id": "artifact-1", "name": "scan.xml",
            "media_type": "application/xml", "size_bytes": 4,
            "sha256": "a" * 64,
        }],
    )
    monkeypatch.setattr(
        "vre.storage.get_task_artifact",
        lambda *_args: {"content": b"<xml", "size_bytes": 4, "sha256": "a" * 64},
    )

    _guided_task_action(
        "export", None, lambda _args: None,
        selector="1", artifact_selector="1", destination=str(destination),
    )
    assert destination.read_bytes() == b"<xml"
    assert "ARTIFACT EXPORTED" in capsys.readouterr().out


def test_task_results_render_subfinder_observations_without_export(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.cli.shell import _print_task_results

    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        tool_id="subfinder",
        target="example.com",
        status=SimpleNamespace(value="succeeded"),
        result={"observations": 1},
        error=None,
    )
    monkeypatch.setattr("vre.storage.get_engagement_findings", lambda _id: [])
    monkeypatch.setattr(
        "vre.storage.list_task_artifacts",
        lambda _id: [{
            "artifact_id": "artifact-1",
            "name": "subfinder.normalized.json",
        }],
    )
    monkeypatch.setattr(
        "vre.storage.get_task_artifact",
        lambda *_args: {
            "content": b'[{"hostname":"api.example.com","sources":["crtsh"]}]'
        },
    )

    _print_task_results(task, "engagement-1")
    output = capsys.readouterr().out
    assert "DISCOVERED SUBDOMAINS" in output
    assert "api.example.com" in output
    assert "crtsh" in output
    assert "unverified inventory" in output


def test_task_results_render_httpx_endpoints_without_export(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.cli.shell import _print_task_results

    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        tool_id="httpx",
        target="example.com",
        status=SimpleNamespace(value="succeeded"),
        result={"observations": 1},
        error=None,
    )
    monkeypatch.setattr("vre.storage.get_engagement_findings", lambda _id: [])
    monkeypatch.setattr(
        "vre.storage.list_task_artifacts",
        lambda _id: [{
            "artifact_id": "artifact-1",
            "name": "httpx.normalized.json",
        }],
    )
    monkeypatch.setattr(
        "vre.storage.get_task_artifact",
        lambda *_args: {
            "content": (
                b'[{"url":"https://example.com/","status_code":200,'
                b'"title":"Example","technologies":["nginx"]}]'
            )
        },
    )

    _print_task_results(task, "engagement-1")
    output = capsys.readouterr().out
    assert "DISCOVERED WEB/API ENDPOINTS" in output
    assert "https://example.com/" in output
    assert "HTTP 200" in output
    assert "nginx" in output


def test_engagement_setup_stage_task_list_includes_all_assessment_tasks(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        input={},
        status=SimpleNamespace(value="succeeded"),
        task_type=SimpleNamespace(value="manual_review"),
        target="assessment-wide",
        tool_id="operator",
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr("vre.storage.list_task_dependencies", lambda _task_id: [])

    _guided_task_action(
        "list", None, lambda _args: None, stage_id="engagement_setup"
    )
    assert "assessment-wide" in capsys.readouterr().out


def test_engagement_setup_stage_findings_include_all_assessment_findings(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.cli.shell import _list_stage_findings_plain

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        input={},
        result={
            "parsed": {
                "findings": [{
                    "severity": "medium",
                    "title": "Assessment-wide scanner observation",
                    "host": "192.0.2.10",
                    "port": 8080,
                }]
            }
        },
        tool_id="nmap",
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations", lambda _stage: []
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr("vre.storage.get_engagement_findings", lambda *_args: [])

    _list_stage_findings_plain("engagement_setup")
    output = capsys.readouterr().out
    assert "Assessment-wide scanner observation" in output
    assert "unreviewed scanner observations: 1" in output


def test_engagement_setup_activity_includes_shared_tasks_and_findings(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.cli.shell import _list_stage_activity_plain

    engagement = SimpleNamespace(engagement_id="engagement-1")
    task = SimpleNamespace(
        task_id="12345678-1234-1234-1234-123456789012",
        input={},
        result={},
        status=SimpleNamespace(value="failed"),
        task_type="manual_review",
        target="assessment-wide",
        tool_id="operator",
        error="review required",
        worker_id=None,
        heartbeat_at=None,
    )
    finding = SimpleNamespace(last_report_id=42)
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=engagement),
    )
    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations", lambda _stage: []
    )
    monkeypatch.setattr("vre.storage.list_core_operation_plans", lambda *_args, **_kwargs: [])
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr("vre.storage.get_engagement_findings", lambda *_args: [finding])
    monkeypatch.setattr(
        "vre.storage.list_engagement_evidence_records", lambda *_args, **_kwargs: []
    )
    monkeypatch.setattr(
        "vre.storage.list_engagement_core_operation_refreshes",
        lambda *_args, **_kwargs: [],
    )

    _list_stage_activity_plain("engagement_setup")
    output = capsys.readouterr().out
    assert "Tasks: 1" in output
    assert "Findings: 1" in output
    assert "assessment-wide" in output


def test_plural_stages_open_switches_cli_shell_context(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter([
        "stages open external_reconnaissance",
        "help",
        "back",
        "exit",
    ])
    prompts = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, prompt_parts, **_kwargs):
            prompts.append(prompt_parts)
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda _args: None)

    assert ("class:context", "[external_reconnaissance]") in prompts[1]
    assert ("class:context", "[host]") in prompts[3]


def test_task_watch_uses_live_operation_status_without_existing_tasks(
    monkeypatch
):
    from types import SimpleNamespace

    from vre.cli import shell as shell_module

    called = []
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(
                engagement_id="engagement-1"
            )
        ),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(
        shell_module, "_watch_operation_status",
        lambda stage_id=None: called.append(stage_id),
    )

    shell_module._guided_task_action(
        "watch", None, lambda _args: None, stage_id="external_reconnaissance"
    )
    assert called == ["external_reconnaissance"]

def test_task_selector_uses_arrow_key_menu_without_a_followup_prompt(monkeypatch):
    from types import SimpleNamespace

    import prompt_toolkit.shortcuts as shortcuts

    from vre.cli.shell import _select_task

    tasks = [
        SimpleNamespace(task_id="task-1", target="192.0.2.10"),
        SimpleNamespace(task_id="task-2", target="192.0.2.11"),
    ]
    captured = {}

    class Dialog:
        def run(self):
            return "task-2"

    def fake_dialog(**kwargs):
        captured.update(kwargs)
        return Dialog()

    monkeypatch.setattr(shortcuts, "radiolist_dialog", fake_dialog)
    session = SimpleNamespace(
        prompt=lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("Task selection must happen inside the menu.")
        )
    )

    selected = _select_task(tasks, None, session, lambda task: task.target)

    assert selected is tasks[1]
    assert captured["values"] == [
        ("task-1", "192.0.2.10"),
        ("task-2", "192.0.2.11"),
    ]
    assert "↑/↓" in captured["text"]


def test_task_open_help_describes_interactive_details_and_history(capsys):
    from vre.cli.shell import _print_task_help

    _print_task_help("open")
    output = capsys.readouterr().out
    assert "arrow-key selector" in output
    assert "attempts, results and history" in output


def test_worker_handoff_guide_prints_stage_aware_commands(capsys):
    from vre.cli.shell import _print_worker_handoff_guide

    _print_worker_handoff_guide(
        "external_reconnaissance",
        "engagement-123",
        "12345678-1234-5678-1234-567812345678",
        "nmap",
        "awaiting_operator",
    )
    output = capsys.readouterr().out
    assert "Start the Task: task start 12345678" in output
    assert "aptt worker --engagement-id engagement-123" in output
    assert "aptt worker --once --engagement-id engagement-123" in output
    assert "task open 12345678" in output
    assert "stage external_reconnaissance activity" in output

def test_task_open_shows_details_attempt_history_and_partial_artifacts(
    monkeypatch, capsys
):
    from types import SimpleNamespace

    from vre.application import context
    from vre.cli.shell import _guided_task_action

    engagement = SimpleNamespace(engagement_id="engagement-open-test")
    task = SimpleNamespace(
        task_id="12345678-1234-5678-1234-567812345678",
        status="failed",
        task_type="network_discovery",
        target="192.168.1.103",
        tool_id="nmap",
        attempt=2,
        created_at="2026-12-18T00:00:00Z",
        started_at="2026-12-18T00:00:01Z",
        finished_at="2026-12-18T00:01:01Z",
        worker_id="worker-test",
        heartbeat_at="2026-12-18T00:01:00Z",
        error="Process exited with status 1.",
        result=None,
        input={},
    )

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(
        "vre.storage.list_task_events",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                event_type="task_failed",
                from_status="running",
                to_status="failed",
                created_at="2026-12-18T00:01:01Z",
                actor="worker-test",
                payload={"error": "Process exceeded 60 seconds.", "attempt": 2},
            )
        ],
    )
    monkeypatch.setattr("vre.storage.list_task_dependencies", lambda _task_id: [])
    monkeypatch.setattr(
        "vre.storage.list_task_artifacts",
        lambda *_args, **_kwargs: [
            {
                "artifact_id": "stdout-artifact",
                "name": "nmap-task-attempt-2.partial.stdout.txt",
                "media_type": "text/plain",
                "size_bytes": 64,
                "attempt": 2,
                "sha256": "a" * 64,
            },
            {
                "artifact_id": "stderr-artifact",
                "name": "nmap-task-attempt-2.partial.stderr.txt",
                "media_type": "text/plain",
                "size_bytes": 52,
                "attempt": 2,
                "sha256": "b" * 64,
            },
        ],
    )
    monkeypatch.setattr(
        "vre.storage.get_task_artifact",
        lambda _task_id, artifact_id: {
            "content": (
                b"<nmaprun><host><status state='up'/></host>"
                if artifact_id == "stdout-artifact"
                else b"WARNING: Host seems down; verify reachability."
            )
        } if artifact_id in {"stdout-artifact", "stderr-artifact"} else None,
    )

    _guided_task_action("open", None, lambda _args: None)

    output = capsys.readouterr().out
    assert "TASK DETAILS" in output
    assert "Attempt: 2" in output
    assert "TASK HISTORY" in output
    assert "Process exceeded 60 seconds." in output
    assert "nmap-task-attempt-2.partial.stdout.txt" in output
    assert "nmap-task-attempt-2.partial.stderr.txt" in output
    assert "discovery response filtering" in output
    assert "PARTIAL OUTPUT // CURRENT ATTEMPT" in output
    assert "<nmaprun>" in output
    assert "No normalized result was produced" in output


def test_worker_handoff_guide_uses_compose_worker_when_database_host_is_postgres(
    monkeypatch, capsys
):
    from vre.cli.shell import _print_worker_handoff_guide

    monkeypatch.setenv(
        "APTT_DATABASE_URL",
        "postgresql+psycopg://aptt:secret@postgres:5432/aptt",
    )
    _print_worker_handoff_guide(
        "external_reconnaissance",
        "engagement-compose",
        "12345678-1234-5678-1234-567812345678",
        "nmap",
        "queued",
    )
    output = capsys.readouterr().out
    assert "Docker Compose" in output
    assert "docker compose logs -f worker" in output
    assert "docker compose up -d worker" in output
    assert "docker compose run --rm worker aptt worker --once" in output
    assert "aptt worker --engagement-id" not in output

def test_shell_run_queues_task_without_extra_confirmation(monkeypatch, capsys):
    from types import SimpleNamespace

    import vre.storage
    from vre.application import context
    from vre.core import operations, task_handoff
    from vre.core.tasks import TaskAction

    engagement = SimpleNamespace(engagement_id="engagement-run", status="active")
    plan_record = {
        "plan_id": "plan-run",
        "operation_id": "network.service_inventory",
        "request": {"inputs": {"target": "192.0.2.10"}},
        "plan": {
            "status": "ready_for_analysis",
            "execution_gate": {"action_category": "active_scanning"},
        },
    }
    operation = {
        "operation_id": "network.service_inventory",
        "phase": "external_reconnaissance",
        "title": "Network service inventory",
    }

    class ContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class NoPromptSession:
        def prompt(self, *_args, **_kwargs):
            raise AssertionError("The explicit run command must not ask for confirmation.")

    captured = {}
    transitions = []
    monkeypatch.setattr(context, "WorkspaceContextService", ContextService)
    monkeypatch.setattr(vre.storage, "get_engagement", lambda _id: engagement)
    monkeypatch.setattr(
        vre.storage, "list_core_operation_plans",
        lambda _id, limit: [plan_record],
    )
    monkeypatch.setattr(operations, "list_core_operations", lambda: [operation])
    monkeypatch.setattr(
        task_handoff,
        "handoff_core_operation_plan",
        lambda **kwargs: (
            captured.update(kwargs)
            or {
                "task": {
                    "task_id": "12345678-1234-5678-1234-567812345678",
                    "status": "awaiting_operator",
                }
            }
        ),
    )
    monkeypatch.setattr(
        vre.storage,
        "transition_task_record",
        lambda task_id, action, actor: (
            transitions.append((task_id, action, actor))
            or SimpleNamespace(status="queued")
        ),
    )

    _guided_stage_task(
        "external_reconnaissance",
        NoPromptSession(),
        start_after_handoff=True,
        plan_id="plan-run",
    )

    assert captured["approval_required"] is False
    assert captured["third_party"] is None
    assert transitions == [(
        "12345678-1234-5678-1234-567812345678",
        TaskAction.OPERATOR_START,
        "cli",
    )]
    output = capsys.readouterr().out
    assert "Created Task: 12345678" in output
    assert "Task status: queued" in output
    assert "WORKER HANDOFF GUIDE // external_reconnaissance" in output


def test_operation_configuration_routes_to_the_selected_tool(monkeypatch):
    from types import SimpleNamespace

    from vre.cli.shell import _configure_stage_operation
    from vre.core import operations

    monkeypatch.setattr(
        operations,
        "list_stage_operations",
        lambda _stage: [{
            "operation_id": "network.service_inventory",
            "title": "Network service inventory",
        }],
    )
    calls = []
    _configure_stage_operation(
        "external_reconnaissance",
        "network.service",
        SimpleNamespace(),
        lambda arguments: calls.append(list(arguments)),
    )
    assert calls == [["tools", "configure", "nmap"]]





def test_shell_completion_exposes_live_task_ids(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    task = SimpleNamespace(
        task_id="2b044ce0-0738-44eb-8469-13c39a1ebdc2",
        target="192.168.1.103",
        tool_id="nmap",
        status=SimpleNamespace(value="failed"),
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations",
        lambda _stage: [{"operation_id": "network.service_inventory"}],
    )
    completer = _TaskAwareCompleter({}, lambda: "external_reconnaissance")
    completions = list(
        completer.get_completions(
            Document("task show 2b"), CompleteEvent()
        )
    )
    assert any(item.text == task.task_id for item in completions)
    assert any("192.168.1.103" in str(item.display) for item in completions)


def test_shell_task_list_displays_short_ids(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.cli.shell import _guided_task_action

    task = SimpleNamespace(
        task_id="2b044ce0-0738-44eb-8469-13c39a1ebdc2",
        target="192.168.1.103",
        tool_id="nmap",
        task_type="core_operation",
        status=SimpleNamespace(value="failed"),
        input={},
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr("vre.storage.list_task_dependencies", lambda _task_id: [])
    _guided_task_action("list", None, lambda _args: None)
    output = capsys.readouterr().out
    assert "2b044ce0" in output
    assert "task show <id-prefix>" in output


def test_shell_task_list_exposes_dependency_readiness(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.cli.shell import _guided_task_action

    task = SimpleNamespace(
        task_id="2b044ce0-0738-44eb-8469-13c39a1ebdc2",
        target="192.0.2.10", tool_id="nmap", task_type="core_operation",
        status=SimpleNamespace(value="queued"), input={},
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(
        "vre.storage.list_task_dependencies",
        lambda _task_id: [{
            "task_id": "prereq-12345678", "tool_id": "subfinder",
            "status": "failed", "satisfied": False, "terminal_failure": True,
        }],
    )

    _guided_task_action("list", None, lambda _args: None)

    assert "Prerequisites: 1 · blocked by failed prerequisite" in capsys.readouterr().out


def test_shell_task_graph_and_queue_are_guided_without_engagement_ids(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.cli.shell import _guided_task_action

    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(
        "vre.storage.get_engagement_task_dependency_graph",
        lambda _engagement_id: {
            "nodes": [{
                "task_id": "task-12345678", "tool_id": "nmap", "target": "192.0.2.10",
                "status": "queued", "prerequisites_satisfied": False,
                "has_failed_prerequisite": True,
            }],
            "edges": [{
                "task_id": "task-12345678", "depends_on_task_id": "prereq-12345678",
                "prerequisite_status": "failed",
            }],
            "summary": {
                "task_count": 1, "dependency_count": 1, "ready_queued": 0,
                "waiting_queued": 0, "failed_prerequisite_queued": 1,
            },
        },
    )
    monkeypatch.setattr(
        "vre.storage.get_task_queue_overview",
        lambda _engagement_id: {
            "counts": {"queued": 1, "running": 0}, "queue_depth": 1,
            "running": 0, "active_leases": 0, "expired_leases": 0,
            "oldest_queued_age_seconds": 12,
        },
    )

    _guided_task_action("graph", None, lambda _args: None)
    graph_output = capsys.readouterr().out
    assert "Blocked by failed prerequisites: 1" in graph_output
    assert "depends on" in graph_output

    _guided_task_action("queue", None, lambda _args: None)
    queue_output = capsys.readouterr().out
    assert "Queue depth: 1" in queue_output
    assert "Oldest queued Task age: 12 seconds" in queue_output


def test_shell_manual_entry_selects_stage_and_enters_read_only_guidance(
    monkeypatch, tmp_path
):
    from prompt_toolkit import shortcuts

    from vre.cli import shell as shell_module

    commands = iter(["exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    monkeypatch.setattr(
        shortcuts,
        "radiolist_dialog",
        lambda **_kwargs: type("Dialog", (), {"run": lambda self: "external_reconnaissance"})(),
    )
    guided = []
    monkeypatch.setattr(
        shell_module,
        "_guided_manual_operator_mode",
        lambda stage_id, *_args: guided.append(stage_id),
    )
    dispatched = []
    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
        initial_command="manual",
    )

    assert guided == ["external_reconnaissance"]
    assert dispatched == [["stages", "open", "external_reconnaissance"]]


def test_manual_cli_entrypoint_starts_shell_with_selected_stage(monkeypatch):
    from vre.main import run

    captured = {}
    monkeypatch.setattr(
        "vre.cli.shell.run_shell",
        lambda parser, dispatch, **kwargs: captured.update(kwargs),
    )
    run(["manual", "external_reconnaissance"])
    assert captured["initial_command"] == "manual external_reconnaissance"



def test_manual_submit_accepts_stderr_without_stdout(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.application import assessment
    from vre.cli.shell import _guided_manual_submit

    class FakeSession:
        def __init__(self):
            self.answers = iter([
                "", ".end", "", "y", "WARNING: Host seems down", ".end", "auto",
            ])

        def prompt(self, *_args, **_kwargs):
            return next(self.answers)

    captured = []
    monkeypatch.setattr(
        assessment,
        "import_scan_report",
        lambda raw_text, **kwargs: captured.append((raw_text, kwargs))
        or (42, SimpleNamespace(
            parser="manual_stderr", hosts=[], services=[], findings=[],
            recommendations=[],
        )),
    )
    _guided_manual_submit(FakeSession(), "engagement-123")

    assert captured[0][0] == ""
    assert captured[0][1]["stderr_text"] == "WARNING: Host seems down"
    assert captured[0][1]["source_name"] == "manual operator stderr"
    assert captured[0][1]["record_evidence"] is True
    assert "report #42" in capsys.readouterr().out


def test_shell_disables_color_for_redirected_output() -> None:
    assert _terminal_color_enabled(io.StringIO()) is False


def test_shell_honors_no_color_even_for_tty(monkeypatch) -> None:
    class TTY:
        def isatty(self) -> bool:
            return True

    monkeypatch.setenv("NO_COLOR", "1")
    assert _terminal_color_enabled(TTY()) is False


def test_shell_allows_color_for_tty_without_no_color(monkeypatch) -> None:
    class TTY:
        def isatty(self) -> bool:
            return True

    monkeypatch.delenv("NO_COLOR", raising=False)
    assert _terminal_color_enabled(TTY()) is True


def test_cli_shell_config_and_settings_are_distinct_commands(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter(["config", "settings", "exit"])
    calls = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr(
        shell_module, "_guided_workspace_config",
        lambda _session: calls.append("config"),
    )
    monkeypatch.setattr(
        shell_module, "_guided_workspace_settings",
        lambda _session, _stage: calls.append("settings"),
    )

    shell_module.run_shell(_build_parser(), lambda _argv: None)

    assert calls == ["config", "settings"]


def test_guided_workspace_config_persists_local_preferences(monkeypatch, capsys):
    from vre.cli import shell as shell_module

    saved = {}

    class FakeStore:
        path = "/tmp/aptt/settings.json"

        def load_preferences(self):
            return {"language": "en", "theme": "auto", "output_style": "detailed"}

        def save_preferences(self, **kwargs):
            saved.update(kwargs)

    class FakeSession:
        def __init__(self):
            self.answers = iter(["ru", "dark", "compact"])

        def prompt(self, *_args, **_kwargs):
            return next(self.answers)

    monkeypatch.setattr(
        "vre.application.preferences.WorkspacePreferencesStore", FakeStore
    )
    shell_module._guided_workspace_config(FakeSession())

    output = capsys.readouterr().out
    assert saved == {"language": "ru", "theme": "dark", "output_style": "compact"}
    assert "LOCAL WORKSPACE PREFERENCES" in output
    assert "configured with settings" in output


def test_shell_root_help_uses_stage_open_instead_of_removed_use_command(
    monkeypatch, tmp_path, capsys
):
    from vre.cli import shell as shell_module

    commands = iter(["help", "exit"])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "host")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda _argv: None)

    output = capsys.readouterr().out
    plain_output = re.sub(r"\x1b\[[0-9;]*m", "", output)
    assert "stage open <number|stage_id>" in plain_output
    assert "use [stage_id" not in plain_output
    assert re.search(r"^\s*config\s+Configure local language", plain_output, re.MULTILINE)



def test_shell_completion_exposes_live_plan_ids_for_flag_values(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    plan = {
        "plan_id": "plan-12345678-1234-1234-1234-123456789012",
        "operation_id": "network.service_inventory",
        "status": "ready_for_analysis",
    }
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr(
        "vre.storage.list_core_operation_plans",
        lambda _engagement_id, **_kwargs: [plan],
    )
    completer = _TaskAwareCompleter({}, lambda: None)

    completions = list(
        completer.get_completions(
            Document("operations handoff --plan-id plan-123"), CompleteEvent()
        )
    )

    assert any(item.text == plan["plan_id"] for item in completions)
    assert any("network.service_inventory" in str(item.display) for item in completions)


def test_shell_completion_exposes_live_asset_ids_and_subject_kind_values(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    asset = SimpleNamespace(
        asset_id="asset-12345678-1234-1234-1234-123456789012",
        asset_type="host",
        canonical_value="192.0.2.10",
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr(
        "vre.storage.list_assets",
        lambda _engagement_id: [{"asset": asset}],
    )
    completer = _TaskAwareCompleter({}, lambda: None)

    direct = list(
        completer.get_completions(
            Document("assets show asset-123"), CompleteEvent()
        )
    )
    subject = list(
        completer.get_completions(
            Document(
                "evidence add --engagement-id engagement-1 --subject-kind asset "
                "--subject-id asset-123"
            ),
            CompleteEvent(),
        )
    )

    assert any(item.text == asset.asset_id for item in direct)
    assert any(item.text == asset.asset_id for item in subject)
    assert any("192.0.2.10" in str(item.display) for item in direct)


def test_shell_completion_exposes_stage_scoped_operation_ids(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    operation = {
        "operation_id": "network.service_inventory",
        "title": "Service and version inventory",
    }
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=None),
    )
    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations",
        lambda _stage: [operation],
    )
    completer = _TaskAwareCompleter({}, lambda: "external_reconnaissance")

    completions = list(
        completer.get_completions(
            Document("operations configure network.service"), CompleteEvent()
        )
    )

    assert any(item.text == operation["operation_id"] for item in completions)
    assert any("Service and version inventory" in str(item.display) for item in completions)


def test_shell_completion_supports_stage_qualified_task_actions(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    task = SimpleNamespace(
        task_id="2b044ce0-0738-44eb-8469-13c39a1ebdc2",
        target="192.0.2.10",
        tool_id="nmap",
        status=SimpleNamespace(value="completed"),
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr("vre.storage.list_tasks", lambda *_args, **_kwargs: [task])
    monkeypatch.setattr(
        "vre.core.operations.list_stage_operations",
        lambda _stage: [{"operation_id": "network.service_inventory"}],
    )
    completer = _TaskAwareCompleter({}, lambda: None)

    completions = list(
        completer.get_completions(
            Document("stage external_reconnaissance task show 2b044"), CompleteEvent()
        )
    )

    assert any(item.text == task.task_id for item in completions)


def test_shell_completion_exposes_live_finding_recommendation_evidence_and_poc_ids(
    monkeypatch,
):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    finding_id = "finding-12345678-1234-1234-1234-123456789012"
    recommendation_id = "recommendation-12345678-1234-1234-1234-123456789012"
    relationship_id = "relationship-12345678-1234-1234-1234-123456789012"
    claim_id = "claim-12345678-1234-1234-1234-123456789012"
    evidence_id = "evidence-12345678-1234-1234-1234-123456789012"
    artifact_id = "artifact-12345678-1234-1234-1234-123456789012"
    poc_id = "poc-12345678-1234-1234-1234-123456789012"
    asset = SimpleNamespace(
        asset_id="asset-12345678-1234-1234-1234-123456789012",
        asset_type="host",
        canonical_value="192.0.2.10",
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_findings",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                finding_id=finding_id,
                finding=SimpleNamespace(
                    title="Open port",
                    target="192.0.2.10",
                    cve_ids=["CVE-2026-1234"],
                    cwe_ids=["CWE-639"],
                ),
                last_report_id=11,
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.get_report",
        lambda _report_id: SimpleNamespace(
            vulnerabilities=[
                SimpleNamespace(cve_id="CVE-2026-1234", affected="affected")
            ]
        ),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_cwe_hypotheses",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                cwe_id="CWE-639",
                cwe_name="Authorization Bypass Through User-Controlled Key",
                status="proposed",
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_recommendations",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                recommendation_id=recommendation_id,
                recommendation={"title": "Verify service version"},
                status="pending",
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_asset_relationships",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                relationship_id=relationship_id,
                relationship_type="hosts",
                source_asset_id=asset.asset_id,
                target_asset_id=asset.asset_id,
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_engagement_attack_path_claims",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                claim_id=claim_id,
                impact_objective="Reach sensitive data",
                source_asset_id=asset.asset_id,
                terminal_asset_id=asset.asset_id,
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_engagement_evidence_records",
        lambda *_args, **_kwargs: [
            SimpleNamespace(
                record_id=evidence_id,
                subject_kind="asset",
                evidence_kind="observation",
                outcome="observed",
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_assets",
        lambda *_args, **_kwargs: [{"asset": asset}],
    )
    monkeypatch.setattr(
        "vre.storage.list_tasks",
        lambda *_args, **_kwargs: [
            SimpleNamespace(task_id="task-12345678-1234-1234-1234-123456789012")
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_task_artifacts",
        lambda *_args, **_kwargs: [
            {"artifact_id": artifact_id, "name": "nmap.xml", "task_id": "task-123"}
        ],
    )
    monkeypatch.setattr(
        "vre.poc_engine.list_pocs",
        lambda *_args, **_kwargs: [
            SimpleNamespace(poc_id=poc_id, title="Diagnostic PoC", status="draft")
        ],
    )
    completer = _TaskAwareCompleter({}, lambda: None)
    cases = (
        ("findings events finding-", finding_id),
        ("recommendations set-status recommendation-", recommendation_id),
        ("paths show claim-", claim_id),
        ("paths evaluate claim-", claim_id),
        (
            "evidence add --engagement-id engagement-1 --subject-kind relationship "
            "--subject-id relationship-",
            relationship_id,
        ),
        (
            "evidence add --engagement-id engagement-1 --supersedes-id evidence-",
            evidence_id,
        ),
        (
            "operations review-artifact --plan-id plan-1 --artifact-id artifact-",
            artifact_id,
        ),
        ("poc show poc-", poc_id),
        ("poc context --cve CVE-2026-", "CVE-2026-1234"),
        ("poc context --cwe CWE-", "CWE-639"),
        ("poc context --cve=CVE-2026-", "CVE-2026-1234"),
        (
            "paths create --engagement-id engagement-1 --source-asset-id asset-1 "
            "--terminal-asset-id asset-2 --relationship-id relationship-",
            relationship_id,
        ),
        (
            "poc create --engagement-id engagement-1 --finding-id finding-",
            finding_id,
        ),
    )

    for command, expected_id in cases:
        completions = list(
            completer.get_completions(Document(command), CompleteEvent())
        )
        assert any(item.text == expected_id for item in completions), command


def test_shell_completion_exposes_project_and_engagement_ids(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    project_id = "12345678-1234-1234-1234-123456789012"
    engagement_id = "87654321-4321-4321-4321-210987654321"
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(engagement=None, project=None),
    )
    monkeypatch.setattr(
        "vre.storage.list_projects",
        lambda: [SimpleNamespace(project_id=project_id, name="APTT Lab")],
    )
    monkeypatch.setattr(
        "vre.storage.list_engagements",
        lambda: [
            SimpleNamespace(
                engagement_id=engagement_id,
                name="External assessment",
                status="active",
            )
        ],
    )
    completer = _TaskAwareCompleter({}, lambda: None)

    project_completions = list(
        completer.get_completions(
            Document("context use --project-id 1234"), CompleteEvent()
        )
    )
    engagement_completions = list(
        completer.get_completions(
            Document("engagements report --engagement-id 8765"), CompleteEvent()
        )
    )

    assert any(item.text == project_id for item in project_completions)
    assert any(item.text == engagement_id for item in engagement_completions)


def test_shell_completion_exposes_report_and_kubernetes_analysis_ids(monkeypatch):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    report_id = 12345
    analysis_id = "analysis-12345678-1234-1234-1234-123456789012"
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="engagement-1")
        ),
    )
    monkeypatch.setattr(
        "vre.storage.list_reports",
        lambda **_kwargs: [
            {"id": report_id, "parser": "nmap_xml", "finding_count": 2}
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_kubernetes_assessment_analyses",
        lambda *_args, **_kwargs: [
            {
                "analysis_id": analysis_id,
                "cluster_id": "cluster-1",
                "created_at": "2026-12-19T00:00:00Z",
            }
        ],
    )
    completer = _TaskAwareCompleter({}, lambda: None)

    reports = list(
        completer.get_completions(
            Document("history show 123"), CompleteEvent()
        )
    )
    analyses = list(
        completer.get_completions(
            Document(
                "assets show-kubernetes-analysis --engagement-id engagement-1 analysis-"
            ),
            CompleteEvent(),
        )
    )

    assert any(item.text == str(report_id) for item in reports)
    assert any(item.text == analysis_id for item in analyses)



def test_shell_completion_prefers_explicit_engagement_id_over_workspace_context(
    monkeypatch,
):
    from types import SimpleNamespace

    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from vre.cli.shell import _TaskAwareCompleter

    analysis_id = "analysis-12345678-1234-1234-1234-123456789012"
    calls = []
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService.restore",
        lambda _self: SimpleNamespace(
            engagement=SimpleNamespace(engagement_id="active-engagement")
        ),
    )

    def list_analyses(engagement_id, **_kwargs):
        calls.append(engagement_id)
        return [
            {
                "analysis_id": analysis_id,
                "cluster_id": "cluster-1",
                "created_at": "2026-12-19T00:00:00Z",
            }
        ]

    monkeypatch.setattr(
        "vre.storage.list_kubernetes_assessment_analyses", list_analyses
    )
    completer = _TaskAwareCompleter({}, lambda: None)

    completions = list(
        completer.get_completions(
            Document(
                "assets show-kubernetes-analysis --engagement-id "
                "explicit-engagement analysis-"
            ),
            CompleteEvent(),
        )
    )

    assert calls == ["explicit-engagement"]
    assert any(item.text == analysis_id for item in completions)



def test_shell_stage_progress_actions_dispatch_to_regular_cli(monkeypatch, tmp_path):
    from vre.cli import shell as shell_module

    commands = iter([
        "stage start external_reconnaissance --reason begin",
        "stage progress --json",
        "stage history reporting",
        "exit",
    ])

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "campaign")
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)
    dispatched = []

    shell_module.run_shell(
        _build_parser(),
        lambda arguments: dispatched.append(list(arguments or [])),
    )

    assert dispatched == [
        ["stages", "start", "external_reconnaissance", "--reason", "begin"],
        ["stages", "progress", "--json"],
        ["stages", "history", "reporting"],
    ]


def test_shell_guides_operator_edit_of_selected_poc_revision(
    monkeypatch, tmp_path, capsys
) -> None:
    import subprocess
    from pathlib import Path
    from types import SimpleNamespace

    from vre import poc_engine
    from vre.application import context
    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="engagement-1")
    poc = SimpleNamespace(
        poc_id="poc-edit", title="Editable PoC", poc_type="exploit",
        current_revision=2, language="python",
    )
    current = SimpleNamespace(
        source_code="def check():\\n    return False\n"
    )
    captured = {}
    prompts = iter(["1"])

    class FakeContextService:
        def restore(self):
            return SimpleNamespace(engagement=engagement)

    class FakeSession:
        def prompt(self, *_args, **_kwargs):
            return next(prompts)

    def editor(command, *, check):
        assert check is False
        Path(command[-1]).write_text(
            "def check():\\n    return True\n", encoding="utf-8"
        )
        return SimpleNamespace(returncode=0)

    def save(poc_id, source, **kwargs):
        captured.update(poc_id=poc_id, source=source, **kwargs)
        return SimpleNamespace(
            revision_number=3, source_sha256="c" * 64
        )

    monkeypatch.setattr(context, "WorkspaceContextService", FakeContextService)
    monkeypatch.setattr(poc_engine, "list_pocs", lambda **_kwargs: [poc])
    monkeypatch.setattr(poc_engine, "list_poc_execution_attempts", lambda _id: [])
    monkeypatch.setattr(poc_engine, "get_poc_revision", lambda *_args: current)
    monkeypatch.setattr(poc_engine, "add_poc_revision", save)
    monkeypatch.setattr(
        poc_engine,
        "validate_poc",
        lambda _poc_id, *, revision_number: SimpleNamespace(
            status="passed", revision_number=revision_number
        ),
    )
    monkeypatch.setenv("EDITOR", "test-editor")
    monkeypatch.setattr(subprocess, "run", editor)

    shell_module._guided_poc_workbench(FakeSession(), action="edit")

    assert captured["poc_id"] == "poc-edit"
    assert "return True" in captured["source"]
    assert captured["author"]
    output = capsys.readouterr().out
    assert "PoC revision 3 saved" in output
    assert "static validation PASSED" in output


def test_shell_routes_poc_edit_to_guided_revision_editor(monkeypatch, tmp_path) -> None:
    from vre.cli import shell as shell_module

    commands = iter(["poc edit", "exit"])
    actions = []

    class FakeSession:
        def __init__(self, **_kwargs):
            pass

        def prompt(self, *_args, **_kwargs):
            return next(commands)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(shell_module, "PromptSession", FakeSession)
    monkeypatch.setattr(shell_module, "_workspace_prompt_label", lambda: "campaign")
    monkeypatch.setattr(
        shell_module,
        "_guided_poc_workbench",
        lambda _session, *, action: actions.append(action),
    )
    monkeypatch.setattr("vre.cli.branding.print_shell_banner", lambda: None)

    shell_module.run_shell(_build_parser(), lambda _arguments: None)

    assert actions == ["edit"]

def test_poc_cwe_cve_template_command_is_available_in_cli() -> None:
    tree = _command_tree(_build_parser())
    assert "generate-templates-from-finding" in tree["poc"]
    assert "--finding-id" in tree["poc"]["generate-templates-from-finding"]


def test_guided_poc_exploit_generation_selects_finding_by_number(monkeypatch, capsys):
    from types import SimpleNamespace

    from vre.cli import shell as shell_module

    engagement = SimpleNamespace(engagement_id="engagement-1")
    finding = SimpleNamespace(
        finding_id="finding-1",
        finding=SimpleNamespace(
            title="Authorization issue",
            severity="high",
            cve_ids=["CVE-2025-12345"],
            cwe_ids=["CWE-639"],
        ),
    )
    monkeypatch.setattr(
        "vre.application.context.WorkspaceContextService",
        lambda: SimpleNamespace(
            restore=lambda: SimpleNamespace(engagement=engagement)
        ),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_findings",
        lambda _engagement_id: [finding],
    )
    captured = {}
    monkeypatch.setattr(
        "vre.poc_engine.generate_exploit_poc_scaffold_for_finding",
        lambda **kwargs: (
            captured.update(kwargs)
            or {
                "poc": {"poc_id": "poc-1", "title": "Authorization exploit"},
                "revision": {"revision_number": 1},
                "validation": {"status": "warning"},
            }
        ),
    )

    class Session:
        def prompt(self, *_args, **_kwargs):
            return "1"

    shell_module._guided_poc_exploit_generation(Session())
    output = capsys.readouterr().out
    assert captured == {
        "engagement_id": "engagement-1",
        "finding_id": "finding-1",
        "author": "operator",
    }
    assert "FINDING SELECTION // EXPLOIT POC GENERATION" in output
    assert "Generated editable exploit PoC" in output
    assert "poc edit" in output
