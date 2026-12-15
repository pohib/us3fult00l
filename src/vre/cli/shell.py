"""Interactive APTT shell backed by the regular CLI command dispatcher."""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import NestedCompleter
from prompt_toolkit.history import FileHistory
from prompt_toolkit.styles import Style

UPDATE_REQUEST_EXIT = 42
_WORD = re.compile(r"\S+")
_STYLE = Style.from_dict({
    # Partial input is never validated or highlighted while typing.
    "": "#f2ead8",
    "prompt": "#f2ead8 bold",
    "context": "#d94b5b bold",
    "argument": "#f2ead8",
    "completion-menu": "bg:#171717 #e8dfd0",
    "completion-menu.completion.current": "bg:#651b2a #fff4e3",
})


def _command_tree(
    parser: argparse.ArgumentParser, *, include_builtins: bool = True
) -> dict[str, object]:
    result: dict[str, object] = {}
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):
            for name, child in choices.items():
                result[name] = _command_tree(child, include_builtins=False)
        elif not action.option_strings and choices is not None:
            # Positional argparse choices (for example stages open <stage_id>)
            # are valid completion tokens even though they are not subparsers.
            try:
                for choice in choices:
                    result[str(choice)] = None
            except TypeError:
                pass

    # These are part of the root command grammar, not runtime-only prompt
    # decoration: tests, help completion and the live shell must agree.
    if parser.prog == "aptt":
        stages = result.get("stages")
        if isinstance(stages, dict):
            open_tree = stages.get("open")
            result["stage"] = {
                "list": None,
                **(open_tree if isinstance(open_tree, dict) else {}),
            }
        tools_tree = result.get("tools")
        if isinstance(tools_tree, dict):
            options_tree = tools_tree.get("options")
            if isinstance(options_tree, dict):
                try:
                    from vre.tools.registry import create_default_tool_registry

                    options_tree.update({
                        item.tool_id: None
                        for item in create_default_tool_registry().list()
                    })
                except Exception:
                    # Registry availability must not prevent shell startup.
                    pass

    # Shell built-ins complement, but never replace, the regular CLI grammar.
    if include_builtins:
        for name in ("help", "clear", "exit", "quit", "update", "self-update"):
            result.setdefault(name, None)
        # Nested help lookups follow the same grammar as the CLI itself.
        result["help"] = _command_tree(parser, include_builtins=False)
    return result


def _workspace_prompt_label() -> str:
    """Resolve human-readable active context without making it mandatory."""
    try:
        from vre.application.context_store import WorkspaceContextStore
        from vre.storage import get_engagement, get_project

        context = WorkspaceContextStore().load()
        if context.engagement_id:
            engagement = get_engagement(context.engagement_id)
            if engagement is not None:
                return str(engagement.name)
        if context.project_id:
            project = get_project(context.project_id)
            if project is not None:
                return str(project.name)
    except Exception:
        # A shell must remain usable when the optional local context or DB is absent.
        return ""
    return ""


class _CommandLexer:
    """Keep all in-progress input cream; validation happens after Enter."""

    def __init__(self, _command_tree: dict[str, object]) -> None:
        pass

    def lex_document(self, document):
        def get_line(index: int):
            line = document.lines[index]
            return [("class:argument", line)] if line else []
        return get_line

def run_shell(
    parser: argparse.ArgumentParser,
    dispatch: Callable[[Sequence[str] | None], object],
) -> None:
    """Run a persistent shell; every feature is dispatched by the main CLI."""
    from vre.cli.branding import print_shell_banner

    tree = _command_tree(parser)
    command_names = set(tree)
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    history_file = config_home / "aptt" / "shell_history"
    history_file.parent.mkdir(parents=True, exist_ok=True)
    session: PromptSession[str] = PromptSession(
        history=FileHistory(str(history_file)),
        completer=NestedCompleter.from_nested_dict(tree),
        lexer=_CommandLexer(tree),
        style=_STYLE,
        complete_while_typing=True,
        enable_history_search=True,
    )

    print_shell_banner()
    print("APTT SHELL  ·  help  /  update  /  exit")
    while True:
        try:
            context_label = _workspace_prompt_label()
            prompt_parts = [("class:prompt", "aptt")]
            if context_label:
                prompt_parts.append(("class:context", f"[{context_label}]"))
            prompt_parts.append(("class:prompt", " > "))
            raw = session.prompt(prompt_parts)
        except (EOFError, KeyboardInterrupt):
            print()
            return
        command = raw.strip()
        if not command:
            continue
        if command in {"exit", "quit"}:
            return
        if command == "campaign":
            dispatch(["campaign", "start"])
            continue
        if command == "stage":
            dispatch(["stages", "list"])
            continue
        if command.startswith("stage "):
            stage_arguments = shlex.split(command)[1:]
            if len(stage_arguments) == 1 and stage_arguments[0] != "list":
                stage_arguments = ["open", stage_arguments[0]]
            dispatch(["stages", *stage_arguments])
            continue
        if command in {"help", "?"}:
            print(parser.format_help())
            continue
        if command.startswith("help "):
            help_arguments = shlex.split(command)[1:]
            try:
                parser.parse_args([*help_arguments, "--help"])
            except SystemExit as exc:
                if exc.code not in (None, 0):
                    print(
                        f"\\033[38;5;196mHelp lookup failed: {exc.code}\\033[0m",
                        file=sys.stderr,
                    )
            continue
        if command == "clear":
            os.system("cls" if os.name == "nt" else "clear")
            continue
        if command in {"update", "self-update"}:
            print("Handing update request to the host launcher...")
            raise SystemExit(UPDATE_REQUEST_EXIT)
        try:
            arguments = shlex.split(command)
            if not arguments:
                continue
            if arguments[0] not in command_names and arguments[0] not in {
                "-h", "--help", "--version"
            }:
                print(
                    f"\033[38;5;196mUnknown command: {arguments[0]}\033[0m",
                    file=sys.stderr,
                )
                continue
            dispatch(arguments)
        except SystemExit as exc:
            if exc.code not in (None, 0):
                print(f"\033[38;5;196mCommand exited with status {exc.code}\033[0m")
        except (OSError, ValueError) as exc:
            print(f"\033[38;5;196m{exc}\033[0m", file=sys.stderr)
