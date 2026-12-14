"""Interactive APTT shell backed by the regular CLI command dispatcher."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import NestedCompleter
from prompt_toolkit.history import FileHistory
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.styles import Style

UPDATE_REQUEST_EXIT = 42
_WORD = re.compile(r"\S+")
_STYLE = Style.from_dict({
    # Typed input stays warm cream; valid commands are deliberately subdued
    # dark green, while invalid command tokens remain unmistakably red.
    "": "#f2ead8",
    "prompt": "#d94b5b bold",
    "command": "#477b50 bold",
    "option": "#c7bca8",
    "invalid": "#ff334f bold underline",
    "argument": "#f2ead8",
    "completion-menu": "bg:#171717 #e8dfd0",
    "completion-menu.completion.current": "bg:#651b2a #fff4e3",
})


def _command_tree(parser: argparse.ArgumentParser) -> dict[str, object]:
    result: dict[str, object] = {}
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):
            for name, child in choices.items():
                result[name] = _command_tree(child) or None
    return result


class _CommandLexer(Lexer):
    """Highlight known commands and flags while the operator types."""

    def __init__(self, command_tree: dict[str, object]) -> None:
        self.command_tree = command_tree

    def lex_document(self, document):
        def get_line(index: int):
            line = document.lines[index]
            formatted: list[tuple[str, str]] = []
            cursor = 0
            first = True
            next_level: object = self.command_tree
            for match in _WORD.finditer(line):
                if match.start() > cursor:
                    formatted.append(("", line[cursor:match.start()]))
                word = match.group()
                if word.startswith("-"):
                    style = "class:option"
                elif first:
                    style = (
                        "class:command"
                        if word in self.command_tree
                        else "class:invalid"
                    )
                    next_level = self.command_tree.get(word)
                    first = False
                elif isinstance(next_level, dict):
                    if word in next_level:
                        style = "class:command"
                        next_level = next_level[word]
                    else:
                        style = "class:invalid"
                        next_level = None
                else:
                    style = "class:argument"
                formatted.append((style, word))
                cursor = match.end()
            if cursor < len(line):
                formatted.append(("", line[cursor:]))
            return formatted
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
            raw = session.prompt([("class:prompt", "aptt"), ("", " » ")])
        except (EOFError, KeyboardInterrupt):
            print()
            return
        command = raw.strip()
        if not command:
            continue
        if command in {"exit", "quit"}:
            return
        if command in {"help", "?"}:
            print(parser.format_help())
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
