"""Interactive APTT shell backed by the regular CLI command dispatcher."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import shlex
import sys
import time
from collections.abc import Callable, Sequence
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from typing import Any
from uuid import uuid4

from prompt_toolkit import PromptSession, print_formatted_text
from prompt_toolkit.completion import Completer, Completion, NestedCompleter
from prompt_toolkit.formatted_text import ANSI
from prompt_toolkit.history import FileHistory
from prompt_toolkit.styles import Style

from vre.application.operation_execution import (
    WORKER_TOOL_BY_OPERATION as _WORKER_TOOL_BY_OPERATION,
)
from vre.application.operation_execution import (
    describe_stealth_strategy,
    format_operation_execution_preview,
)

UPDATE_REQUEST_EXIT = 42
_ASSESSMENT_STAGE_IDS = (
    "engagement_setup", "external_reconnaissance", "vulnerability_research",
    "poc_engineering", "initial_access", "internal_reconnaissance",
    "privilege_escalation_research", "persistence_research",
    "post_exploitation_research", "lateral_movement_pivot_research",
    "cleanup_recovery", "reporting",
)

def _resolve_stage_selector(value: str) -> str | None:
    """Resolve a displayed Stage Hub number or exact canonical stage ID."""
    candidate = value.strip()
    if candidate.isdecimal():
        index = int(candidate)
        if 1 <= index <= len(_ASSESSMENT_STAGE_IDS):
            return _ASSESSMENT_STAGE_IDS[index - 1]
        return None
    return candidate if candidate in _ASSESSMENT_STAGE_IDS else None


_STYLE = Style.from_dict({
    # Prompt identity, workspace context and operator input have distinct roles.
    "": "#ffffff bold",
    "prompt": "#b3263e bold",
    "prompt.separator": "#f2ead8 bold",
    "context": "#c9a66b bold",
    "argument": "#ffffff bold",
    "command": "#9BE6A8 bold",
    "completion-menu": "bg:#171717 #e8dfd0",
    "completion-menu.completion.current": "bg:#651b2a #fff4e3",
})


def _command_tree(
    parser: argparse.ArgumentParser, *, include_builtins: bool = True
) -> dict[str, object]:
    result: dict[str, object] = {}
    option_nodes: dict[str, object] = {}
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if action.option_strings:
            values = (
                {str(choice): None for choice in choices}
                if choices is not None and not isinstance(choices, dict)
                else None
            )
            for option in action.option_strings:
                option_nodes[option] = values
        if isinstance(choices, dict):
            for name, child in choices.items():
                result[name] = _command_tree(child, include_builtins=False)
        elif not action.option_strings and choices is not None:
            # Positional argparse choices are valid completion tokens and lead
            # to the flags belonging to the same parser.
            try:
                for choice in choices:
                    result[str(choice)] = None
            except TypeError:
                pass

    result.update(option_nodes)
    # After a positional choice, offer this parser's options, such as --json.
    for action in parser._actions:
        choices = getattr(action, "choices", None)
        if not action.option_strings and choices is not None and not isinstance(choices, dict):
            try:
                for choice in choices:
                    result[str(choice)] = dict(option_nodes)
            except TypeError:
                pass

    # These are part of the root command grammar, not runtime-only prompt
    # decoration: tests, help completion and the live shell must agree.
    if parser.prog == "aptt":
        stages = result.get("stages")
        if isinstance(stages, dict):
            open_tree = stages.get("open")
            open_stage_selectors = tuple(
                name for name in open_tree if not name.startswith("-")
            ) if isinstance(open_tree, dict) else ()
            stage_ids = tuple(
                name for name in open_stage_selectors if not name.isdecimal()
            )
            result["stage"] = {
                "list": None,
                "progress": {"--engagement-id": None, "--json": None},
                "history": {
                    "--engagement-id": None, "--json": None,
                    **{name: None for name in stage_ids},
                },
                "start": {name: None for name in stage_ids},
                "complete": {name: None for name in stage_ids},
                "skip": {name: None for name in stage_ids},
                "open": {
                    name: {
                        option: value for option, value in open_tree.items()
                        if option.startswith("-")
                    }
                    for name in open_stage_selectors
                },
                **{
                    name: {
                        "operations": None,
                        "plan": None,
                        "run": None,
                        "task": {
                            "list": None, "open": None, "show": None, "results": None,
                            "events": None, "artifacts": None, "start": None,
                            "approve": None, "cancel": None, "retry": None,
                            "review": None, "help": None, "watch": None,
                            "refresh": None, "graph": None, "queue": None,
                            "dependencies": None,
                        },
                        "activity": None,
                        "history": None,
                        "guide": None,
                    }
                    for name in stage_ids
                },
            }
            result["task"] = {
                "list": None, "start": None, "approve": None,
                "cancel": None, "retry": None, "open": None, "show": None, "events": None,
                "results": None, "help": None,
                "artifacts": None, "review": None, "refresh": None,
                "graph": None, "queue": None, "dependencies": None,
            }
        tools_tree = result.get("tools")
        if isinstance(tools_tree, dict):
            options_tree = tools_tree.get("options")
            if isinstance(options_tree, dict):
                try:
                    from vre.tools.registry import create_default_tool_registry

                    option_completions = {
                        name: value for name, value in options_tree.items()
                        if name.startswith("-")
                    }
                    options_tree.update({
                        item.tool_id: dict(option_completions)
                        for item in create_default_tool_registry().list()
                    })
                    configure_tree = tools_tree.get("configure")
                    if isinstance(configure_tree, dict):
                        configure_options = {
                            name: value for name, value in configure_tree.items()
                            if name.startswith("-")
                        }
                        configure_tree.update({
                            item.tool_id: dict(configure_options)
                            for item in create_default_tool_registry().list()
                        })
                except Exception:
                    # Registry availability must not prevent shell startup.
                    pass

    # Shell built-ins complement, but never replace, the regular CLI grammar.
    if include_builtins:
        for name in (
            "help", "clear", "exit", "quit", "back", "plan", "run", "activity",
            "update", "self-update", "status", "watch", "guide", "config",
        ):
            result.setdefault(name, None)
        # Nested help lookups follow the same grammar as the CLI itself.
        result["help"] = _command_tree(parser, include_builtins=False)
        help_tree = result["help"]
        if isinstance(help_tree, dict):
            help_tree.update({"update": None, "self-update": None, "back": None})
        operations_tree = result.get("operations")
        if isinstance(operations_tree, dict):
            operations_tree.update({
                "configure": None,
                "status": None,
                "watch": None,
            })
    return result



class _TaskAwareCompleter(Completer):
    """Combine CLI grammar with live, context-aware workspace ID suggestions."""

    _TASK_ACTIONS = {
        "show", "open", "results", "events", "artifacts", "export", "dependencies",
        "start", "approve", "cancel", "retry", "review", "refresh", "graph", "queue",
    }
    _FLAG_ENTITIES = {
        "--project-id": "project",
        "--engagement-id": "engagement",
        "--task-id": "task",
        "--operation-id": "operation",
        "--plan-id": "plan",
        "--finding-id": "finding",
        "--asset-id": "asset",
        "--source-asset-id": "asset",
        "--target-asset-id": "asset",
        "--terminal-asset-id": "asset",
        "--relationship-id": "relationship",
        "--artifact-id": "artifact",
        "--subject-id": "subject",
        "--supersedes-id": "evidence",
        "--cve": "cve",
        "--cwe": "cwe",
    }
    _POSITIONAL_ENTITIES = {
        ("projects", "show"): "project",
        ("projects", "set-status"): "project",
        ("engagements", "show"): "engagement",
        ("engagements", "set-status"): "engagement",
        ("engagements", "set-stealth-strategy"): "engagement",
        ("engagements", "stealth-history"): "engagement",
        ("findings", "set-status"): "finding",
        ("findings", "events"): "finding",
        ("recommendations", "set-status"): "recommendation",
        ("assets", "show"): "asset",
        ("assets", "observations"): "asset",
        ("assets", "show-kubernetes-analysis"): "analysis",
        ("history", "show"): "report",
        ("history", "compare"): "report",
        ("paths", "show"): "claim",
        ("paths", "evaluate"): "claim",
        ("poc", "show"): "poc",
        ("poc", "start"): "poc",
        ("poc", "queue"): "poc",
        ("poc", "revise"): "poc",
        ("poc", "validate"): "poc",
        ("operations", "configure"): "operation",
    }

    def __init__(self, command_tree: dict[str, object], stage_id_provider) -> None:
        self._static = NestedCompleter.from_nested_dict(command_tree)
        self._stage_id_provider = stage_id_provider
        self._values_cache: dict[
            tuple[str, str | None, str | None],
            tuple[float, list[tuple[str, str]]],
        ] = {}

    @staticmethod
    def _record_value(record: object, key: str, default: Any = None) -> Any:
        if isinstance(record, dict):
            return record.get(key, default)
        return getattr(record, key, default)

    @staticmethod
    def _nested_value(
        record: object, outer: str, inner: str, default: Any = None
    ) -> Any:
        return _TaskAwareCompleter._record_value(
            _TaskAwareCompleter._record_value(record, outer), inner, default
        )

    @staticmethod
    def _status_label(status: object) -> str:
        return str(getattr(status, "value", status or "unknown"))

    @staticmethod
    def _option_value(tokens: list[str], option: str) -> str | None:
        for index, token in enumerate(tokens):
            if token == option and index + 1 < len(tokens):
                return tokens[index + 1]
            if token.startswith(option + "="):
                return token.split("=", 1)[1]
        return None

    def _completion_request(
        self, before_cursor: str
    ) -> tuple[str, str, int, str | None] | None:
        if before_cursor and before_cursor[-1].isspace():
            context_text = before_cursor
            current_token = ""
        else:
            match = re.search(r"([^\s]*)$", before_cursor)
            current_token = match.group(1) if match else ""
            context_text = before_cursor[:match.start(1)] if match else before_cursor
        try:
            tokens = shlex.split(context_text)
        except ValueError:
            tokens = context_text.split()

        flag = None
        prefix = current_token
        if current_token.startswith("--") and "=" in current_token:
            flag, prefix = current_token.split("=", 1)
        elif current_token.startswith("--"):
            return None
        elif tokens and tokens[-1] in self._FLAG_ENTITIES:
            flag = tokens[-1]

        if flag in self._FLAG_ENTITIES:
            entity = self._FLAG_ENTITIES[flag]
            if entity == "subject":
                subject_kind = self._option_value(tokens, "--subject-kind")
                entity = {
                    "asset": "asset",
                    "finding": "finding",
                    "relationship": "relationship",
                    "path_claim": "claim",
                }.get(subject_kind or "", "")
            if entity:
                return entity, prefix, -len(prefix), None
            return None

        if len(tokens) >= 4 and (
            tokens[0].casefold() == "stage"
            and tokens[2].casefold() == "task"
            and tokens[3].casefold() in self._TASK_ACTIONS
        ):
            return "task", prefix, -len(prefix), tokens[1]
        if (
            len(tokens) >= 2
            and tokens[0].casefold() in {"task", "tasks"}
            and tokens[1].casefold() in self._TASK_ACTIONS
        ):
            return "task", prefix, -len(prefix), None

        if len(tokens) >= 2:
            command = tokens[0].casefold()
            action = tokens[1].casefold()
            entity = self._POSITIONAL_ENTITIES.get((command, action))
            if entity:
                return entity, prefix, -len(prefix), None
        if (
            len(tokens) == 3
            and tokens[0].casefold() == "tools"
            and tokens[1].casefold() == "presets"
            and tokens[2].casefold() in {"list", "save", "use", "delete"}
        ):
            return "tool", prefix, -len(prefix), None
        return None

    def _workspace_values(
        self,
        entity: str,
        *,
        stage_id: str | None,
        engagement_id: str | None,
    ) -> list[tuple[str, str]]:
        from vre.storage import (
            get_engagement_cwe_hypotheses,
            get_engagement_findings,
            get_engagement_recommendations,
            get_report,
            list_asset_relationships,
            list_assets,
            list_core_operation_plans,
            list_engagement_attack_path_claims,
            list_engagement_evidence_records,
            list_engagements,
            list_kubernetes_assessment_analyses,
            list_projects,
            list_reports,
            list_task_artifacts,
            list_tasks,
        )

        def values(records, id_getter, label_getter):
            result = []
            for record in records:
                identifier = id_getter(record)
                if identifier:
                    result.append((str(identifier), str(label_getter(record) or "")))
            return result

        if entity == "project":
            return values(
                list_projects(),
                lambda item: self._record_value(item, "project_id"),
                lambda item: self._record_value(item, "name", "Project"),
            )
        if entity == "engagement":
            return values(
                list_engagements(),
                lambda item: self._record_value(item, "engagement_id"),
                lambda item: (
                    f"{self._record_value(item, 'name', 'Engagement')} · "
                    f"{self._record_value(item, 'status', 'unknown')}"
                ),
            )

        if entity == "report":
            return values(
                list_reports(limit=200, engagement_id=engagement_id),
                lambda item: self._record_value(item, "id"),
                lambda item: (
                    f"{self._record_value(item, 'parser', 'report')} · "
                    f"{self._record_value(item, 'finding_count', 0)} findings"
                ),
            )
        if entity == "analysis":
            return values(
                list_kubernetes_assessment_analyses(engagement_id, limit=500),
                lambda item: self._record_value(item, "analysis_id"),
                lambda item: (
                    f"cluster {self._record_value(item, 'cluster_id', 'unknown')} · "
                    f"{self._record_value(item, 'created_at', '')}"
                ),
            )
        if entity == "tool":
            from vre.tools.registry import create_default_tool_registry

            return values(
                create_default_tool_registry().list(),
                lambda item: self._record_value(item, "tool_id"),
                lambda item: self._record_value(item, "name", "Tool"),
            )
        if entity == "operation":
            from vre.core.operations import list_core_operations, list_stage_operations

            operations = (
                list_stage_operations(stage_id)
                if stage_id else list_core_operations()
            )
            return values(
                operations,
                lambda item: self._record_value(item, "operation_id"),
                lambda item: self._record_value(item, "title", "Core operation"),
            )

        if engagement_id is None:
            return []

        if entity == "task":
            tasks = list_tasks(engagement_id, limit=500)
            if stage_id:
                from vre.core.operations import list_stage_operations

                operation_ids = {
                    str(item["operation_id"])
                    for item in list_stage_operations(stage_id)
                }
                if operation_ids:
                    tasks = [
                        item for item in tasks
                        if isinstance(item.input, dict)
                        and isinstance(item.input.get("aptt_core_operation"), dict)
                        and str(
                            item.input["aptt_core_operation"].get("operation_id", "")
                        ) in operation_ids
                    ]
            return values(
                tasks,
                lambda item: self._record_value(item, "task_id"),
                lambda item: (
                    f"{self._record_value(item, 'target', 'target unknown')} · "
                    f"{self._record_value(item, 'tool_id', 'tool unknown')} · "
                    f"{self._status_label(self._record_value(item, 'status'))}"
                ),
            )
        if entity == "plan":
            return values(
                list_core_operation_plans(engagement_id, limit=500),
                lambda item: self._record_value(item, "plan_id"),
                lambda item: (
                    f"{self._record_value(item, 'operation_id', 'operation unknown')} · "
                    f"{self._record_value(item, 'status', 'unknown')}"
                ),
            )
        if entity == "finding":
            return values(
                get_engagement_findings(engagement_id),
                lambda item: self._record_value(item, "finding_id"),
                lambda item: (
                    f"{self._nested_value(item, 'finding', 'title', 'Finding')} · "
                    f"{self._nested_value(item, 'finding', 'target', '')}"
                ),
            )
        if entity == "cve":
            identifiers: dict[str, str] = {}
            for item in get_engagement_findings(engagement_id):
                finding = self._record_value(item, "finding")
                for cve_id in self._record_value(finding, "cve_ids", []) or []:
                    identifiers[str(cve_id).upper()] = str(
                        self._record_value(finding, "title", "Finding")
                    )
                report_id = self._record_value(item, "last_report_id")
                report = get_report(int(report_id)) if report_id is not None else None
                finding_cves = {
                    str(value).upper()
                    for value in (self._record_value(finding, "cve_ids", []) or [])
                }
                for candidate in (
                    self._record_value(report, "vulnerabilities", []) or []
                ):
                    cve_id = str(self._record_value(candidate, "cve_id", "")).upper()
                    if cve_id in finding_cves:
                        identifiers[cve_id] = (
                            f"{self._record_value(finding, 'title', 'Finding')} · "
                            f"{self._record_value(candidate, 'affected', 'unknown')}"
                        )
            return sorted(identifiers.items())
        if entity == "cwe":
            identifiers: dict[str, str] = {}
            for item in get_engagement_findings(engagement_id):
                finding = self._record_value(item, "finding")
                for cwe_id in self._record_value(finding, "cwe_ids", []) or []:
                    identifiers[str(cwe_id).upper()] = str(
                        self._record_value(finding, "title", "Finding")
                    )
            for hypothesis in get_engagement_cwe_hypotheses(engagement_id):
                status = self._status_label(self._record_value(hypothesis, "status"))
                if status in {"rejected", "superseded"}:
                    continue
                cwe_id = str(self._record_value(hypothesis, "cwe_id", "")).upper()
                if cwe_id:
                    identifiers[cwe_id] = (
                        f"{self._record_value(hypothesis, 'cwe_name', cwe_id)} · {status}"
                    )
            return sorted(identifiers.items())
        if entity == "recommendation":
            return values(
                get_engagement_recommendations(engagement_id),
                lambda item: self._record_value(item, "recommendation_id"),
                lambda item: (
                    f"{self._nested_value(item, 'recommendation', 'title', 'Recommendation')} · "
                    f"{self._status_label(self._record_value(item, 'status'))}"
                ),
            )
        if entity == "asset":
            assets = list_assets(engagement_id)
            return values(
                assets,
                lambda item: self._record_value(
                    self._record_value(item, "asset"), "asset_id"
                ),
                lambda item: (
                    f"{self._nested_value(item, 'asset', 'asset_type', 'asset')} · "
                    f"{self._nested_value(item, 'asset', 'canonical_value', 'unknown')}"
                ),
            )
        if entity == "relationship":
            return values(
                list_asset_relationships(engagement_id),
                lambda item: self._record_value(item, "relationship_id"),
                lambda item: (
                    f"{self._record_value(item, 'relationship_type', 'relationship')} · "
                    f"{str(self._record_value(item, 'source_asset_id', ''))[:8]} → "
                    f"{str(self._record_value(item, 'target_asset_id', ''))[:8]}"
                ),
            )
        if entity == "claim":
            return values(
                list_engagement_attack_path_claims(engagement_id),
                lambda item: self._record_value(item, "claim_id"),
                lambda item: (
                    f"{self._record_value(item, 'impact_objective', 'path claim')} · "
                    f"{str(self._record_value(item, 'source_asset_id', ''))[:8]} → "
                    f"{str(self._record_value(item, 'terminal_asset_id', ''))[:8]}"
                ),
            )
        if entity == "evidence":
            return values(
                list_engagement_evidence_records(engagement_id, limit=500),
                lambda item: self._record_value(item, "record_id"),
                lambda item: (
                    f"{self._record_value(item, 'subject_kind', 'subject')} · "
                    f"{self._record_value(item, 'evidence_kind', 'evidence')} · "
                    f"{self._record_value(item, 'outcome', 'unknown')}"
                ),
            )
        if entity == "artifact":
            artifacts = []
            for task in list_tasks(engagement_id, limit=50):
                artifacts.extend(list_task_artifacts(str(task.task_id)))
                if len(artifacts) >= 500:
                    break
            return values(
                artifacts[:500],
                lambda item: self._record_value(item, "artifact_id"),
                lambda item: (
                    f"{self._record_value(item, 'name', 'artifact')} · "
                    f"task {str(self._record_value(item, 'task_id', ''))[:8]}"
                ),
            )
        if entity == "poc":
            from vre.poc_engine import list_pocs

            return values(
                list_pocs(engagement_id=engagement_id, limit=500),
                lambda item: self._record_value(item, "poc_id"),
                lambda item: (
                    f"{self._record_value(item, 'title', 'PoC')} · "
                    f"{self._record_value(item, 'status', 'draft')}"
                ),
            )
        return []

    def get_completions(self, document, complete_event):
        yield from self._static.get_completions(document, complete_event)
        request = self._completion_request(document.text_before_cursor)
        if request is None:
            return
        entity, prefix, start_position, stage_override = request
        try:
            from vre.application.context import WorkspaceContextService

            workspace = WorkspaceContextService().restore()
            engagement = self._record_value(workspace, "engagement")
            engagement_id = self._record_value(
                engagement, "engagement_id"
            )
            try:
                command_tokens = shlex.split(document.text_before_cursor)
            except ValueError:
                command_tokens = document.text_before_cursor.split()
            explicit_engagement_id = self._option_value(
                command_tokens, "--engagement-id"
            )
            if explicit_engagement_id:
                engagement_id = explicit_engagement_id
            stage_id = stage_override or self._stage_id_provider()
            active_engagement_id = (
                str(engagement_id) if engagement_id is not None else None
            )
            cache_key = (entity, stage_id, active_engagement_id)
            cached = self._values_cache.get(cache_key)
            if cached and time.monotonic() - cached[0] < 2.0:
                candidates = cached[1]
            else:
                candidates = self._workspace_values(
                    entity,
                    stage_id=stage_id,
                    engagement_id=active_engagement_id,
                )
                self._values_cache[cache_key] = (time.monotonic(), candidates)
        except Exception:
            return

        matches = [
            (identifier, label)
            for identifier, label in candidates
            if identifier.casefold().startswith(prefix.casefold())
        ]
        for identifier, label in matches[:100]:
            short_id = identifier if len(identifier) <= 16 else identifier[:8]
            display = f"{short_id} · {label}" if label else short_id
            yield Completion(
                identifier,
                start_position=start_position,
                display=display,
            )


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


def _with_active_engagement_id(
    parser: argparse.ArgumentParser,
    arguments: Sequence[str],
) -> list[str]:
    """Fill a required engagement flag from the active shell context."""
    resolved = list(arguments)
    if not resolved or "--help" in resolved or "-h" in resolved:
        return resolved

    selected_parser = parser
    for token in resolved:
        for action in selected_parser._actions:
            if isinstance(action, argparse._SubParsersAction) and token in action.choices:
                selected_parser = action.choices[token]
                break

    requires_engagement = any(
        action.required and "--engagement-id" in action.option_strings
        for action in selected_parser._actions
    )
    if not requires_engagement or any(
        token == "--engagement-id" or token.startswith("--engagement-id=")
        for token in resolved
    ):
        return resolved

    try:
        from vre.application.context import WorkspaceContextService

        active = WorkspaceContextService().restore().engagement
    except (OSError, RuntimeError, TypeError, ValueError):
        return resolved
    if active is None:
        return resolved
    return [*resolved, "--engagement-id", str(active.engagement_id)]


def _terminal_color_enabled(stream: Any | None = None) -> bool:
    """Respect NO_COLOR and avoid emitting ANSI escapes to redirected output."""
    if "NO_COLOR" in os.environ:
        return False
    target = stream if stream is not None else sys.stdout
    try:
        return bool(target.isatty())
    except (AttributeError, OSError):
        return False


class _CommandLexer:
    """Highlight recognized command tokens without marking partial input invalid."""

    def __init__(self, command_tree: dict[str, object]) -> None:
        self.command_tree = command_tree

    def lex_document(self, document):
        def get_line(index: int):
            line = document.lines[index]
            if not line:
                return []

            import re

            matches = list(re.finditer(r"\S+", line))
            node: dict[str, object] | None = self.command_tree
            recognized: set[int] = set()
            for position, match in enumerate(matches):
                token = re.sub(r"""^["']|["']$""", "", match.group())
                if (
                    not token
                    or not isinstance(node, dict)
                    or token not in node
                ):
                    break
                recognized.add(position)
                child = node[token]
                node = child if isinstance(child, dict) else None

            fragments = []

            def append(style: str, value: str) -> None:
                if not value:
                    return
                if fragments and fragments[-1][0] == style:
                    previous_style, previous_value = fragments[-1]
                    fragments[-1] = (previous_style, previous_value + value)
                else:
                    fragments.append((style, value))

            cursor = 0
            for position, match in enumerate(matches):
                if match.start() > cursor:
                    append("class:argument", line[cursor:match.start()])
                style = "class:command" if position in recognized else "class:argument"
                append(style, match.group())
                cursor = match.end()
            if cursor < len(line):
                append("class:argument", line[cursor:])
            return fragments

        return get_line



def _format_help_output(output: str) -> str:
    """Render help rows with complete multi-token commands and aligned columns."""
    source_lines = output.splitlines(keepends=True)
    parsed_rows: dict[int, tuple[str, str, str]] = {}
    command_width = 0
    for index, line in enumerate(source_lines):
        content = line.rstrip("\r\n")
        match = re.match(r"^(\s{2,})(.+?)(?:\s{2,})(\S.*)$", content)
        if match and len(match.group(1)) <= 4:
            indent, command_name, description = match.groups()
            command_name = command_name.rstrip()
            parsed_rows[index] = (indent, command_name, description)
            command_width = max(command_width, len(command_name))

    rendered: list[str] = []
    for index, line in enumerate(source_lines):
        content = line.rstrip("\r\n")
        ending = "\n" if line.endswith("\n") else ""
        if not content:
            rendered.append(ending)
            continue
        if content.startswith("usage:"):
            rendered.append(
                f"\033[38;5;180musage:\033[0m"
                f"\033[38;5;223m{content[6:]}\033[0m{ending}"
            )
            continue
        if content.startswith("APTT STAGE //"):
            rendered.append(f"\033[38;5;203m{content}\033[0m{ending}")
            continue
        if content.strip().endswith(":") and not content.startswith("  "):
            rendered.append(f"\033[38;5;203m{content}\033[0m{ending}")
            continue
        if index in parsed_rows:
            indent, command_name, description = parsed_rows[index]
            padding = " " * (command_width - len(command_name) + 2)
            rendered.append(
                f"{indent}\033[38;5;114m{command_name}\033[0m"
                f"{padding}\033[38;5;223m{description}\033[0m{ending}"
            )
            continue
        if content.startswith("Examples:") or content.startswith("CLI SHELL BUILT-INS"):
            rendered.append(f"\033[38;5;180m{content}\033[0m{ending}")
            continue
        compact = re.match(r"^(\s{2,})(\S+)(\s+)(.*)$", content)
        if compact and len(compact.group(1)) <= 4:
            indent, command_name, _separator, description = compact.groups()
            rendered.append(
                f"{indent}\033[38;5;114m{command_name}\033[0m  "
                f"\033[38;5;223m{description}\033[0m{ending}"
            )
            continue
        rendered.append(f"\033[38;5;223m{content}\033[0m{ending}")
    return "".join(rendered)


def _print_help_output(output: str) -> None:
    """Print help with independently styled command, heading and description text."""
    sys.stdout.write(_format_help_output(output))
    sys.stdout.flush()


def _print_styled_text(output: str) -> None:
    """Apply consistent stage/help colors while keeping ordinary text neutral."""
    rendered: list[str] = []
    for line in output.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        folded = content.casefold()
        if content.startswith((
            "APTT STAGE", "OPERATIONS //", "STAGE ACTIVITY", "COMMAND //"
        )) or " // " in content or content.isupper():
            color = "\033[38;5;203m"
        elif any(
            token in folded
            for token in ("error", "failed", "invalid", "denied", "aborted")
        ):
            color = "\033[38;5;196m"
        elif any(
            token in folded
            for token in (
                "succeeded", "success", "queued", "accepted", "satisfied",
                "ready_for_analysis", "ready for analysis",
            )
        ):
            color = "\033[38;5;114m"
        else:
            color = "\033[38;5;223m"
        ending = "\n" if line.endswith("\n") else ""
        rendered.append(f"{color}{content}\033[0m{ending}")
    sys.stdout.write("".join(rendered))
    sys.stdout.flush()


def _guided_workspace_settings(session, stage_id: str | None = None) -> None:
    """Configure the active standalone assessment without the campaign wizard."""
    from vre.application.context import WorkspaceContextService
    from vre.application.standalone import prepare_standalone_assessment_context
    from vre.core.models import StealthStrategy
    from vre.core.scope import ScopeAction, ScopeMode, ScopePolicy, ScopeRule
    from vre.storage import (
        get_scope_policy,
        list_scope_policy_history,
        save_scope_policy,
        update_engagement,
        update_engagement_stealth_strategy,
    )

    stage_ids = (
        "engagement_setup", "external_reconnaissance", "vulnerability_research",
        "poc_engineering", "initial_access", "internal_reconnaissance",
        "privilege_escalation_research", "persistence_research",
        "post_exploitation_research", "lateral_movement_pivot_research",
        "cleanup_recovery", "reporting",
    )
    service = WorkspaceContextService()
    context = service.restore()
    engagement = context.engagement
    if engagement is None or engagement.status != "active":
        selected_stage = stage_id
        if selected_stage is None:
            _print_styled_text("SETTINGS // PREPARE A STANDALONE ASSESSMENT\n")
            print("No active assessment is selected. Choose the stage to configure.")
            for index, value in enumerate(stage_ids, start=1):
                print(f"  {index:02d}. {value.replace('_', ' ').title()}")
            choice = session.prompt([
                ("class:prompt", "Stage [2 - External Reconnaissance] > ")
            ]).strip()
            if not choice:
                selected_stage = "external_reconnaissance"
            elif choice.isdigit() and 1 <= int(choice) <= len(stage_ids):
                selected_stage = stage_ids[int(choice) - 1]
            elif choice in stage_ids:
                selected_stage = choice
            else:
                print("Unknown stage. Settings were not changed.")
                return
        prepared = prepare_standalone_assessment_context(
            selected_stage, context_service=service,
            active_project=context.project, active_engagement=None,
        )
        engagement = prepared.engagement
        _print_styled_text(
            f"STANDALONE CONTEXT READY // {prepared.project.name} / {engagement.name}\n"
        )
    else:
        _print_styled_text(f"SETTINGS // {engagement.name}\n")

    def choose(label: str, current: str, choices: tuple[str, ...]) -> str:
        answer = session.prompt([
            ("class:prompt", f"{label} [{current}] > ")
        ]).strip()
        if not answer:
            return current
        normalized = answer.lower().replace("-", "_").replace(" ", "_")
        if normalized not in choices:
            raise ValueError(
                f"Invalid {label.lower()}: {answer}. Choose: {', '.join(choices)}."
            )
        return normalized

    _print_styled_text("ASSESSMENT SETTINGS // AVAILABLE VALUES\n")
    print("Profile: black_box / gray_box / white_box / hybrid")
    print("Operating mode: manual / assisted / automated")
    print("Impact ceiling: passive / low_impact / active / intrusive")
    print("Scope mode: scoped / unscoped")
    print("Target entries: IP, CIDR, hostname or domain; separate multiple values with ';'.")
    print("Scope protocols: tcp / udp / sctp / icmp / http / https.")
    print(
        "Action categories: "
        + ", ".join(action.value for action in ScopeAction)
    )
    print(
        "Stealth: standard / low_observability / controlled_detection_validation; "
        "execution: simulation / controlled_validation / analysis."
    )
    try:
        profile = choose(
            "Assessment profile", engagement.assessment_profile,
            ("black_box", "gray_box", "white_box", "hybrid"),
        )
        operating_mode = choose(
            "Operating mode", engagement.operating_mode,
            ("manual", "assisted", "automated"),
        )
        impact = choose(
            "Execution impact ceiling", engagement.execution_impact_profile,
            ("passive", "low_impact", "active", "intrusive"),
        )
        scope_mode = choose(
            "Scope mode", engagement.scope_mode, ("scoped", "unscoped"),
        )
        engagement_id = str(engagement.engagement_id)
        current_policy = get_scope_policy(engagement_id)
        history = list_scope_policy_history(engagement_id)
        version = int(history[-1]["version"]) + 1 if history else 1
        if scope_mode == "scoped":
            current_rules = (
                ";".join(rule.value for rule in current_policy.inclusions)
                if current_policy else ""
            )
            raw_targets = session.prompt([
                ("class:prompt", f"Allowed targets, separated by ';' [{current_rules}] > ")
            ]).strip() or current_rules
            if not raw_targets:
                raise ValueError("Scoped mode requires at least one explicit target.")
            target_kind = session.prompt([
                ("class:prompt", "Default target type [hostname/domain/ip/cidr] > ")
            ]).strip().lower() or (
                current_policy.inclusions[0].kind if current_policy else "hostname"
            )
            if target_kind not in {"ip", "cidr", "hostname", "domain"}:
                raise ValueError("Target type must be ip, cidr, hostname, or domain.")

            current_exclusions = (
                ";".join(rule.value for rule in current_policy.exclusions)
                if current_policy else ""
            )
            raw_exclusions = session.prompt([
                ("class:prompt", f"Excluded targets, separated by ';' [{current_exclusions}] > ")
            ]).strip() or current_exclusions
            current_ports = (
                ",".join(str(port) for port in current_policy.inclusions[0].ports)
                if current_policy and current_policy.inclusions else ""
            )
            raw_ports = session.prompt([
                ("class:prompt", f"Port restrictions, comma-separated [{current_ports}] > ")
            ]).strip() or current_ports
            try:
                ports = tuple(
                    sorted({int(item.strip()) for item in raw_ports.split(",") if item.strip()})
                )
            except ValueError as exc:
                raise ValueError("Scope ports must be comma-separated integers.") from exc
            current_protocols = (
                ",".join(current_policy.inclusions[0].protocols)
                if current_policy and current_policy.inclusions else ""
            )
            raw_protocols = session.prompt([
                ("class:prompt", f"Protocol restrictions, comma-separated [{current_protocols}] > ")
            ]).strip() or current_protocols
            protocols = tuple(
                item.strip().lower() for item in raw_protocols.split(",") if item.strip()
            )

            def parse_rules(raw: str) -> tuple[ScopeRule, ...]:
                rules = []
                for value in (item.strip() for item in raw.split(";")):
                    if not value:
                        continue
                    inferred_kind = target_kind
                    try:
                        ipaddress.ip_address(value)
                        inferred_kind = "ip"
                    except ValueError:
                        try:
                            ipaddress.ip_network(value, strict=False)
                            inferred_kind = "cidr"
                        except ValueError:
                            pass
                    rules.append(ScopeRule(
                        kind=inferred_kind, value=value,
                        ports=ports, protocols=protocols,
                    ))
                return tuple(rules)

            inclusions = parse_rules(raw_targets)
            exclusions = parse_rules(raw_exclusions)
            if not inclusions:
                raise ValueError("At least one valid Scope inclusion is required.")
            mode, unrestricted_reason = ScopeMode.EXPLICIT, None
        else:
            inclusions, exclusions = (), ()
            mode = ScopeMode.UNRESTRICTED_TARGETS
            default_reason = (
                current_policy.unrestricted_reason if current_policy else ""
            ) or ""
            unrestricted_reason = session.prompt([
                ("class:prompt", f"Reason for unscoped assessment [{default_reason}] > ")
            ]).strip() or default_reason
            if not unrestricted_reason:
                raise ValueError("Unscoped mode requires a recorded reason.")

        default_actions = (
            ",".join(action.value for action in current_policy.permitted_actions)
            if current_policy else "passive_collection,low_impact_discovery"
        )
        raw_actions = session.prompt([
            ("class:prompt", f"Permitted action categories [{default_actions}] > ")
        ]).strip() or default_actions
        try:
            permitted_actions = tuple(
                ScopeAction(item.strip())
                for item in raw_actions.split(",") if item.strip()
            )
        except ValueError as exc:
            raise ValueError(
                "Unknown action category. Use: "
                + ", ".join(item.value for item in ScopeAction)
            ) from exc
        now = datetime.now(UTC)
        default_expiry = (
            current_policy.valid_until
            if current_policy and current_policy.valid_until > now
            else now + timedelta(days=30)
        )
        default_valid_until = default_expiry.isoformat()
        raw_valid_until = session.prompt([
            ("class:prompt", f"Scope valid until (ISO-8601) [{default_valid_until}] > ")
        ]).strip() or default_valid_until
        try:
            valid_until = datetime.fromisoformat(raw_valid_until.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Scope expiry must be an ISO-8601 timestamp with timezone.") from exc
        if valid_until.tzinfo is None or valid_until.utcoffset() is None:
            raise ValueError("Scope expiry must include a timezone.")
        scope_reason = session.prompt([
            ("class:prompt", "Scope policy change reason "
             "[Updated through CLI Shell settings] > ")
        ]).strip() or "Updated through CLI Shell settings"
        policy = ScopePolicy(
            engagement_id=engagement_id, version=version, mode=mode,
            inclusions=inclusions, exclusions=exclusions,
            permitted_actions=permitted_actions, valid_from=now,
            valid_until=valid_until, unrestricted_reason=unrestricted_reason,
        )
        strategy_data = engagement.stealth_strategy.model_dump(mode="python")
        strategy_data["profile"] = choose(
            "Stealth profile", str(strategy_data["profile"]),
            ("standard", "low_observability", "controlled_detection_validation"),
        )
        strategy_data["execution_mode"] = choose(
            "Stealth execution approach", str(strategy_data["execution_mode"]),
            ("simulation", "controlled_validation", "analysis"),
        )

        def ask_value(label: str, current: object) -> str:
            return session.prompt([
                ("class:prompt", f"{label} [{current}] > ")
            ]).strip() or str(current)

        def ask_list(label: str, current: list[str], *, separator: str = ";") -> list[str]:
            raw = ask_value(label, separator.join(current))
            return [item.strip() for item in raw.split(separator) if item.strip()]

        try:
            strategy_data["request_rate_per_second"] = int(ask_value(
                "Request rate per second", strategy_data["request_rate_per_second"]
            ))
            strategy_data["max_concurrency"] = int(ask_value(
                "Maximum concurrency", strategy_data["max_concurrency"]
            ))
            strategy_data["collection_depth"] = choose(
                "Collection depth", str(strategy_data["collection_depth"]),
                ("minimal", "standard", "comprehensive"),
            )
            strategy_data["retry_budget"] = int(ask_value(
                "Retry budget", strategy_data["retry_budget"]
            ))
        except ValueError as exc:
            raise ValueError("Rate, concurrency and retry budget must be integers.") from exc
        strategy_data["scheduling_windows"] = ask_list(
            "Scheduling windows (semicolon-separated)",
            list(strategy_data["scheduling_windows"]),
        )
        defenders = choose(
            "Are defenders informed?",
            "unknown" if strategy_data["defenders_informed"] is None
            else "yes" if strategy_data["defenders_informed"] else "no",
            ("unknown", "yes", "no"),
        )
        strategy_data["defenders_informed"] = (
            None if defenders == "unknown" else defenders == "yes"
        )
        strategy_data["expected_telemetry"] = ask_list(
            "Expected telemetry (semicolon-separated)",
            list(strategy_data["expected_telemetry"]),
        )
        strategy_data["detection_objectives"] = ask_list(
            "Detection objectives (semicolon-separated)",
            list(strategy_data["detection_objectives"]),
        )
        strategy_data["stop_conditions"] = ask_list(
            "Stop conditions (semicolon-separated)",
            list(strategy_data["stop_conditions"]),
        )
        strategy_data["recovery_plan"] = ask_value(
            "Recovery plan", strategy_data["recovery_plan"]
        )
        pause = choose(
            "Pause between phases",
            "yes" if strategy_data["operator_pause_between_phases"] else "no",
            ("yes", "no"),
        )
        strategy_data["operator_pause_between_phases"] = pause == "yes"
        strategy = StealthStrategy.model_validate(strategy_data)
        reason = session.prompt([
            ("class:prompt", "Reason for Stealth Strategy change "
             "[Updated through CLI Shell settings] > ")
        ]).strip() or "Updated through CLI Shell settings"
        engagement = update_engagement(
            engagement_id, engagement.name, engagement.objective,
            assessment_profile=profile, operating_mode=operating_mode,
            scope_mode=scope_mode, execution_impact_profile=impact,
        )
        save_scope_policy(
            policy, created_by="cli", change_reason=scope_reason
        )
        updated = update_engagement_stealth_strategy(
            engagement_id, strategy,
            expected_version=int(engagement.stealth_strategy_version),
            actor="cli", change_reason=reason,
        )
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        _print_styled_text(
            f"SETTINGS NOT FULLY SAVED // {type(exc).__name__}: {exc}\n"
            "Review the current Engagement settings before dispatching a Task. "
            "No Task was created or executed.\n"
        )
        return

    service.select(str(updated.project_id), str(updated.engagement_id))
    _print_styled_text(
        "SETTINGS SAVED // ACTIVE ASSESSMENT UPDATED\n"
        f"Assessment: {updated.name}\n"
        f"Profile: {updated.assessment_profile} · Mode: {updated.operating_mode} · "
        f"Impact ceiling: {updated.execution_impact_profile}\n"
        f"Scope mode: {updated.scope_mode} · Scope policy: v{policy.version}\n"
        f"Stealth: {updated.stealth_strategy.profile} / "
        f"{updated.stealth_strategy.execution_mode} "
        f"(v{updated.stealth_strategy_version})\n"
        "Settings are shared by CLI Shell, TUI and regular CLI. Scope and "
        "action-policy checks remain enforced at Task dispatch and Worker execution.\n"
        "Unscoped means no target allowlist and is not authorization.\n"
    )


def _guided_workspace_config(session: PromptSession[str]) -> None:
    """Edit local interactive-workspace preferences, not assessment policy."""
    from vre.application.preferences import WorkspacePreferencesStore

    store = WorkspacePreferencesStore()
    try:
        current = store.load_preferences()
    except (OSError, ValueError) as exc:
        _print_styled_text(f"CONFIG LOAD FAILED // {exc}\n")
        return

    print("CONFIG // LOCAL WORKSPACE PREFERENCES")
    print(f"File: {store.path}")
    print("These preferences affect this workstation's interactive CLI/TUI only.")
    print("Language: en / ru · Theme: auto / dark / light · Output: detailed / compact")

    def choose(label: str, key: str, allowed: tuple[str, ...]) -> str:
        value = session.prompt([
            ("class:prompt", f"{label} [{current[key]}] > ")
        ]).strip().lower().replace("-", "_")
        if not value:
            return current[key]
        if value not in allowed:
            raise ValueError(f"{label} must be one of: {', '.join(allowed)}")
        return value

    try:
        language = choose("Language", "language", ("en", "ru"))
        theme = choose("Color theme", "theme", ("auto", "dark", "light"))
        output_style = choose(
            "Result density", "output_style", ("detailed", "compact")
        )
        store.save_preferences(
            language=language, theme=theme, output_style=output_style
        )
    except (OSError, ValueError, TypeError) as exc:
        _print_styled_text(f"CONFIG NOT SAVED // {exc}\n")
        return
    _print_styled_text(
        "CONFIG SAVED // LOCAL WORKSPACE PREFERENCES\n"
        f"Language: {language} · Theme: {theme} · Output: {output_style}\n"
        "Assessment profile, Scope and Stealth Strategy are configured with settings.\n"
    )


def _list_stage_operations_plain(stage_id: str) -> None:
    """Show only the Core operations registered for a lifecycle stage."""
    from vre.core.operations import list_stage_operations

    operations = list_stage_operations(stage_id)
    if not operations:
        if stage_id == "engagement_setup":
            print("ENGAGEMENT SETUP // WORKSPACE COMMANDS")
            print(
                "This stage is managed by Engagement, Scope, campaign and tool "
                "configuration commands; it has no Core operation registry entries."
            )
            print("Use 'guide' for the setup workflow.")
        else:
            print("No registered Core operations for this stage yet.")
        return
    print(f"OPERATIONS // {stage_id}")
    try:
        from vre.application.context import WorkspaceContextService

        active = WorkspaceContextService().restore().engagement
        strategy_label = describe_stealth_strategy(
            getattr(active, "stealth_strategy", None)
        )
        if strategy_label:
            print(f"Stealth Strategy (assessment setting): {strategy_label}")
            print(
                "Effective argv below is adapter-generated; Stealth Strategy "
                "is not itself an Nmap or scanner flag preset."
            )
    except (OSError, RuntimeError, ValueError, TypeError):
        pass
    for index, item in enumerate(operations, start=1):
        operation_id = str(item["operation_id"])
        print(f"  {index}. {item['title']} [{operation_id}]")
        worker_tool = _WORKER_TOOL_BY_OPERATION.get(operation_id)
        if worker_tool:
            print(f"     Execution: Worker-backed ({worker_tool})")
        else:
            print(
                "     Execution: Evidence-driven Core workflow; "
                "no executable Worker adapter"
            )
        summary = item.get("summary") or item.get("description")
        if summary:
            print(f"     {summary}")
        entry_points = item.get("entry_points", ())
        if entry_points:
            print(f"     Entry points: {', '.join(map(str, entry_points))}")
        prerequisites = item.get("prerequisites", ())
        inputs = [item for item in prerequisites if item.get("kind") == "input"]
        evidence = [item for item in prerequisites if item.get("kind") != "input"]
        if inputs:
            print(
                "     Required inputs: "
                + ", ".join(str(item.get("key", "")) for item in inputs)
            )
        if evidence:
            print(
                "     Required evidence: "
                + ", ".join(str(item.get("key", "")) for item in evidence)
            )
        profiles = item.get("assessment_profiles", ())
        if profiles:
            print(f"     Assessment profiles: {', '.join(map(str, profiles))}")
        action_category = item.get("action_category")
        if action_category:
            print(f"     Action category: {action_category}")
        expected = item.get("expected_evidence", ())
        if expected:
            print(f"     Produces evidence: {', '.join(map(str, expected))}")
        for detail_line in format_operation_execution_preview(worker_tool):
            print(f"     {detail_line}")


def _configure_stage_operation(
    stage_id: str,
    selector: str | None,
    session: PromptSession[str],
    dispatch: Callable[[Sequence[str] | None], object],
) -> None:
    """Open the configured adapter editor for an operation in the active stage."""
    from prompt_toolkit.shortcuts import radiolist_dialog

    from vre.core.operations import list_stage_operations

    operations = list_stage_operations(stage_id)
    if not operations:
        print(f"No registered operations for stage '{stage_id}'.")
        return
    selected = None
    if selector:
        matches = [
            item for item in operations
            if str(item["operation_id"]).casefold().startswith(selector.casefold())
            or selector.casefold() in str(item["title"]).casefold()
        ]
        if len(matches) == 1:
            selected = matches[0]
        elif not matches:
            print(f"No operation matches '{selector}'.")
            return
        else:
            operations = matches
    if selected is None:
        values = [
            (
                str(item["operation_id"]),
                f"{item['title']} · "
                f"{_WORKER_TOOL_BY_OPERATION.get(str(item['operation_id']), 'Core-only')}",
            )
            for item in operations
        ]
        selected_id = radiolist_dialog(
            title=f"CONFIGURE OPERATION // {stage_id}",
            text="Select an operation. Core-only operations have no external tool profile.",
            values=values,
            default=values[0][0],
        ).run()
        if selected_id is None:
            return
        selected = next(
            (item for item in operations if str(item["operation_id"]) == selected_id),
            None,
        )
    if selected is None:
        return
    operation_id = str(selected["operation_id"])
    tool_id = _WORKER_TOOL_BY_OPERATION.get(operation_id)
    if tool_id is None:
        print(
            f"{selected['title']} is an Evidence-driven Core workflow; "
            "it has no external tool or adapter to configure."
        )
        return
    print(f"OPERATION CONFIGURATION // {operation_id}")
    print(f"Tool: {tool_id} · Adapter options are shared with Worker execution.")
    dispatch(["tools", "configure", tool_id])


def _format_operation_catalog_output(output: str) -> str:
    """Distinguish operation names, stable IDs and explanatory metadata."""
    rendered: list[str] = []
    for line in output.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        ending = "\n" if line.endswith("\n") else ""
        if content.startswith(("OPERATIONS //", "ENTRY POINTS")):
            rendered.append(f"\033[38;5;203m{content}\033[0m{ending}")
            continue
        match = re.match(r"^(\s*\d+\.\s+)(.*?)(\s+\[([^\]]+)\])$", content)
        if match:
            number, title, identifier, _operation_id = match.groups()
            rendered.append(
                f"\033[38;5;245m{number}\033[0m"
                f"\033[38;5;114m{title}\033[0m"
                f"\033[38;5;180m{identifier}\033[0m{ending}"
            )
            continue
        if content.lstrip().startswith(("Purpose:", "Entry points:", "Required inputs:",
                                         "Required evidence:", "Assessment profiles:",
                                         "Action category:", "Produces evidence:",
                                         "Evidence prerequisites:")):
            rendered.append(f"\033[38;5;223m{content}\033[0m{ending}")
            continue
        rendered.append(f"\033[38;5;223m{content}\033[0m{ending}")
    return "".join(rendered)


def _print_operation_catalog(output: str) -> None:
    sys.stdout.write(_format_operation_catalog_output(output))
    sys.stdout.flush()


def _list_stage_operations(stage_id: str) -> None:
    output = StringIO()
    with redirect_stdout(output):
        _list_stage_operations_plain(stage_id)
    _print_operation_catalog(output.getvalue())


_STAGE_GUIDE_ENTRIES = {
    "engagement_setup": (
        ("engagements", "list/show the active Engagement; create a new one only when needed."),
        ("scope", "set/show/history/evaluate the target boundary and policy decisions."),
        ("campaign", "optionally create/open/list campaigns and resume saved context."),
        ("tools", "list/status/options/configure/preview installed tool integrations."),
    ),
    "external_reconnaissance": (
        ("discovery", "refresh asset classification, workflows and coverage gaps."),
        ("operations", "select and inspect reconnaissance operations and prerequisites."),
        ("run", "dispatch Nmap, Subfinder, HTTPX or dnsx through the Worker."),
        ("results", "inspect normalized hosts, services, endpoints and scanner observations."),
        ("findings", "separate persisted findings from unreviewed scanner observations."),
        ("worker", "run the background Worker in another terminal to claim queued Tasks."),
        ("evidence", "append operator-reviewed Evidence with provenance."),
    ),
    "vulnerability_research": (
        ("discovery", "inspect evidence-backed asset coverage and available follow-up operations."),
        ("operations", "plan evidence-driven reviews; only the Nuclei scan has a Worker adapter."),
        ("findings", "list/show/update the lifecycle of Engagement findings."),
        ("kb", "search and inspect vulnerability/CWE knowledge records."),
        ("analyze", "normalize supplied scanner, source-code or SBOM reports."),
        ("poc", "create, revise, inspect and statically validate PoC source revisions."),
        ("poc generate-diagnostic",
         "generate a deterministic HTTP diagnostic; source is never executed by APTT."),
        ("poc generate-from-finding",
         "generate supported diagnostics from a Finding's declared CWE context."),
        ("evidence", "append validation or review Evidence after operator assessment."),
    ),
    "poc_engineering": (
        ("poc context", "preview independent CVE/CWE context for a Finding."),
        ("poc", "create/list/show/revise/validate and execute editable PoC revisions."),
        ("poc generate-diagnostic",
         "generate a bounded HTTP diagnostic source; generation makes no network requests."),
        ("poc generate-from-finding",
         "generate supported diagnostics from the active Finding's declared CWE context."),
        ("poc generate-templates",
         "select a Finding by number and generate a separate editable template for each CWE/CVE."),
        ("poc generate-templates-from-finding",
         "generate a separate editable template for every CWE and CVE on the selected Finding."),
        ("poc generate-exploit-from-finding",
         "create an editable exploit-source scaffold from Finding evidence and context."),
        ("poc edit", "edit the selected PoC source and save a new revision."),
        ("poc run", "execute an exact PoC revision with its configured or supplied runtime."),
        ("poc start", "create an acknowledged attempt without launching the source."),
        ("poc queue", "queue an acknowledged Finding-linked PoC revision for the APTT Worker."),
        ("poc result", "record an operator-reported outcome and attempt-bound Evidence."),
        ("task", "review completed Worker artifacts before accepting them as Evidence."),
        ("findings", "select and inspect the finding a PoC is intended to validate."),
        ("evidence", "record validation outcomes; static validation never executes PoC code."),
    ),
    "initial_access": (
        ("operations", "review initial-access readiness and missing prerequisites."),
        ("poc", "inspect and statically validate the linked PoC revision."),
        ("findings", "inspect the reviewed vulnerability and its lifecycle state."),
        ("evidence", "record operator-validated access observations."),
        ("paths", "declare/evaluate evidence-backed path claims; no access is attempted."),
    ),
    "internal_reconnaissance": (
        ("discovery", "rebuild the asset/workflow snapshot and inspect coverage gaps."),
        ("assets", "import supplied Kubernetes inventory and inspect engagement assets."),
        ("assets", "analyze two timestamped Kubernetes snapshots with supplied audit events."),
        ("graph", "inspect evidence-derived assets, relationships and path claims."),
        ("evidence", "append provenance-bound internal inventory and validation records."),
        (
            "operations",
            "plan RBAC, audit and workload-change reviews; no Kubernetes Worker exists.",
        ),
    ),
    "privilege_escalation_research": (
        ("operations", "plan privilege-path research from verified session and host evidence."),
        ("paths", "create/list/show/evaluate evidence-backed Attack Path Claims."),
        ("assets", "inspect host configuration and provenance observations."),
        ("graph", "inspect confirmed relationships separately from hypotheses."),
        ("evidence", "record validation or contradiction without executing escalation."),
    ),
    "persistence_research": (
        ("operations", "plan persistence exposure and detection review from collected evidence."),
        ("assets", "inspect hosts, workloads and provenance observations."),
        ("graph", "inspect evidence-backed relationships and hypotheses."),
        ("evidence", "record persistence exposure or defensive validation outcomes."),
    ),
    "post_exploitation_research": (
        ("operations", "plan post-access evidence correlation; no destructive actions are run."),
        ("findings", "inspect findings linked to the active Engagement."),
        ("paths", "inspect and evaluate declared impact paths."),
        ("graph", "review assets, relationships, evidence state and path evaluations."),
        ("evidence", "append reviewed post-access observations and impact evidence."),
    ),
    "lateral_movement_pivot_research": (
        ("operations", "plan trust/reachability research from internal network evidence."),
        ("paths", "create/list/show/evaluate ordered path claims without pivoting."),
        ("graph", "inspect confirmed edges separately from unverified hypotheses."),
        ("evidence", "append validation/contradiction records for reviewed path transitions."),
    ),
    "cleanup_recovery": (
        ("operations", "prepare the operator-reviewed cleanup and recovery checklist."),
        ("task", "list Task outcomes and inspect their lifecycle events."),
        ("evidence", "review activity and evidence provenance before closure."),
        ("engagements", "build the read-only evidence-linked engagement report."),
    ),
    "reporting": (
        ("engagements", "build a read-only evidence-linked report for the active Engagement."),
        ("history", "compare persisted reports and review assessment history."),
        ("findings", "review final finding status, severity and provenance."),
        ("graph", "inspect evidence-derived attack surface and path evaluations."),
        ("evidence", "list the immutable Evidence history used by the report."),
    ),
}


def _print_stage_guide_plain(stage_id: str) -> None:
    """Show existing command families and their actual stage execution boundaries."""
    entries = _STAGE_GUIDE_ENTRIES.get(stage_id)
    if entries is None:
        print(f"No stage guide is registered for {stage_id}.")
        return
    print(f"STAGE GUIDE // {stage_id}")
    print("COMMAND FAMILY          WHAT IT IS USED FOR")
    common_entries = (
        ("settings", "Configure profile, operating mode, Scope and Stealth Strategy."),
        ("scope", "Inspect target boundaries, policy history and decisions."),
        ("tools", "Configure installed tools, options and execution profiles."),
    )
    registered_names = {command for command, _description in entries}
    for command, description in common_entries:
        if command not in registered_names:
            print(f"  {command:<22} {description}")
    for command, description in entries:
        print(f"  {command:<22} {description}")
    if stage_id == "engagement_setup":
        print(
            "  Note: this stage has no Core operation registry entries; "
            "workspace, Engagement and Scope commands provide its workflow. "
            "A campaign is optional: stage entry/settings prepare a standalone assessment."
        )
    elif stage_id in {"external_reconnaissance", "vulnerability_research"}:
        print(
            "  Worker boundary: only explicitly mapped adapters execute tools; "
            "all other operations remain evidence-driven."
        )
    else:
        print(
            "  Worker boundary: this stage has no direct Worker adapter; "
            "operations are evidence-driven review/import workflows."
        )
    print("Use 'help <command>' for the regular CLI command syntax.")


def _print_stage_guide(stage_id: str) -> None:
    output = StringIO()
    with redirect_stdout(output):
        _print_stage_guide_plain(stage_id)
    _print_help_output(output.getvalue())


def _print_stage_help_plain(stage_id: str, topic: str | None = None) -> None:
    """Show the commands available in the active lifecycle-stage context."""
    commands = {
        "settings": "Configure assessment profile, operating mode, Scope and Stealth Strategy.",
        "config": "Configure local language, theme and output density preferences.",
        "scope": "Inspect Scope policy, target boundaries, history and action decisions.",
        "tools": "Configure tool options/profiles, inspect status and preview effective arguments.",
        "operations configure": "Choose an operation and configure its Worker-backed tool profile.",
        "operations": "List Core operations; configure a selected operation's tool adapter.",
        "poc": "List PoCs linked to the active Engagement and show the guided Workbench.",
        "poc show": (
            "Select a PoC by its displayed number and inspect source, revision history, "
            "static validation and execution attempts."
        ),
        "poc generate-templates": (
            "Select a Finding by number and generate a separate editable template for each CWE/CVE."
        ),
        "poc generate-templates-from-finding": (
            "Generate editable CWE-specific and CVE-specific templates from the active Finding."
        ),
        "poc generate-exploit": (
            "Select a Finding by number and create an editable exploit PoC revision."
        ),
        "poc generate-exploit-from-finding": (
            "Create an editable exploit PoC from a Finding ID and its CVE/CWE context."
        ),
        "poc generate-diagnostic": (
            "Generate a deterministic HTTP diagnostic source; it does not contact or "
            "execute against a target."
        ),
        "poc edit": "Open the selected PoC source in VISUAL/EDITOR and save a new revision.",
        "poc run": (
            "Execute a selected editable PoC revision using its configured or supplied "
            "runtime, arguments and optional working directory/timeout."
        ),
        "poc start": "Create an acknowledged execution attempt.",
        "poc result": "Record an execution outcome and attach Evidence.",
        "guide": "Show stage-specific command families and their execution boundaries.",
        "plan": (
            "Select an operation, collect its inputs, evaluate prerequisites and save "
            "an immutable plan. It does not create a Task, queue a Worker, or execute a tool."
        ),
        "run": (
            "Prepare a plan and create/queue a Task only for the five operations "
            "with executable Worker adapters. Evidence-driven review/import operations "
            "remain plans until their required evidence workflow is completed."
        ),
        "results": (
            "Show normalized hosts, services, endpoints and scanner observations "
            "from the selected Task. No artifact download is required."
        ),
        "findings": (
            "Show persisted Engagement findings and unreviewed scanner observations "
            "for this stage."
        ),
        "followups": (
            "Select a recommendation from the latest successful Planner snapshot, "
            "re-evaluate it with current inputs, then optionally create and queue a Task."
        ),
        "task": (
            "Manage stage Tasks; use task review to accept or reject "
            "completed artifacts as Evidence."
        ),
        "activity": (
            "Show plans, Task progress and the latest normalized reconnaissance "
            "results directly in the terminal."
        ),
        "history": "Show this stage's recent plans and Task lifecycle activity.",
        "status": "Show operation Tasks, live states, artifacts and persisted findings.",
        "watch": "Poll operation status and newly persisted findings until Ctrl+C.",
        "back": "Return to the global APTT Shell command context.",
        "help": "Show this stage command reference.",
    }
    if topic == "settings":
        print("Use 'settings' to configure the active assessment in this stage.")
        return
    for command_name, description in _STAGE_GUIDE_ENTRIES.get(stage_id, ()):
        commands.setdefault(command_name, description)
    if topic == "operations":
        _list_stage_operations(stage_id)
        return
    if topic == "guide":
        _print_stage_guide_plain(stage_id)
        return
    if topic in {"activity", "history"}:
        _list_stage_activity(stage_id)
        return
    if topic is not None and topic not in commands:
        print(f"Unknown stage command: {topic}")
        print("Use 'help' to list commands available in this stage.")
        return

    command_width = max((len(name) for name in commands), default=0)
    print(f"APTT STAGE // {stage_id}")
    print("Available commands:")
    for name, description in commands.items():
        if topic is None or topic == name:
            print(f"  {name:<{command_width}}  {description}")
    if topic is None:
        print("\nExamples:")
        print("  settings      Configure profile, mode, Scope and Stealth Strategy")
        print("  operations    List operations available in this stage")
        print("  guide         Show the workflow and command families for this stage")
        print("  plan          Prepare/save a plan only; no Worker execution")
        print("  run           Prepare plan -> create Task -> optional operator start")
        print("  followups     Turn a Planner recommendation into a fresh plan/Task")
        print("  task          List Tasks associated with this stage")
        print("  task results  View discovered hosts, services and findings")
        print("  results       View the latest Task's normalized results")
        print("  findings      View findings and scanner observations for this stage")
        print("  task refresh  Retry Planner feedback for a completed Task")
        print("  task artifacts 1  List artifact metadata; no download is started")
        print("  task export 1 1   Explicitly export one raw artifact to a chosen path")
        print("  task show     View Task state, Worker and lifecycle events")
        print("  activity      Review plans, findings and evidence")
        print("  status        Show every operation's latest Task and findings")
        print("  watch         Refresh status automatically until Ctrl+C")
        print("  operations status   Show all registered operations and Task states")
        print("  operations watch    Poll operation states until Ctrl+C")
        print("  back          Return to the global APTT Shell")
        print("\nUse 'help <command>' for a focused command description.")


def _print_stage_help(stage_id: str, topic: str | None = None) -> None:
    output = StringIO()
    with redirect_stdout(output):
        _print_stage_help_plain(stage_id, topic)
    _print_help_output(output.getvalue())


def _list_stage_activity_plain(stage_id: str) -> None:
    """Summarize one stage's plans and its shared Engagement activity."""
    from vre.application.context import WorkspaceContextService
    from vre.application.stage_hub import project_stage_activity
    from vre.core.operations import list_stage_operations
    from vre.storage import (
        get_engagement_findings,
        list_core_operation_plans,
        list_engagement_core_operation_refreshes,
        list_engagement_evidence_records,
        list_tasks,
    )

    try:
        engagement = WorkspaceContextService().restore().engagement
        if engagement is None:
            print("No active assessment. Open a stage or campaign first.")
            return
        stage_operations = list_stage_operations(stage_id)
        all_plans = list_core_operation_plans(
            str(engagement.engagement_id), limit=100
        )
        all_tasks = list_tasks(str(engagement.engagement_id), limit=500)
        all_findings = get_engagement_findings(str(engagement.engagement_id))
        projection = project_stage_activity(
            stage_id=stage_id,
            operations=stage_operations,
            plans=all_plans,
            tasks=all_tasks,
            findings=all_findings,
        )
        plans = list(projection.plans)
        tasks = list(projection.tasks)
        findings = list(projection.findings)
        evidence = list_engagement_evidence_records(
            str(engagement.engagement_id), limit=None
        )
    except Exception as exc:
        print(f"Could not load stage activity: {exc}")
        return

    print(f"STAGE ACTIVITY // {stage_id}")
    print(
        f"Plans: {len(plans)}  ·  Tasks: {len(tasks)}  ·  "
        f"Findings: {len(findings)}  ·  Engagement evidence records: {len(evidence)}"
    )
    if tasks:
        print("TASKS // LATEST FIRST")
        for index, task in enumerate(tasks[:10], start=1):
            task_input = getattr(task, "input", {})
            lineage = (
                task_input.get("aptt_core_operation")
                if isinstance(task_input, dict) else None
            )
            operation_id = (
                str(lineage.get("operation_id", "Core operation"))
                if isinstance(lineage, dict) else "Task"
            )
            task_status = str(getattr(task.status, "value", task.status))
            report_id = (
                task.result.get("report_id")
                if isinstance(task.result, dict) else None
            )
            report_label = f" · report #{report_id}" if report_id else ""
            print(
                f"  {index}. {operation_id} · {task.target} · {task.tool_id} · "
                f"{task_status}{report_label}"
            )
        print("  Inspect results: task results <number> · follow progress: watch")
        latest_task = tasks[0]
        latest_status = str(getattr(latest_task.status, "value", latest_task.status))
        if latest_status == "succeeded":
            print("\nLATEST RECONNAISSANCE RESULT // NO DOWNLOAD REQUIRED")
            _print_task_results(latest_task, str(engagement.engagement_id))
        elif latest_status in {"queued", "running", "awaiting_operator", "awaiting_approval"}:
            print(
                f"\nLATEST TASK PROGRESS // {latest_status.upper()}"
            )
            if latest_task.worker_id:
                print(f"Worker: {latest_task.worker_id}")
            if latest_task.heartbeat_at:
                print(f"Last heartbeat: {latest_task.heartbeat_at}")
            print("Use 'watch' to follow state changes automatically.")
        elif latest_status == "failed":
            print("\nLATEST TASK FAILED")
            if latest_task.error:
                print(str(latest_task.error))
            print("Use 'task show 1' for lifecycle details or 'task retry 1' to retry.")
    stage_task_ids = {str(item.task_id) for item in tasks}
    refreshes = [
        item for item in list_engagement_core_operation_refreshes(
            str(engagement.engagement_id), limit=50
        )
        if str(item.get("task_id")) in stage_task_ids
    ][:5]
    if refreshes:
        latest_refresh = refreshes[0]
        refresh_payload = latest_refresh.get("payload", {})
        if latest_refresh.get("event_type") == "core_operation_candidates_refreshed":
            refresh_summary = refresh_payload.get("summary", {})
            print("LATEST PLANNER REFRESH // WORKER COMPLETION")
            print(
                f"Candidates: {refresh_payload.get('candidate_count', 0)}  ·  "
                f"Ready: {refresh_summary.get('ready_count', 0)}"
            )
            for candidate in refresh_payload.get("candidates", [])[:5]:
                if isinstance(candidate, dict):
                    print(
                        f"  {candidate.get('operation_id')}: "
                        f"{candidate.get('status')}"
                    )
        else:
            print("LATEST PLANNER REFRESH // FAILED (NON-FATAL TO TASK)")
            print(str(refresh_payload.get("error", "Unknown refresh error")))
            print(
                "The Task result is preserved. Use 'task refresh <number>' to retry "
                "Planner feedback, or 'task results <number>' to inspect the scan."
            )
    if plans:
        latest = plans[0]
        operation = next(
            (
                item for item in stage_operations
                if str(item["operation_id"]) == str(latest.get("operation_id"))
            ),
            None,
        )
        title = str(operation["title"]) if operation else str(latest["operation_id"])
        plan = latest.get("plan", {})
        print(f"Latest plan: {title} · {plan.get('status', 'unknown')}")
        missing = plan.get("missing_prerequisites", ())
        if missing:
            print(
                "Unresolved prerequisites: "
                + ", ".join(str(item.get("key", "")) for item in missing)
            )


def _list_stage_findings_plain(stage_id: str) -> None:
    """Show canonical findings and raw scanner observations for one stage."""
    from vre.application.context import WorkspaceContextService
    from vre.application.stage_hub import project_stage_activity
    from vre.core.operations import list_stage_operations
    from vre.storage import get_engagement_findings, list_tasks

    engagement = WorkspaceContextService().restore().engagement
    if engagement is None:
        print("No active assessment. Open a stage or campaign first.")
        return
    engagement_id = str(engagement.engagement_id)
    operations = list_stage_operations(stage_id)
    all_tasks = list_tasks(engagement_id, limit=500)
    all_canonical = get_engagement_findings(engagement_id)
    projection = project_stage_activity(
        stage_id=stage_id,
        operations=operations,
        plans=(),
        tasks=all_tasks,
        findings=all_canonical,
    )
    tasks = list(projection.tasks)
    canonical = list(projection.findings)
    scanner_observations: list[tuple[Any, dict[str, object]]] = []
    for task in tasks:
        result = task.result if isinstance(task.result, dict) else {}
        parsed = result.get("parsed")
        raw_findings = parsed.get("findings", []) if isinstance(parsed, dict) else []
        if not isinstance(raw_findings, list):
            continue
        for finding in raw_findings:
            if isinstance(finding, dict):
                scanner_observations.append((task, finding))

    print(f"STAGE FINDINGS // {stage_id}")
    print(
        f"Persisted findings: {len(canonical)} · "
        f"unreviewed scanner observations: {len(scanner_observations)}"
    )
    if canonical:
        print("ENGAGEMENT FINDINGS // REVIEWED LIFECYCLE")
        for item in canonical[:100]:
            finding = item.finding
            print(
                f"  [{item.status}] {finding.severity or 'unrated'} · "
                f"{finding.title} · report #{item.last_report_id}"
            )
            if finding.description:
                print(f"      {str(finding.description).splitlines()[0][:220]}")
    if scanner_observations:
        print("SCANNER OBSERVATIONS // NOT AUTOMATICALLY CONFIRMED")
        for task, finding in scanner_observations[:100]:
            severity = finding.get("severity") or "unrated"
            title = finding.get("title") or finding.get("finding_id") or "Scanner observation"
            host = finding.get("host")
            port = finding.get("port")
            location = f" · {host}" if host else ""
            if port:
                location += f":{port}"
            print(
                f"  [{severity}] {title}{location} · "
                f"{task.tool_id} · {str(task.task_id)[:8]}"
            )
            description = finding.get("description")
            if description:
                print(f"      {str(description).splitlines()[0][:220]}")
    if not canonical and not scanner_observations:
        print("No findings or scanner observations have been recorded for this stage.")
        print(
            "A successful inventory may still contain hosts/services; "
            "use 'results' to inspect it."
        )


def _list_stage_findings(stage_id: str) -> None:
    output = StringIO()
    with redirect_stdout(output):
        _list_stage_findings_plain(stage_id)
    _print_task_output(output.getvalue())


def _list_stage_results(stage_id: str, session, dispatch) -> None:
    """Open normalized results for a Task in the current stage without downloads."""
    output = StringIO()
    with redirect_stdout(output):
        _guided_task_action(
            "results", session, dispatch, stage_id=stage_id
        )
    _print_task_output(output.getvalue())


def _list_operation_status_plain(stage_id: str | None = None) -> None:
    """Show every registered operation and its latest persisted Task activity."""
    from vre.application.context import WorkspaceContextService
    from vre.core.operations import list_core_operations, list_stage_operations
    from vre.storage import (
        get_engagement_findings,
        get_engagement_report_source,
        list_core_operation_plans,
        list_task_artifacts,
        list_task_events,
        list_tasks,
    )

    engagement = WorkspaceContextService().restore().engagement
    if engagement is None:
        print("No active assessment. Open a stage or campaign first.")
        return
    engagement_id = str(engagement.engagement_id)
    operations = (
        list_stage_operations(stage_id)
        if stage_id is not None else list_core_operations()
    )
    tasks = list_tasks(engagement_id)
    plans = list_core_operation_plans(engagement_id, limit=500)
    findings = get_engagement_findings(engagement_id)
    operation_ids = {str(item["operation_id"]) for item in operations}
    tasks_by_operation: dict[str, list[Any]] = {}
    other_tasks = []
    for task in tasks:
        task_input = getattr(task, "input", {})
        lineage = (
            task_input.get("aptt_core_operation")
            if isinstance(task_input, dict) else None
        )
        operation_id = (
            str(lineage.get("operation_id"))
            if isinstance(lineage, dict) and lineage.get("operation_id")
            else ""
        )
        if operation_id in operation_ids:
            tasks_by_operation.setdefault(operation_id, []).append(task)
        elif (not operation_id and stage_id is None) or not operations:
            other_tasks.append(task)

    plans_by_operation: dict[str, list[dict[str, object]]] = {}
    for plan in plans:
        operation_id = str(plan.get("operation_id", ""))
        if operation_id in operation_ids:
            plans_by_operation.setdefault(operation_id, []).append(plan)

    report_cache: dict[int, dict[str, object] | None] = {}
    print(
        "OPERATIONS STATUS // "
        + (stage_id if stage_id is not None else "ALL STAGES")
    )
    print(
        f"Registered operations: {len(operations)} · "
        f"Tasks: {len(tasks)} · Findings: {len(findings)}"
    )
    if not operations:
        print("No registered operations; showing all Engagement Tasks.")

    for index, operation in enumerate(operations, start=1):
        operation_id = str(operation["operation_id"])
        operation_tasks = tasks_by_operation.get(operation_id, [])
        operation_plans = plans_by_operation.get(operation_id, [])
        latest_task = operation_tasks[0] if operation_tasks else None
        latest_plan = operation_plans[0] if operation_plans else None
        task_status = (
            getattr(latest_task.status, "value", latest_task.status)
            if latest_task is not None else "not_started"
        )
        plan_status = (
            latest_plan.get("plan", {}).get("status", "unknown")
            if latest_plan is not None else "no_plan"
        )
        print(f"{index:02d}. {operation['title']} [{operation_id}]")
        print(
            f"    Stage: {operation.get('phase', 'n/a')} · "
            f"Plans: {len(operation_plans)} · Tasks: {len(operation_tasks)} · "
            f"Latest: {task_status} · Plan: {plan_status}"
        )
        if latest_task is None:
            continue
        task_id = str(latest_task.task_id)
        print(
            f"    Task: {task_id[:8]} · {latest_task.tool_id} · "
            f"{latest_task.target} · attempt {latest_task.attempt}"
        )
        if latest_task.worker_id:
            print(f"    Worker: {latest_task.worker_id}")
        if latest_task.heartbeat_at is not None:
            print(f"    Last heartbeat: {latest_task.heartbeat_at}")
        if latest_task.error:
            print(f"    Error: {latest_task.error}")
        artifacts = list_task_artifacts(task_id)
        if artifacts:
            print(
                "    Artifacts: "
                + ", ".join(
                    f"{item['name']} ({item['size_bytes']} B)"
                    for item in artifacts[:5]
                )
            )
        result = latest_task.result if isinstance(latest_task.result, dict) else {}
        parsed = result.get("parsed")
        if isinstance(parsed, dict):
            hosts = parsed.get("hosts", [])
            services = parsed.get("services", [])
            task_findings = parsed.get("findings", [])
            if not isinstance(task_findings, list):
                task_findings = []
            print(
                f"    Result: hosts={len(hosts) if isinstance(hosts, list) else 0}, "
                f"services={len(services) if isinstance(services, list) else 0}, "
                f"scanner findings={len(task_findings) if isinstance(task_findings, list) else 0}"
            )
            for finding in task_findings[:10]:
                if not isinstance(finding, dict):
                    continue
                severity = finding.get("severity") or "unrated"
                title = finding.get("title") or finding.get("finding_id") or "Scanner observation"
                host = finding.get("host")
                port = finding.get("port")
                location = f" · {host}" if host else ""
                if port:
                    location += f":{port}"
                print(f"      Scanner: [{severity}] {title}{location}")
        elif result:
            summary = {
                key: value for key, value in result.items()
                if key in {
                    "observations", "ip_addresses", "hostname_targets",
                    "asset_relationships", "assets_observed", "service_assets",
                    "exit_code", "report_id",
                }
            }
            if summary:
                print(
                    "    Result: "
                    + ", ".join(f"{key}={value}" for key, value in summary.items())
                )
        report_id = result.get("report_id")
        if isinstance(report_id, int) and not isinstance(report_id, bool):
            if report_id not in report_cache:
                report_cache[report_id] = get_engagement_report_source(
                    engagement_id, report_id
                )
            source_available = report_cache[report_id] is not None
            print(
                "    Report source: "
                + ("integrity-checked and available" if source_available else "unavailable")
            )
            linked_findings = [
                item for item in findings if item.last_report_id == report_id
            ]
            print(f"    Findings from report {report_id}: {len(linked_findings)}")
            for finding in linked_findings[:8]:
                print(
                    f"      [{finding.status}] "
                    f"{finding.finding.severity or 'unrated'} · "
                    f"{finding.finding.title}"
                )
        if task_status == "succeeded":
            print("    NORMALIZED RESULT PREVIEW")
            _print_task_results(latest_task, engagement_id)
        events = list_task_events(task_id, limit=200)
        for event in events[-3:]:
            status_value = getattr(event.to_status, "value", event.to_status)
            print(
                f"    Event: {event.event_type} → {status_value} "
                f"at {event.created_at}"
            )
    if other_tasks:
        print("OTHER ENGAGEMENT TASKS")
        for task in other_tasks[:10]:
            status_value = getattr(task.status, "value", task.status)
            print(
                f"  {str(task.task_id)[:8]} · {task.tool_id} · "
                f"{status_value} · {task.target}"
            )
            if status_value == "succeeded":
                _print_task_results(task, engagement_id)
    refreshes = []
    try:
        from vre.storage import list_engagement_core_operation_refreshes

        refreshes = list_engagement_core_operation_refreshes(engagement_id, limit=5)
    except (OSError, RuntimeError, ValueError):
        pass
    if refreshes:
        latest = refreshes[0]
        payload = latest.get("payload", {})
        if latest.get("event_type") == "core_operation_candidates_refreshed":
            summary = payload.get("summary", {})
            print(
                "PLANNER FEEDBACK: completed · "
                f"{summary.get('ready_count', 0)} ready follow-up operation(s)"
            )
        else:
            print(
                "PLANNER FEEDBACK: failed · "
                + str(payload.get("error", "Unknown planner refresh error"))
            )


def _list_operation_status(stage_id: str | None = None) -> None:
    output = StringIO()
    try:
        with redirect_stdout(output):
            _list_operation_status_plain(stage_id)
    except Exception as exc:
        output.write(f"Could not load operation status: {type(exc).__name__}: {exc}\n")
    _print_styled_text(output.getvalue())


def _watch_operation_status(stage_id: str | None = None, interval: int = 2) -> None:
    """Poll persisted Task, artifact, finding and Planner state until interrupted."""
    if isinstance(interval, bool) or not 1 <= interval <= 30:
        raise ValueError("Watch interval must be between 1 and 30 seconds.")
    previous: str | None = None
    print(
        f"WATCH // refresh every {interval}s · press Ctrl+C to return to the Shell"
    )
    while True:
        output = StringIO()
        try:
            with redirect_stdout(output):
                _list_operation_status_plain(stage_id)
        except Exception as exc:
            output.write(
                f"Could not load operation status: {type(exc).__name__}: {exc}\n"
            )
        current = output.getvalue()
        if current != previous:
            _print_styled_text(current)
            previous = current
        time.sleep(interval)


def _list_stage_activity(stage_id: str) -> None:
    output = StringIO()
    with redirect_stdout(output):
        _list_stage_activity_plain(stage_id)
    _print_task_output(output.getvalue())


def _guided_poc_template_generation(session) -> None:
    """Select an active Finding by number and generate its per-CWE/per-CVE templates."""
    from vre.application.context import WorkspaceContextService
    from vre.poc_engine import generate_vulnerability_poc_templates_for_finding
    from vre.storage import get_engagement_findings

    try:
        engagement = WorkspaceContextService().restore().engagement
        if engagement is None:
            print("Open an active Engagement before generating PoC templates.")
            return
        findings = get_engagement_findings(str(engagement.engagement_id))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Could not load Engagement Findings: {exc}")
        return
    if not findings:
        print("No Findings are available in the active Engagement.")
        return

    print("FINDING SELECTION // POC TEMPLATE GENERATION")
    for index, record in enumerate(findings, start=1):
        finding = getattr(record, "finding", None)
        title = str(getattr(finding, "title", None) or "Untitled Finding")
        severity = str(getattr(finding, "severity", None) or "unknown")
        cves = ", ".join(getattr(finding, "cve_ids", []) or []) or "no CVE"
        cwes = ", ".join(getattr(finding, "cwe_ids", []) or []) or "no CWE"
        print(f"  {index:02d}. {title} · {severity} · {cves} · {cwes}")

    selection = session.prompt("Select Finding number (or 'q' to cancel): ").strip()
    if selection.casefold() in {"q", "quit", "exit"}:
        print("PoC template generation cancelled.")
        return
    if not selection.isdecimal() or not 1 <= int(selection) <= len(findings):
        print("Select a valid Finding number from the displayed list.")
        return
    record = findings[int(selection) - 1]
    finding_id = str(getattr(record, "finding_id", "") or "")
    if not finding_id:
        print("The selected Finding has no persistent identifier.")
        return

    try:
        result = generate_vulnerability_poc_templates_for_finding(
            engagement_id=str(engagement.engagement_id),
            finding_id=finding_id,
            author="operator",
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"PoC template generation failed: {exc}")
        return
    generated = result.get("generated", [])
    print(f"Generated {result.get('generated_count', len(generated))} editable PoC template(s):")
    for item in generated:
        if not isinstance(item, dict):
            continue
        poc = item.get("poc", {})
        validation = item.get("validation", {})
        title = poc.get("title", item.get("template", "PoC template"))
        status = str(validation.get("status", "unknown")).upper()
        print(f"  {item.get('template', 'template')} · {title} · static validation {status}")
    print("Use 'poc edit' or 'poc run' to select and work with a generated revision.")




def _guided_poc_exploit_generation(session) -> None:
    """Select an active Finding by number and create an editable exploit PoC."""
    from vre.application.context import WorkspaceContextService
    from vre.poc_engine import generate_exploit_poc_scaffold_for_finding
    from vre.storage import get_engagement_findings

    try:
        engagement = WorkspaceContextService().restore().engagement
        if engagement is None:
            print("Open an active Engagement before generating an exploit PoC.")
            return
        findings = get_engagement_findings(str(engagement.engagement_id))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Could not load Engagement Findings: {exc}")
        return
    if not findings:
        print("No Findings are available in the active Engagement.")
        return

    print("FINDING SELECTION // EXPLOIT POC GENERATION")
    for index, record in enumerate(findings, start=1):
        finding = getattr(record, "finding", None)
        title = str(getattr(finding, "title", None) or "Untitled Finding")
        severity = str(getattr(finding, "severity", None) or "unknown")
        cves = ", ".join(getattr(finding, "cve_ids", []) or []) or "no CVE"
        cwes = ", ".join(getattr(finding, "cwe_ids", []) or []) or "no CWE"
        print(f"  {index:02d}. {title} · {severity} · {cves} · {cwes}")

    selection = session.prompt("Select Finding number (or 'q' to cancel): ").strip()
    if selection.casefold() in {"q", "quit", "exit"}:
        print("Exploit PoC generation cancelled.")
        return
    if not selection.isdecimal() or not 1 <= int(selection) <= len(findings):
        print("Select a valid Finding number from the displayed list.")
        return
    record = findings[int(selection) - 1]
    finding_id = str(getattr(record, "finding_id", "") or "")
    if not finding_id:
        print("The selected Finding has no persistent identifier.")
        return

    try:
        result = generate_exploit_poc_scaffold_for_finding(
            engagement_id=str(engagement.engagement_id),
            finding_id=finding_id,
            author="operator",
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Exploit PoC generation failed: {exc}")
        return
    poc = result.get("poc", {})
    revision = result.get("revision", {})
    validation = result.get("validation", {})
    print(
        f"Generated editable exploit PoC: {poc.get('title', poc.get('poc_id', 'PoC'))}"
    )
    print(
        f"  Revision {revision.get('revision_number', '?')} · "
        f"static validation {str(validation.get('status', 'unknown')).upper()}"
    )
    print("Use 'poc edit' to modify the source or 'poc run' to execute the selected revision.")


def _guided_poc_workbench(session, *, action: str = "list") -> None:
    """Guide PoC inspection and operator/Worker execution without UUID entry."""
    from getpass import getuser

    from vre.application.context import WorkspaceContextService
    from vre.poc_engine import (
        add_poc_revision,
        get_poc,
        get_poc_revision,
        list_poc_execution_attempts,
        list_poc_execution_events,
        list_poc_revisions,
        list_poc_validations,
        list_pocs,
        record_poc_execution_result,
        start_poc_execution_attempt,
        validate_poc,
    )
    from vre.storage import get_task

    try:
        restored = WorkspaceContextService().restore()
        engagement = restored.engagement
        stage_id = getattr(getattr(restored, "context", None), "stage_id", None)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Could not load the active Engagement: {exc}")
        return
    engagement_id = getattr(engagement, "engagement_id", None)
    workspace_label = stage_id or (
        "ACTIVE ENGAGEMENT" if engagement_id else "STANDALONE WORKSPACE"
    )
    print(f"POC WORKBENCH // {workspace_label}")
    pocs = [
        item for item in list_pocs()
        if (
            getattr(item, "engagement_id", None) is None
            if engagement_id is None
            else getattr(item, "engagement_id", None) in {None, engagement_id}
        )
    ]
    if not pocs:
        print(
            "No standalone PoCs are available in this workspace."
            if engagement_id is None
            else "No PoCs are linked to the active Engagement yet."
        )
        print("Use 'poc create' to add a source revision, then 'poc validate'.")
        return

    for index, poc in enumerate(pocs, start=1):
        attempts = list_poc_execution_attempts(poc.poc_id)
        running = sum(item.status == "running" for item in attempts)
        task_states = {
            task.status.value
            for item in attempts
            if getattr(item, "task_id", None) is not None
            for task in [get_task(item.task_id)]
            if task is not None
        }
        task_label = ", ".join(sorted(task_states)) if task_states else "standalone"
        print(
            f"  {index}. {poc.title} · {poc.poc_type} · "
            f"revision {poc.current_revision} · attempts {len(attempts)} "
            f"({running} running) · task {task_label}"
        )

    if action == "list":
        print("Commands: poc show · poc edit · poc run · poc start · poc queue · poc result")
        return

    selection = session.prompt("Select PoC number (or 'q' to cancel): ").strip()
    if selection.casefold() in {"q", "quit", "exit"}:
        print("PoC action cancelled.")
        return
    if not selection.isdigit() or not 1 <= int(selection) <= len(pocs):
        print("Select a valid PoC number.")
        return
    poc = pocs[int(selection) - 1]

    if action == "show":
        record = get_poc(poc.poc_id)
        if record is None:
            print("Selected PoC is no longer available.")
            return
        revision = get_poc_revision(record.poc_id, record.current_revision)
        if revision is None:
            print("The current PoC revision could not be loaded.")
            return
        print(f"\n{record.title}")
        print(f"  Type: {record.poc_type} · origin: {record.origin}")
        print(f"  Purpose: {record.purpose}")
        print(f"  Language/runtime: {record.language} / {record.runtime or 'default'}")
        print(f"  Revision: {revision.revision_number} · SHA-256: {revision.source_sha256}")
        print(f"  CVE: {', '.join(record.cve_ids) or '—'}")
        print(f"  CWE: {', '.join(record.cwe_ids) or '—'}")
        print(f"  Finding: {record.finding_id or '—'}")
        print("  Revision history:")
        for item in list_poc_revisions(record.poc_id):
            print(
                f"    r{item.revision_number} · {item.author} · "
                f"{item.created_at} · {item.source_sha256[:16]}"
            )
        validations = list_poc_validations(record.poc_id)
        if validations:
            latest = validations[0]
            print(
                f"  Latest static validation: {latest.status.upper()} · "
                f"r{latest.revision_number} · {latest.created_at}"
            )
            for check in latest.checks:
                print(f"    [{check.status}] {check.check_id}: {check.summary}")
        attempts = list_poc_execution_attempts(record.poc_id)
        print(f"  Execution attempts: {len(attempts)}")
        latest_output_attempt = next(
            (
                item for item in attempts
                if isinstance(getattr(item, "result", None), dict)
                and isinstance(item.result.get("process"), dict)
            ),
            None,
        )
        if latest_output_attempt is not None:
            process = latest_output_attempt.result["process"]
            print(
                f"  Latest output: attempt {latest_output_attempt.attempt_id[:8]} "
                f"· exit code {process.get('exit_code')}"
            )
            print("  STDOUT:")
            _print_task_output(str(process.get("stdout", process.get("stdout_excerpt")) or ""))
            print("  STDERR:")
            _print_task_output(str(process.get("stderr", process.get("stderr_excerpt")) or ""))
        for attempt in attempts:
            print(
                f"    {attempt.attempt_id[:8]} · r{attempt.revision_number} · "
                f"{attempt.status} · {attempt.created_at}"
            )
            for event in list_poc_execution_events(attempt.attempt_id):
                print(
                    f"      {event.get('event_type')} · "
                    f"{event.get('from_status') or '—'} → {event.get('to_status') or '—'}"
                )
        print("  Source preview:")
        _print_task_output(revision.source_code)
        print("Commands: poc edit · poc run · poc start · poc result")
        return

    if action == "edit":
        import os
        import shlex
        import subprocess
        import tempfile
        from pathlib import Path

        current = get_poc_revision(poc.poc_id, poc.current_revision)
        if current is None:
            print("The current PoC revision could not be loaded.")
            return
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
        if not editor:
            print("Set VISUAL or EDITOR before using 'poc edit'.")
            return
        editor_argv = shlex.split(editor)
        if not editor_argv:
            print("The configured editor command is empty.")
            return
        extension = {
            "python": ".py", "powershell": ".ps1", "bash": ".sh",
            "javascript": ".js",
        }.get(poc.language, ".txt")
        with tempfile.TemporaryDirectory(prefix="aptt-poc-") as directory:
            source_path = Path(directory) / f"{poc.poc_id}{extension}"
            source_path.write_text(current.source_code, encoding="utf-8")
            completed = subprocess.run(
                [*editor_argv, str(source_path)], check=False
            )
            if completed.returncode != 0:
                print(
                    f"Editor exited with status {completed.returncode}; "
                    "no revision was saved."
                )
                return
            edited_source = source_path.read_text(encoding="utf-8")
        if edited_source == current.source_code:
            print("PoC source is unchanged; no new revision was created.")
            return
        revision = add_poc_revision(
            poc.poc_id,
            edited_source,
            author=getuser(),
            rationale="Operator-edited PoC source from CLI Shell",
        )
        validation = validate_poc(
            poc.poc_id, revision_number=revision.revision_number
        )
        print(
            f"PoC revision {revision.revision_number} saved · "
            f"SHA-256 {revision.source_sha256[:16]} · "
            f"static validation {validation.status.upper()}. "
            "Previous revisions and attempt bindings are preserved; source was not executed."
        )
        return

    if action == "queue":
        if engagement_id is None or getattr(poc, "engagement_id", None) is None:
            print(
                "Worker queue requires a PoC linked to a Finding in an active Engagement. "
                "This standalone PoC can still be inspected, edited, started, and run locally."
            )
            return
        import shlex

        from vre.poc_runtime import resolve_poc_runtime

        revision_input = session.prompt(
            f"Revision number [{poc.current_revision}]: "
        ).strip()
        try:
            revision_number = int(revision_input) if revision_input else poc.current_revision
            revision = get_poc_revision(poc.poc_id, revision_number)
            if revision is None:
                raise ValueError("Selected PoC revision was not found.")
            runtime = (
                session.prompt("Runtime command [configured/default]: ").strip()
                or poc.runtime
            )
            resolve_poc_runtime(poc.language, runtime)
            raw_arguments = session.prompt("Runtime arguments (shell-style, optional): ").strip()
            arguments = shlex.split(raw_arguments) if raw_arguments else []
            cwd = session.prompt("Working directory (optional): ").strip() or None
            raw_timeout = session.prompt("Timeout seconds (optional): ").strip()
            timeout = float(raw_timeout) if raw_timeout else None
            if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
                raise ValueError("Timeout must be finite and positive.")
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            print(f"PoC queue configuration is invalid: {exc}")
            return
        acknowledgement = session.prompt(
            "Acknowledge execution risk? Type 'yes' to continue: "
        ).strip().casefold()
        if acknowledgement != "yes":
            print("Risk was not acknowledged; no Worker Task was queued.")
            return
        reason = session.prompt("Reason for this acknowledged Worker execution: ").strip()
        if not reason:
            print("A non-empty risk acknowledgement reason is required.")
            return
        try:
            attempt = start_poc_execution_attempt(
                poc.poc_id,
                actor=getuser(),
                idempotency_key=str(uuid4()),
                risk_acknowledged=True,
                acknowledgement_reason=reason,
                revision_number=revision_number,
                execution_mode="worker_queued",
                runtime_command=runtime,
                arguments=arguments,
                working_directory=cwd,
                timeout_seconds=timeout,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Could not queue PoC execution: {exc}")
            return
        print(
            f"PoC execution queued for APTT Worker · revision {revision_number} · "
            f"attempt {attempt.attempt_id} · Task {attempt.task_id}"
        )
        return

    if action == "run":
        import shlex

        from vre.poc_runtime import (
            classify_poc_process_result,
            execute_poc_source,
            resolve_poc_runtime,
        )

        revision_input = session.prompt(
            f"Revision number [{poc.current_revision}]: "
        ).strip()
        try:
            revision_number = int(revision_input) if revision_input else poc.current_revision
            revision = get_poc_revision(poc.poc_id, revision_number)
            if revision is None:
                raise ValueError("Selected PoC revision was not found.")
            runtime = (
                session.prompt("Runtime command [configured/default]: ").strip()
                or poc.runtime
            )
            resolve_poc_runtime(poc.language, runtime)
            raw_arguments = session.prompt("Runtime arguments (shell-style, optional): ").strip()
            arguments = shlex.split(raw_arguments) if raw_arguments else []
            cwd = session.prompt("Working directory (optional): ").strip() or None
            raw_timeout = session.prompt("Timeout seconds (optional): ").strip()
            timeout = float(raw_timeout) if raw_timeout else None
            if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
                raise ValueError("Timeout must be finite and positive.")
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            print(f"PoC run configuration is invalid: {exc}")
            return
        acknowledgement = session.prompt(
            "Acknowledge execution risk? Type 'yes' to continue: "
        ).strip().casefold()
        if acknowledgement != "yes":
            print("Risk was not acknowledged; no execution attempt was created.")
            return
        reason = session.prompt("Reason for this operator-run attempt: ").strip()
        if not reason:
            print("A non-empty risk acknowledgement reason is required.")
            return
        try:
            attempt = start_poc_execution_attempt(
                poc.poc_id,
                actor=getuser(),
                idempotency_key=str(uuid4()),
                risk_acknowledged=True,
                acknowledgement_reason=reason,
                revision_number=revision_number,
            )
            execution = execute_poc_source(
                source_code=revision.source_code,
                language=poc.language,
                runtime_command=runtime,
                arguments=arguments,
                cwd=cwd,
                timeout_seconds=timeout,
                filename_stem=poc.poc_id,
            )
            outcome, _ = classify_poc_process_result(execution)
            summary = (
                f"Runtime: {' '.join(execution['runtime_argv'])}; "
                f"exit code: {execution['exit_code']}; error: {execution['error']}"
            )
            finalized = record_poc_execution_result(
                attempt.attempt_id,
                outcome=outcome,
                summary=summary,
                actor=getuser(),
                task_id=attempt.task_id,
                process_result=execution,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"PoC execution failed: {exc}")
            return
        print(
            f"PoC execution {finalized.status} · revision {revision_number} · "
            f"exit code {execution['exit_code']}"
        )
        print(f"Runtime: {' '.join(execution['runtime_argv'])}")
        if execution["error"]:
            print(f"Error: {execution['error']}")
        print("STDOUT:")
        _print_task_output(str(execution["stdout"]))
        print("STDERR:")
        _print_task_output(str(execution["stderr"]))
        print(f"Evidence records linked: {len(finalized.evidence_record_ids)}")
        return

    if action == "start":
        acknowledgement = session.prompt(
            "Acknowledge execution risk? Type 'yes' to continue: "
        ).strip().casefold()
        if acknowledgement != "yes":
            print("Risk was not acknowledged; no execution attempt was created.")
            return
        reason = session.prompt("Reason for this operator-run attempt: ").strip()
        if not reason:
            print("A non-empty risk acknowledgement reason is required.")
            return
        try:
            attempt = start_poc_execution_attempt(
                poc.poc_id,
                actor=getuser(),
                idempotency_key=str(uuid4()),
                risk_acknowledged=True,
                acknowledgement_reason=reason,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Could not start PoC execution attempt: {exc}")
            return
        print(f"PoC attempt started: {attempt.attempt_id}")
        attempt_task_id = getattr(attempt, "task_id", None)
        if attempt_task_id:
            linked_task = get_task(attempt_task_id)
            task_status = linked_task.status.value if linked_task is not None else "unavailable"
            print(f"Operator Task: {attempt_task_id} · {task_status} · not worker-dispatched")
        print(
            "This command created an attempt record and did not execute the source. "
            "Use 'poc run' to execute the selected revision with its runtime, "
            "or record an externally performed result with 'poc result'."
        )
        return

    if action == "result":
        attempts = [
            item for item in list_poc_execution_attempts(poc.poc_id)
            if item.status == "running"
        ]
        if not attempts:
            print("This PoC has no running execution attempts to finalize.")
            return
        for index, attempt in enumerate(attempts, start=1):
            print(
                f"  {index}. {attempt.attempt_id} · revision "
                f"{attempt.revision_number} · started {attempt.created_at}"
            )
        selected = session.prompt("Select running attempt number (or 'q' to cancel): ").strip()
        if selected.casefold() in {"q", "quit", "exit"}:
            print("PoC result recording cancelled.")
            return
        if not selected.isdigit() or not 1 <= int(selected) <= len(attempts):
            print("Select a valid execution attempt number.")
            return
        attempt = attempts[int(selected) - 1]
        outcome = session.prompt(
            "Outcome [succeeded/failed/inconclusive/cancelled]: "
        ).strip().casefold()
        if outcome not in {"succeeded", "failed", "inconclusive", "cancelled"}:
            print("Invalid outcome; no result was recorded.")
            return
        summary = session.prompt("Operator result summary: ").strip()
        if not summary:
            print("A non-empty result summary is required.")
            return
        evidence_input = session.prompt(
            "Evidence record IDs (comma-separated, optional): "
        ).strip()
        evidence_ids = [
            item.strip() for item in evidence_input.split(",") if item.strip()
        ]
        try:
            recorded = record_poc_execution_result(
                attempt.attempt_id,
                outcome=outcome,
                summary=summary,
                actor=getuser(),
                evidence_record_ids=evidence_ids,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Could not record PoC execution result: {exc}")
            return
        print(
            f"PoC attempt {recorded.attempt_id}: {recorded.status} · "
            f"Evidence linked: {len(recorded.evidence_record_ids)}"
        )
        recorded_task_id = getattr(recorded, "task_id", None)
        if recorded_task_id:
            linked_task = get_task(recorded_task_id)
            task_status = linked_task.status.value if linked_task is not None else "unavailable"
            print(f"Linked operator Task: {recorded_task_id} · {task_status}")


def _guided_stage_plan(
    stage_id: str,
    session,
    dispatch,
    *,
    plan_result: list[str] | None = None,
    selected_operation_id: str | None = None,
    selected_entry_point: str | None = None,
    plan_context: dict[str, Any] | None = None,
) -> None:
    """Collect Core operation inputs interactively without exposing UUIDs or JSON flags."""
    from vre.core.operations import list_stage_operations

    operations = list_stage_operations(stage_id)
    if not operations:
        print("No registered Core operations for this stage yet.")
        return

    if selected_operation_id is not None:
        operation = next(
            (
                item for item in operations
                if str(item["operation_id"]) == selected_operation_id
            ),
            None,
        )
        if operation is None:
            print("The selected Planner operation is no longer registered in this stage.")
            return
        _print_styled_text(
            f"SELECTED FOLLOW-UP // {operation['title']} "
            f"[{operation['operation_id']}]\n"
        )
    else:
        catalog = StringIO()
        with redirect_stdout(catalog):
            print("OPERATIONS // SELECT ONE")
            for index, item in enumerate(operations, start=1):
                print(f"  {index}. {item['title']} [{item['operation_id']}]")
                summary = item.get("summary")
                if summary:
                    print(f"     Purpose: {summary}")
                required_evidence = [
                    prerequisite.get("key", "")
                    for prerequisite in item.get("prerequisites", ())
                    if prerequisite.get("kind") == "evidence"
                ]
                if required_evidence:
                    print(
                        "     Evidence prerequisites: "
                        + ", ".join(map(str, required_evidence))
                    )
        _print_operation_catalog(catalog.getvalue())
        selected = session.prompt([("class:prompt", "Select operation [1] > ")]).strip()
        if not selected:
            operation = operations[0]
        elif selected.isdigit() and 1 <= int(selected) <= len(operations):
            operation = operations[int(selected) - 1]
        else:
            matches = [
                item for item in operations
                if selected.casefold() in {
                    str(item["operation_id"]).casefold(),
                    str(item["title"]).casefold(),
                }
            ]
            if len(matches) != 1:
                print("Select one operation by its number or exact name.")
                return
            operation = matches[0]

    entry_points = list(operation["entry_points"])
    if selected_entry_point is not None and (
        "*" in entry_points or selected_entry_point in entry_points
    ):
        entry_point = selected_entry_point
    elif selected_entry_point is not None:
        print("The Planner entry point is no longer supported by this operation.")
        return
    elif "*" in entry_points:
        entry_point = "*"
    elif len(entry_points) == 1:
        entry_point = str(entry_points[0])
    else:
        _print_styled_text("ENTRY POINTS\n")
        for index, value in enumerate(entry_points, start=1):
            print(f"  {index}. {value}")
        choice = session.prompt([("class:prompt", "Entry point [1] > ")]).strip()
        if not choice:
            entry_point = str(entry_points[0])
        elif choice.isdigit() and 1 <= int(choice) <= len(entry_points):
            entry_point = str(entry_points[int(choice) - 1])
        elif choice in entry_points:
            entry_point = choice
        else:
            print("Invalid entry point selection.")
            return

    inputs = {}
    for prerequisite in operation["prerequisites"]:
        if prerequisite["kind"] != "input":
            continue
        key = str(prerequisite["key"])
        if key == "engagement_id":
            try:
                from vre.application.context import WorkspaceContextService

                active = WorkspaceContextService().restore().engagement
                if active is not None:
                    inputs[key] = str(active.engagement_id)
                    continue
            except (OSError, RuntimeError, ValueError, TypeError):
                pass
        description = str(prerequisite["description"])
        answer = session.prompt([
            ("class:prompt", f"{key} — {description} > ")
        ]).strip()
        if not answer:
            print(f"Required input is missing: {key}.")
            return
        inputs[key] = answer

    if plan_context is not None:
        plan_context.update(
            stage_id=stage_id,
            operation_id=str(operation["operation_id"]),
            entry_point=entry_point,
            inputs=inputs,
        )
    print(f"PLAN PREPARATION // {operation['title']}")
    dispatch([
        "operations", "plan",
        "--operation-id", str(operation["operation_id"]),
        "--entry-point", entry_point,
        "--inputs-json", json.dumps(inputs, ensure_ascii=False),
    ])
    if plan_result is not None:
        try:
            from vre.application.context import WorkspaceContextService
            from vre.storage import list_core_operation_plans

            active = WorkspaceContextService().restore().engagement
            if active is not None:
                candidates = list_core_operation_plans(
                    str(active.engagement_id), limit=100
                )
                for candidate in candidates:
                    request = candidate.get("request", {})
                    if (
                        candidate.get("operation_id") == operation["operation_id"]
                        and isinstance(request, dict)
                        and request.get("entry_point") == entry_point
                        and request.get("inputs") == inputs
                    ):
                        plan_result.append(str(candidate["plan_id"]))
                        if plan_context is not None:
                            plan_context["plan_id"] = str(candidate["plan_id"])
                        break
        except (KeyError, OSError, RuntimeError, TypeError, ValueError):
            pass


def _guided_manual_submit(session, engagement_id: str) -> None:
    from pathlib import Path

    from vre.application.assessment import import_scan_report
    from vre.core.models import MAX_SCAN_INPUT_CHARS

    source_path = session.prompt(
        [("class:prompt", "stdout file path (blank to paste) > ")]
    ).strip()
    if source_path:
        path = Path(source_path).expanduser()
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        source_name = str(path)
    else:
        print("Paste stdout. Enter a line containing .end when finished.")
        lines = []
        while True:
            line = session.prompt([("class:prompt", "stdout> ")])
            if line.strip() == ".end":
                break
            lines.append(line)
        raw_text = "\n".join(lines)
        source_name = "manual operator stdout"
    if len(raw_text) > MAX_SCAN_INPUT_CHARS:
        print(f"stdout exceeds the {MAX_SCAN_INPUT_CHARS:,}-character input limit.")
        return

    stderr_path = session.prompt(
        [("class:prompt", "stderr file path (optional) > ")]
    ).strip()
    stderr_text = None
    if stderr_path:
        stderr_file = Path(stderr_path).expanduser()
        stderr_text = stderr_file.read_text(encoding="utf-8", errors="replace")
    else:
        paste_stderr = session.prompt(
            [("class:prompt", "Paste stderr too? [y/N] > ")]
        ).strip().casefold()
        if paste_stderr in {"y", "yes"}:
            print("Paste stderr. Enter a line containing .end when finished.")
            stderr_lines = []
            while True:
                line = session.prompt([("class:prompt", "stderr> ")])
                if line.strip() == ".end":
                    break
                stderr_lines.append(line)
            stderr_text = "\n".join(stderr_lines)
    if stderr_text is not None and len(stderr_text) > MAX_SCAN_INPUT_CHARS:
        print(f"stderr exceeds the {MAX_SCAN_INPUT_CHARS:,}-character input limit.")
        return
    if not raw_text.strip() and not (stderr_text and stderr_text.strip()):
        print("No stdout or stderr was supplied; nothing was imported.")
        return
    if not raw_text.strip():
        source_name = stderr_path or "manual operator stderr"

    selected_format = session.prompt(
        [("class:prompt", "Output format [auto|nmap_xml|nmap|nuclei_jsonl|sarif] (auto) > ")]
    ).strip() or "auto"
    try:
        report_id, report = import_scan_report(
            raw_text,
            input_format=selected_format,
            source_name=source_name,
            engagement_id=engagement_id,
            enrich=False,
            store=True,
            stderr_text=stderr_text,
            record_evidence=True,
            actor="manual-operator",
        )
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Manual output import failed: {exc}")
        return
    print(
        f"MANUAL IMPORT // report #{report_id} · {report.parser} · "
        f"{len(report.hosts)} hosts · {len(report.services)} services · "
        f"{len(report.findings)} findings"
    )
    for recommendation in report.recommendations[:8]:
        print(f"  NEXT: {recommendation.title} — {recommendation.description}")
    print(
        "Operator stdout/stderr were retained with the report; Evidence records "
        "were linked to imported assets and findings."
    )


def _guided_manual_operator_mode(stage_id: str, session, dispatch) -> None:
    from vre.application.context import WorkspaceContextService
    from vre.application.operation_execution import (
        WORKER_TOOL_BY_OPERATION,
        describe_stealth_strategy,
        operation_execution_preview,
    )

    plan_context: dict[str, Any] = {}
    plan_ids: list[str] = []
    _guided_stage_plan(
        stage_id,
        session,
        dispatch,
        plan_result=plan_ids,
        plan_context=plan_context,
    )
    operation_id = plan_context.get("operation_id")
    if not operation_id:
        return
    active = WorkspaceContextService().restore().engagement
    if active is None:
        print("Manual mode requires an active Engagement. Open a stage first.")
        return
    tool_id = WORKER_TOOL_BY_OPERATION.get(str(operation_id))
    if tool_id is None:
        print(
            "This is a Core-only operation; no external command is proposed. "
            "Review the saved Core plan and its prerequisites."
        )
        return
    inputs = plan_context.get("inputs", {})
    target = next(
        (
            str(inputs[key])
            for key in ("target", "domain", "root_domain", "base_url", "url")
            if inputs.get(key)
        ),
        None,
    )
    if not target:
        print("The selected operation has no target input; no command can be proposed.")
        return
    try:
        preview = operation_execution_preview(tool_id, target=target)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Manual command preview failed: {exc}")
        return
    stealth = describe_stealth_strategy(active.stealth_strategy)
    print("READ-ONLY MANUAL COMMAND // APTT WILL NOT START A PROCESS")
    print(f"Stage: {stage_id}")
    print(f"Operation: {operation_id}")
    print(f"Tool / adapter: {preview['tool_id']} / {preview['adapter']}")
    print(f"Profile: {preview['profile']}")
    print(f"Target: {target}")
    print(f"Scope mode: {active.scope_mode}")
    print(f"Assessment profile: {active.assessment_profile}")
    print(f"Stealth Strategy: {stealth or 'not configured'}")
    print(f"Exact argv: {preview['command']}")
    if plan_ids:
        print(f"Core plan: {plan_ids[-1]}")
    print(
        "Run this command independently. Then use 'manual submit' to import "
        "stdout and optional stderr into the active Engagement."
    )
    submit_now = session.prompt(
        [("class:prompt", "Import operator output now? [y/N] > ")]
    ).strip().casefold()
    if submit_now in {"y", "yes"}:
        _guided_manual_submit(session, str(active.engagement_id))


def _guided_stage_followups(
    stage_id: str | None, session, dispatch
) -> str | None:
    """Turn a persisted Planner recommendation into a fresh guided plan and Task."""
    from vre.application.context import WorkspaceContextService
    from vre.core.operations import list_core_operations
    from vre.storage import list_engagement_core_operation_refreshes

    engagement = WorkspaceContextService().restore().engagement
    if engagement is None:
        print("No active assessment. Open a stage or campaign first.")
        return None
    engagement_id = str(engagement.engagement_id)
    refreshes = list_engagement_core_operation_refreshes(engagement_id, limit=50)
    successful = next(
        (
            item for item in refreshes
            if item.get("event_type") == "core_operation_candidates_refreshed"
        ),
        None,
    )
    if successful is None:
        print(
            "No successful Planner snapshot exists for this Engagement. "
            "Complete a Worker Task first, or refresh operations from the global CLI."
        )
        return None
    if refreshes and refreshes[0].get(
        "event_type"
    ) == "core_operation_candidates_refresh_failed":
        print(
            "NOTICE // The latest refresh failed; showing the most recent "
            "successful Planner snapshot."
        )

    operations = {
        str(item["operation_id"]): item
        for item in list_core_operations()
    }
    phase_to_stage = {
        "lateral_movement_research": "lateral_movement_pivot_research",
    }
    candidates = []
    for item in successful.get("payload", {}).get("candidates", []):
        if not isinstance(item, dict):
            continue
        operation_id = str(item.get("operation_id", ""))
        operation = operations.get(operation_id)
        if operation is None:
            continue
        candidate_phase = str(item.get("phase") or operation.get("phase") or "")
        candidate_stage = phase_to_stage.get(candidate_phase, candidate_phase)
        if stage_id is not None and candidate_stage != stage_id:
            continue
        if item.get("status") not in {
            "ready_for_analysis", "needs_prerequisites", "profile_incompatible",
            "impact_profile_mismatch",
        }:
            continue
        candidates.append((item, operation, candidate_stage))

    if not candidates:
        stage_label = stage_id or "all stages"
        print(
            f"No actionable follow-up recommendations are available for {stage_label}. "
            "Use 'activity' to inspect the latest Task and 'operations status' "
            "to review operation states."
        )
        return None

    _print_styled_text("PLANNER FOLLOW-UPS // SELECT A RECOMMENDATION\n")
    for index, (candidate, operation, candidate_stage) in enumerate(candidates, start=1):
        missing = candidate.get("missing_prerequisites", [])
        missing_keys = [
            str(item.get("key", ""))
            for item in missing if isinstance(item, dict)
        ]
        print(
            f"  {index}. {operation['title']} · "
            f"{candidate.get('status')} · {candidate_stage}"
        )
        print(f"     Operation: {candidate['operation_id']}")
        print(
            "     Missing: "
            + (", ".join(missing_keys) if missing_keys else "none")
        )
    selected = session.prompt([
        ("class:prompt", "Select follow-up [1] (Enter = first, 0 = cancel) > ")
    ]).strip()
    if selected == "0":
        print("Follow-up selection cancelled.")
        return None
    if not selected:
        chosen = candidates[0]
    elif selected.isdigit() and 1 <= int(selected) <= len(candidates):
        chosen = candidates[int(selected) - 1]
    else:
        matches = [
            item for item in candidates
            if selected.casefold() in {
                str(item[0].get("operation_id", "")).casefold(),
                str(item[1].get("title", "")).casefold(),
            }
        ]
        if len(matches) != 1:
            print("Select one follow-up by number or exact operation name.")
            return None
        chosen = matches[0]

    candidate, _operation, selected_stage = chosen
    selected_operation_id = str(candidate["operation_id"])
    selected_entry_point = str(candidate.get("entry_point") or "")
    selected_plan: list[str] = []
    _guided_stage_plan(
        selected_stage,
        session,
        dispatch,
        plan_result=selected_plan,
        selected_operation_id=selected_operation_id,
        selected_entry_point=selected_entry_point or None,
    )
    if not selected_plan:
        print("The follow-up plan was not saved; no Task was created.")
        return selected_stage
    worker_tools = _WORKER_TOOL_BY_OPERATION
    if selected_operation_id not in worker_tools:
        print(
            "Plan saved. No executable Worker adapter is registered for this "
            "operation; no Task was created."
        )
        return selected_stage
    _guided_stage_task(
        selected_stage,
        session,
        start_after_handoff=True,
        plan_id=selected_plan[0],
    )
    return selected_stage


def _print_worker_handoff_guide(
    stage_id: str, engagement_id: str, task_id: str, tool_id: str, status: str
) -> None:
    """Print the shared deployment-aware Worker and Task Manager guide."""
    from vre.application.worker_handoff import worker_handoff_guide_lines

    for line in worker_handoff_guide_lines(
        stage_id, engagement_id, task_id, tool_id, status
    ):
        print(line)


def _guided_stage_task(
    stage_id: str,
    session,
    *,
    start_after_handoff: bool = False,
    plan_id: str | None = None,
) -> None:
    """Create a Task from a ready stage plan; explicit run requests queue it immediately."""
    from vre.application.context import WorkspaceContextService
    from vre.core.operations import list_core_operations
    from vre.core.task_handoff import handoff_core_operation_plan
    from vre.storage import get_engagement, list_core_operation_plans

    context = WorkspaceContextService().restore()
    active_engagement = context.engagement
    if active_engagement is None:
        print("No active assessment. Open a stage or campaign first.")
        return
    engagement_id = str(active_engagement.engagement_id)
    engagement = get_engagement(engagement_id)
    if engagement is None or engagement.status != "active":
        print("The active assessment is not available for Task creation.")
        return

    stage_phase = {
        "lateral_movement_pivot_research": "lateral_movement_research",
    }.get(stage_id, stage_id)
    operations = {
        item["operation_id"]: item
        for item in list_core_operations()
        if item["phase"] == stage_phase
    }
    worker_tools = {
        "network.service_inventory": "nmap",
        "network.subdomain_enumeration": "subfinder",
        "network.dns_resolution": "dnsx",
        "web.endpoint_inventory": "httpx",
        "web.vulnerability_scan": "nuclei",
    }
    plans = list_core_operation_plans(engagement_id, limit=100)
    ready = [
        item for item in plans
        if (plan_id is None or str(item.get("plan_id")) == plan_id)
        and item["operation_id"] in operations
        and item["operation_id"] in worker_tools
        and isinstance(item.get("plan"), dict)
        and item["plan"].get("status") == "ready_for_analysis"
    ]
    if not ready:
        matching_plans = [
            item for item in plans
            if (plan_id is None or str(item.get("plan_id")) == plan_id)
            and item.get("operation_id") in operations
        ]
        if matching_plans:
            selected_plan = matching_plans[0]
            plan_payload = selected_plan.get("plan", {})
            operation_id = str(selected_plan.get("operation_id", ""))
            operation_title = operations[operation_id]["title"]
            plan_status = (
                plan_payload.get("status", "unknown")
                if isinstance(plan_payload, dict) else "unknown"
            )
            if operation_id not in worker_tools and plan_status == "ready_for_analysis":
                print("PLAN READY // EVIDENCE-DRIVEN OPERATION")
                print(f"Operation: {operation_title} [{operation_id}]")
                print(
                    "This operation has no executable Worker adapter. "
                    "It is an operator-driven import/review workflow, not a scanner command."
                )
                print(
                    "No Task was created or queued. Continue with the relevant "
                    "asset/source/evidence workflow, then review the resulting Evidence."
                )
                return
            missing = (
                plan_payload.get("missing_prerequisites", [])
                if isinstance(plan_payload, dict) else []
            )
            print(f"PLAN NOT DISPATCHABLE // {operation_title}")
            print(f"Plan status: {plan_status}")
            if missing:
                print(
                    "Missing prerequisites: "
                    + ", ".join(
                        str(item.get("key", item))
                        if isinstance(item, dict) else str(item)
                        for item in missing
                    )
                )
            print(
                "Resolve the listed inputs/Evidence and prepare a fresh plan. "
                "No Task was created or queued."
            )
            return
        print(
            "No ready Worker-backed plan exists for this stage. "
            "Use 'plan' to save a plan; only Worker-backed operations can be queued."
        )
        return

    if plan_id is not None:
        _print_styled_text("TASK HANDOFF // USING THE PLAN JUST CREATED\n")
    else:
        _print_styled_text("READY TASK PLANS // SELECT A SAVED PLAN\n")
    for index, item in enumerate(ready, start=1):
        operation = operations[item["operation_id"]]
        print(f"  {index}. {operation['title']}")
    selected = "" if plan_id is not None else session.prompt(
        [("class:prompt", "Select plan [1] > ")]
    ).strip()
    if not selected:
        stored_plan = ready[0]
    elif selected.isdigit() and 1 <= int(selected) <= len(ready):
        stored_plan = ready[int(selected) - 1]
    else:
        matches = [
            item for item in ready
            if selected.casefold() in {
                str(item["operation_id"]).casefold(),
                str(operations[item["operation_id"]]["title"]).casefold(),
            }
        ]
        if len(matches) != 1:
            print("Select one plan by its number or exact name.")
            return
        stored_plan = matches[0]

    operation_id = str(stored_plan["operation_id"])
    operation = operations[operation_id]
    request = stored_plan.get("request")
    inputs = request.get("inputs", {}) if isinstance(request, dict) else {}
    if not isinstance(inputs, dict):
        inputs = {}
    target_key = {
        "network.service_inventory": "target",
        "network.subdomain_enumeration": "domain",
        "network.dns_resolution": "domain",
        "web.endpoint_inventory": "base_url",
        "web.vulnerability_scan": "base_url",
    }[operation_id]
    target = inputs.get(target_key)
    if not isinstance(target, str) or not target.strip():
        target = session.prompt([("class:prompt", f"{target_key} > ")]).strip()
    if not target:
        print(f"Required Task target is missing: {target_key}.")
        return

    third_party_value = inputs.get("third_party")
    third_party = third_party_value if type(third_party_value) is bool else None
    # The operator's explicit run command is the start decision. Do not add
    # an application-imposed approval gate or repeat settings already in Scope.
    approval_required = False

    result = handoff_core_operation_plan(
        engagement_id=engagement_id,
        engagement=engagement,
        stored_plan=stored_plan,
        target=target.strip(),
        tool_id=worker_tools[operation_id],
        idempotency_key=str(uuid4()),
        created_by="cli",
        approval_required=approval_required,
        third_party=third_party,
    )
    task = result["task"]
    _print_styled_text("TASK CREATED // HANDOFF COMPLETE\n")
    task_ref = str(task["task_id"])[:8]
    print(f"Created Task: {task_ref}")
    print(f"Tool: {worker_tools[operation_id]} · Status: {task['status']}")
    if not start_after_handoff:
        print("Worker was not started; the Task is awaiting operator start.")
        _print_worker_handoff_guide(
            stage_id, engagement_id, str(task["task_id"]),
            worker_tools[operation_id], str(task["status"]),
        )
        return

    # The explicit run command queues the prepared Task without another prompt.
    from vre.core.tasks import TaskAction
    from vre.storage import transition_task_record

    updated = transition_task_record(
        str(task["task_id"]), TaskAction.OPERATOR_START, actor="cli"
    )
    status = str(getattr(updated.status, "value", updated.status))
    print(f"Task status: {status}")
    if status == "awaiting_approval":
        approval = session.prompt([
            ("class:prompt", "Explicit approval is required. Approve this Task? [y/N] > ")
        ]).strip().casefold()
        if approval not in {"y", "yes"}:
            print("Task remains awaiting approval.")
            _print_worker_handoff_guide(
                stage_id, engagement_id, str(task["task_id"]),
                worker_tools[operation_id], "awaiting_approval",
            )
            return
        updated = transition_task_record(
            str(task["task_id"]), TaskAction.APPROVE, actor="cli"
        )
        status = str(getattr(updated.status, "value", updated.status))
        print(f"Task status: {status}")
    if status == "queued":
        print("Task queued. A running APTT Worker will claim it automatically.")
    _print_worker_handoff_guide(
        stage_id, engagement_id, str(task["task_id"]),
        worker_tools[operation_id], status,
    )


def _guided_evidence_action(action: str, session, dispatch) -> None:
    """Add Evidence Records by human-readable subject selection in the active workspace."""
    from getpass import getuser

    from vre.application.context import WorkspaceContextService
    from vre.storage import (
        get_engagement_findings,
        list_asset_relationships,
        list_assets,
        list_engagement_attack_path_claims,
    )

    context = WorkspaceContextService().restore()
    engagement = context.engagement
    if engagement is None:
        print("No active assessment. Open a stage or campaign first.")
        return
    engagement_status = str(getattr(engagement.status, "value", engagement.status))
    if engagement_status != "active":
        print("No active assessment. Open a stage or campaign first.")
        return
    engagement_id = str(engagement.engagement_id)
    if action == "list":
        dispatch(["evidence", "list", "--engagement-id", engagement_id])
        return
    if action != "add":
        print("Usage: evidence [list|add]")
        return

    assets = list_assets(engagement_id)
    asset_labels = {
        str(item["asset"].asset_id): (
            f"{item['asset'].canonical_value} · {item['asset'].asset_type}"
        )
        for item in assets
    }
    relationships = list_asset_relationships(engagement_id)
    findings = get_engagement_findings(engagement_id)
    claims = list_engagement_attack_path_claims(engagement_id)
    subject_groups = {
        "asset": [
            (label, subject_id) for subject_id, label in asset_labels.items()
        ],
        "relationship": [
            (
                f"{asset_labels.get(str(item.source_asset_id), str(item.source_asset_id)[:8])} "
                f"→ {item.relationship_type} → "
                f"{asset_labels.get(str(item.target_asset_id), str(item.target_asset_id)[:8])}",
                str(item.relationship_id),
            )
            for item in relationships
        ],
        "finding": [
            (
                f"{item.finding.title} · {item.finding.host}",
                str(item.finding_id),
            )
            for item in findings
        ],
        "path_claim": [
            (f"Attack Path · {item.impact_objective}", str(item.claim_id))
            for item in claims
        ],
    }
    subject_kinds = (
        ("asset", "Assets"),
        ("relationship", "Relationships"),
        ("finding", "Findings"),
        ("path_claim", "Attack Path claims"),
    )
    print("EVIDENCE SUBJECT TYPE")
    for index, (_, label) in enumerate(subject_kinds, start=1):
        print(f"  {index}. {label}")
    raw_kind = session.prompt([
        ("class:prompt", "Select subject type [1] > ")
    ]).strip()
    if not raw_kind:
        subject_kind = "asset"
    elif raw_kind.isdigit() and 1 <= int(raw_kind) <= len(subject_kinds):
        subject_kind = subject_kinds[int(raw_kind) - 1][0]
    else:
        matches = [
            value for value, label in subject_kinds
            if raw_kind.casefold() in {value.casefold(), label.casefold()}
        ]
        if len(matches) != 1:
            print("Select one subject type by number or exact name.")
            return
        subject_kind = matches[0]

    subjects = subject_groups[subject_kind]
    if not subjects:
        print(f"No {subject_kind.replace('_', ' ')} subjects exist in the active assessment.")
        return
    print("EVIDENCE SUBJECT")
    for index, (label, _) in enumerate(subjects, start=1):
        print(f"  {index}. {label}")
    raw_subject = session.prompt([
        ("class:prompt", "Select subject [1] > ")
    ]).strip()
    if not raw_subject:
        subject_label, subject_id = subjects[0]
    elif raw_subject.isdigit() and 1 <= int(raw_subject) <= len(subjects):
        subject_label, subject_id = subjects[int(raw_subject) - 1]
    else:
        matches = [
            item for item in subjects if raw_subject.casefold() in item[0].casefold()
        ]
        if len(matches) != 1:
            print("Select one subject by number or a unique name.")
            return
        subject_label, subject_id = matches[0]

    evidence_kinds = {"observation", "validation", "contradiction", "review"}
    outcomes = {"observed", "validated", "contradicted", "inconclusive"}
    evidence_kind = session.prompt([
        ("class:prompt", "Evidence kind [observation] > ")
    ]).strip().casefold() or "observation"
    outcome = session.prompt([
        ("class:prompt", "Outcome [observed] > ")
    ]).strip().casefold() or "observed"
    if evidence_kind not in evidence_kinds or outcome not in outcomes:
        print("Choose a supported evidence kind and outcome.")
        return
    if outcome == "validated" and evidence_kind != "validation":
        print("Validated outcome requires validation evidence kind.")
        return
    if outcome == "contradicted" and evidence_kind != "contradiction":
        print("Contradicted outcome requires contradiction evidence kind.")
        return

    source = session.prompt([
        ("class:prompt", "Evidence source [manual] > ")
    ]).strip() or "manual"
    actor = session.prompt([
        ("class:prompt", f"Actor [{getuser()}] > ")
    ]).strip() or getuser()
    source_version = session.prompt([
        ("class:prompt", "Source version (optional) > ")
    ]).strip()
    task_id = session.prompt([
        ("class:prompt", "Task ID (required for validation) > ")
    ]).strip()
    source_ref = session.prompt([
        ("class:prompt", "Source reference (optional) > ")
    ]).strip()
    artifact_id = session.prompt([
        ("class:prompt", "Immutable Task Artifact ID > ")
    ]).strip()
    artifact_sha256 = session.prompt([
        ("class:prompt", "Artifact SHA-256 > ")
    ]).strip()
    observed_at = session.prompt([
        ("class:prompt", "Observed at (ISO-8601, optional) > ")
    ]).strip()
    context_json = session.prompt([
        ("class:prompt", "Evidence context JSON [{}] > ")
    ]).strip() or "{}"
    supersedes_id = session.prompt([
        ("class:prompt", "Supersedes evidence record ID (optional) > ")
    ]).strip()
    try:
        evidence_context = json.loads(context_json)
    except json.JSONDecodeError as exc:
        print(f"Evidence context must be valid JSON: {exc.msg}")
        return
    if not isinstance(evidence_context, dict):
        print("Evidence context must be a JSON object.")
        return
    if outcome == "validated" and not all((task_id, artifact_id, artifact_sha256)):
        print("Validated evidence requires a Task ID, immutable Artifact ID, and SHA-256.")
        return

    arguments = [
        "evidence", "add",
        "--engagement-id", engagement_id,
        "--subject-kind", subject_kind,
        "--subject-id", subject_id,
        "--kind", evidence_kind,
        "--outcome", outcome,
        "--source", source,
        "--actor", actor,
        "--context-json", json.dumps(evidence_context, ensure_ascii=False),
    ]
    optional = (
        ("--source-version", source_version),
        ("--task-id", task_id),
        ("--source-ref", source_ref),
        ("--artifact-id", artifact_id),
        ("--artifact-sha256", artifact_sha256),
        ("--observed-at", observed_at),
        ("--supersedes-id", supersedes_id),
    )
    for flag, value in optional:
        if value:
            arguments.extend((flag, value))
    print(f"Evidence subject: {subject_label}")
    dispatch(arguments)


def _print_task_output(output: str) -> None:
    """Style Task headings, field labels, states and result rows independently."""
    rendered: list[str] = []
    field_pattern = re.compile(
        r"^(\s*)(Task|Type|Target|Tool|Status|Attempt|Created|Started|Finished|"
        r"Worker|Last heartbeat|Error|Artifacts|Report|Inventory|Plans|Tasks|Findings|"
        r"Engagement evidence records|Latest plan|Stage|Entry point|Scope mode|Action|"
        r"Prerequisites|Expected Evidence|Unresolved prerequisites):([ \\t]*)(.*)$"
    )
    for line in output.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        ending = "\n" if line.endswith("\n") else ""
        if not content:
            rendered.append(ending)
            continue
        if content.startswith((
            "TASK ", "TASKS //", "TASK DETAILS", "TASK HISTORY", "TASK ARTIFACTS",
            "ARTIFACT PREVIEW", "PLANNER REFRESH", "RESULT SUMMARY", "STAGE ACTIVITY",
            "LATEST RECONNAISSANCE", "LATEST TASK PROGRESS", "LATEST PLANNER REFRESH",
            "PLANNER FOLLOW-UPS", "DISCOVERED ", "SCANNER FINDINGS",
            "ENGAGEMENT FINDINGS", "STAGE FINDINGS", "LIFECYCLE //",
        )):
            rendered.append(f"\033[38;5;203m{content}\033[0m{ending}")
            continue
        if "failed" in content.casefold() or "error:" in content.casefold():
            rendered.append(f"\033[38;5;196m{content}\033[0m{ending}")
            continue
        match = field_pattern.match(content)
        if match:
            indent, label, separator, value = match.groups()
            value_color = (
                "114" if value.casefold() in {"succeeded", "queued", "accepted", "running"}
                else "196" if value.casefold() in {"failed", "blocked", "cancelled"}
                else "223"
            )
            rendered.append(
                f"{indent}\033[38;5;180m{label}:\033[0m{separator}"
                f"\033[38;5;{value_color}m{value}\033[0m{ending}"
            )
            continue
        if re.match(r"^\s*\d+\.\s", content):
            match = re.match(r"^(\s*\d+\.\s+)(.*)$", content)
            if match:
                rendered.append(
                    f"\033[38;5;245m{match.group(1)}\033[0m"
                    f"\033[38;5;223m{match.group(2)}\033[0m{ending}"
                )
                continue
        if content.lstrip().startswith("[") and "]" in content:
            severity = content.lstrip()[1:content.lstrip().find("]")]
            severity_color = {
                "critical": "196", "high": "203", "medium": "180",
                "low": "114", "info": "110", "unrated": "245",
            }.get(severity.casefold(), "180")
            prefix_len = len(content) - len(content.lstrip())
            prefix = content[:prefix_len]
            rest = content[prefix_len:]
            end = rest.find("]") + 1
            rendered.append(
                f"{prefix}\033[38;5;{severity_color}m{rest[:end]}\033[0m"
                f"\033[38;5;223m{rest[end:]}\033[0m{ending}"
            )
            continue
        rendered.append(f"\033[38;5;223m{content}\033[0m{ending}")
    sys.stdout.write("".join(rendered))
    sys.stdout.flush()


def _print_task_help_plain(topic: str | None = None) -> None:
    """Explain Task commands without entering an interactive Task selector."""
    commands = {
        "list": "List Tasks in the active Engagement or stage.",
        "open": (
            "Open a Task from an arrow-key selector with details, attempts, results and history."
        ),
        "show": "Show Task state, Worker, timing, result summary and artifacts.",
        "results": "Show normalized hosts, services, endpoints and scanner findings.",
        "events": "Show lifecycle and live PoC output; resume with an event cursor.",
        "artifacts": (
            "List raw artifact metadata; does not download files or interrupt the workflow."
        ),
        "export": "Export one selected raw artifact to a local path on explicit request.",
        "start": "Start a Task awaiting operator start; policy checks still apply.",
        "approve": "Approve a Task awaiting explicit approval.",
        "cancel": "Request cancellation of a queued or running Task.",
        "retry": "Retry a failed Task using the existing retry lifecycle.",
        "review": (
            "Review a completed Core artifact and explicitly accept or reject it as Evidence."
        ),
        "refresh": "Retry Planner feedback for a completed Task; does not create or execute Tasks.",
        "watch": "Follow a selected Task live, or all operation states when none is selected.",
        "graph": "Show dependency edges and readiness for all Tasks in the active Engagement.",
        "queue": "Show queue depth, Task counts and Worker lease health.",
        "dependencies": "Inspect prerequisites for one Task selected by number or ID prefix.",
    }
    if topic is not None and topic not in commands:
        print(f"Unknown Task command: {topic}")
        topic = None
    print("APTT TASK MANAGER")
    print("Usage: task <command> [task_number|target|id_prefix]")
    print("Export: task export <task-number> <artifact-number> [path]")
    print("Commands:")
    for name, description in commands.items():
        if topic is None or topic == name:
            print(f"  {name:<10} {description}")
    if topic is None:
        print("\nExamples:")
        print("  task list")
        print("  task graph")
        print("  task queue")
        print("  task dependencies 1")
        print("  task open")
        print("  task show 1")
        print("  task results 1")
        print("  task artifacts 1")
        print("  task export 1 1 [path]")
        print("  task events 1")
        print("  task events 1 42  # resume after event 42")
        print("  task watch 1")
        print("  task watch 1 42  # resume after event 42")
        print("  task watch  # watch all operation states")
        print("  task refresh 1")
        print("  task start 1")
        print("\nTask numbers are local to the current list; UUIDs are not required.")


def _print_task_help(topic: str | None = None) -> None:
    output = StringIO()
    with redirect_stdout(output):
        _print_task_help_plain(topic)
    _print_help_output(output.getvalue())


def _print_task_results(task: Any, engagement_id: str) -> None:
    """Render normalized Worker results in the terminal without artifact downloads."""
    from vre.storage import (
        get_engagement_findings,
        get_task_artifact,
        list_task_artifacts,
    )

    result = task.result if isinstance(task.result, dict) else {}
    parsed = result.get("parsed")
    normalized_data: object | None = None
    if not isinstance(parsed, dict):
        for artifact in list_task_artifacts(str(task.task_id)):
            if not str(artifact.get("name", "")).endswith(".normalized.json"):
                continue
            stored = get_task_artifact(
                str(task.task_id), str(artifact["artifact_id"])
            )
            if stored is None:
                continue
            try:
                normalized_data = json.loads(stored["content"])
            except (UnicodeDecodeError, json.JSONDecodeError, TypeError):
                continue
            if isinstance(normalized_data, dict):
                parsed = normalized_data
            break
    report_id = result.get("report_id")
    print("TASK RESULTS // NORMALIZED WORKER OUTPUT")
    print(
        f"Task: {str(task.task_id)[:8]} · {task.tool_id} · "
        f"{task.target} · {getattr(task.status, 'value', task.status)}"
    )
    if isinstance(report_id, int) and not isinstance(report_id, bool):
        print(f"Report: #{report_id}")
    if isinstance(parsed, dict):
        hosts = parsed.get("hosts", [])
        services = parsed.get("services", [])
        findings = parsed.get("findings", [])
        hosts = hosts if isinstance(hosts, list) else []
        services = services if isinstance(services, list) else []
        findings = findings if isinstance(findings, list) else []
        print(
            f"Inventory: {len(hosts)} host(s) · {len(services)} service(s) · "
            f"{len(findings)} scanner finding(s)"
        )
        if hosts:
            print("DISCOVERED HOSTS")
            for host in hosts[:100]:
                if not isinstance(host, dict):
                    continue
                address = host.get("address") or host.get("ip") or "unknown"
                hostname = host.get("hostname")
                state = host.get("status") or host.get("state")
                details = [str(address)]
                if hostname:
                    details.append(str(hostname))
                if state:
                    details.append(str(state))
                print("  " + " · ".join(details))
            if len(hosts) > 100:
                print(f"  ... {len(hosts) - 100} more host(s)")
        if services:
            print("DISCOVERED SERVICES")
            for service in services[:200]:
                if not isinstance(service, dict):
                    continue
                fingerprint = service.get("fingerprint")
                item = fingerprint if isinstance(fingerprint, dict) else service
                host = item.get("host") or "unknown host"
                port = item.get("port", "?")
                protocol = item.get("protocol") or "tcp"
                name = item.get("service") or item.get("name") or "unknown service"
                product = item.get("product")
                version = item.get("version")
                banner = " ".join(str(value) for value in (product, version) if value)
                print(
                    f"  {host}:{port}/{protocol} · {name}"
                    + (f" · {banner}" if banner else "")
                )
            if len(services) > 200:
                print(f"  ... {len(services) - 200} more service(s)")
        if findings:
            print("SCANNER FINDINGS")
            for finding in findings[:100]:
                if not isinstance(finding, dict):
                    continue
                severity = finding.get("severity") or "unrated"
                title = finding.get("title") or finding.get("finding_id") or "Finding"
                host = finding.get("host")
                port = finding.get("port")
                location = f" · {host}" if host else ""
                if port:
                    location += f":{port}"
                print(f"  [{severity}] {title}{location}")
                description = finding.get("description")
                if description:
                    print(f"      {str(description).splitlines()[0][:240]}")
    elif isinstance(normalized_data, list):
        tool_id = str(task.tool_id)
        print(f"NORMALIZED OBSERVATIONS // {len(normalized_data)}")
        if tool_id == "subfinder":
            print("DISCOVERED SUBDOMAINS")
            for item in normalized_data[:200]:
                if not isinstance(item, dict):
                    continue
                hostname = item.get("hostname", "unknown")
                sources = item.get("sources", [])
                source_label = ", ".join(map(str, sources)) if isinstance(sources, list) else ""
                print(f"  {hostname}" + (f" · sources: {source_label}" if source_label else ""))
        elif tool_id == "dnsx":
            print("DNS RECORDS")
            for item in normalized_data[:100]:
                if not isinstance(item, dict):
                    continue
                print(f"  {item.get('domain', 'unknown domain')}")
                for key, label in (
                    ("a", "A"), ("aaaa", "AAAA"), ("cname", "CNAME"),
                    ("mx", "MX"), ("ns", "NS"), ("txt", "TXT"),
                    ("srv", "SRV"), ("soa", "SOA"), ("caa", "CAA"),
                ):
                    values = item.get(key, [])
                    if isinstance(values, list) and values:
                        print(f"    {label}: {', '.join(map(str, values))}")
        elif tool_id == "httpx":
            print("DISCOVERED WEB/API ENDPOINTS")
            for item in normalized_data[:200]:
                if not isinstance(item, dict):
                    continue
                status = item.get("status_code", "n/a")
                title = item.get("title")
                server = item.get("webserver")
                technologies = item.get("technologies", [])
                details = [f"HTTP {status}"]
                if title:
                    details.append(str(title))
                if server:
                    details.append(str(server))
                if isinstance(technologies, list) and technologies:
                    details.append("tech: " + ", ".join(map(str, technologies)))
                print(f"  {item.get('url', 'unknown URL')} · " + " · ".join(details))
        else:
            preview = json.dumps(normalized_data[:100], ensure_ascii=False, indent=2)
            print(preview[:8000])
        if len(normalized_data) > 200:
            print(f"  ... {len(normalized_data) - 200} more observation(s)")
        print("Observations are unverified inventory; they are not confirmed vulnerabilities.")
        print("RESULT SUMMARY")
        for key in ("observations", "ip_addresses", "hostname_targets", "asset_relationships"):
            if key in result:
                print(f"  {key.replace('_', ' ').title()}: {result[key]}")
    elif result:
        print("RESULT SUMMARY")
        for key in (
            "observations", "ip_addresses", "hostname_targets", "assets_observed",
            "service_assets", "asset_relationships", "exit_code", "duration_seconds",
        ):
            if key in result:
                print(f"  {key.replace('_', ' ').title()}: {result[key]}")
        if not any(key in result for key in (
            "observations", "ip_addresses", "hostname_targets", "assets_observed",
            "service_assets", "asset_relationships", "exit_code", "duration_seconds",
        )):
            preview = json.dumps(result, ensure_ascii=False, indent=2, default=str)
            print(preview[:8000])
            if len(preview) > 8000:
                print("[Result preview truncated at 8000 characters.]")
    else:
        print("No normalized result has been persisted yet.")
        if task.error:
            print(f"Task error: {task.error}")

    if isinstance(report_id, int) and not isinstance(report_id, bool):
        canonical = [
            item for item in get_engagement_findings(engagement_id)
            if item.last_report_id == report_id
        ]
        if canonical:
            print("ENGAGEMENT FINDINGS")
            for item in canonical[:100]:
                finding = item.finding
                print(
                    f"  [{item.status}] [{finding.severity or 'unrated'}] "
                    f"{finding.title}"
                )
                if finding.host:
                    print(f"      Target: {finding.host}")
                if finding.description:
                    print(f"      {finding.description.splitlines()[0][:240]}")


def _task_selection_menu(
    tasks: Sequence[Any], label_of: Callable[[Any], str], *, title: str = "APTT TASK MANAGER"
) -> Any | None:
    """Return a Task selected with arrow-key navigation, without a second input prompt."""
    from prompt_toolkit.shortcuts import radiolist_dialog

    if not tasks:
        return None
    values = [(str(task.task_id), label_of(task)) for task in tasks]
    selected_id = radiolist_dialog(
        title=title,
        text="Use ↑/↓ to select a Task, Enter to open, or Esc to cancel.",
        values=values,
        default=values[0][0],
    ).run()
    if selected_id is None:
        return None
    return next(
        (task for task in tasks if str(task.task_id) == str(selected_id)),
        None,
    )


def _select_task(
    tasks: Sequence[Any],
    selector: str | None,
    session: PromptSession[str],
    label_of: Callable[[Any], str],
) -> Any | None:
    """Resolve a human-friendly Task selector; never require a UUID."""
    if not tasks:
        return None
    if selector:
        if selector.isdigit() and 1 <= int(selector) <= len(tasks):
            return tasks[int(selector) - 1]
        matches = [
            task for task in tasks
            if str(task.task_id).casefold().startswith(selector.casefold())
            or selector.casefold() in label_of(task).casefold()
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            print("More than one Task matches; select one from the interactive list.")
            return _task_selection_menu(matches, label_of)
        print(f"No Task matches '{selector}'. Use 'task list' to see available Tasks.")
        return None
    if len(tasks) == 1:
        return tasks[0]
    return _task_selection_menu(tasks, label_of)


def _watch_task_output(
    task_id: str, *, interval_seconds: float = 1.0, after_event_id: int = 0
) -> None:
    """Follow append-only Task events and live PoC output until terminal state."""
    from vre.storage import get_task, list_task_events

    if not 0.25 <= interval_seconds <= 30:
        raise ValueError("Task watch interval must be between 0.25 and 30 seconds.")
    if (
        isinstance(after_event_id, bool)
        or not isinstance(after_event_id, int)
        or after_event_id < 0
    ):
        raise ValueError("Task event cursor must be a non-negative integer.")
    cursor = after_event_id
    last_status = None
    print(f"TASK WATCH // {task_id[:8]} · Ctrl+C to return")
    while True:
        task = get_task(task_id)
        if task is None:
            print("Task no longer exists.")
            return
        status = str(getattr(task.status, "value", task.status))
        if status != last_status:
            print(f"Status: {status}")
            last_status = status
        events = list_task_events(task_id, limit=250, after_event_id=cursor)
        for event in events:
            cursor = event.event_id
            payload = event.payload if isinstance(event.payload, dict) else {}
            if event.event_type == "poc_output":
                stream = str(payload.get("stream", "stdout"))
                chunk = str(payload.get("chunk", ""))
                destination = sys.stderr if stream == "stderr" else sys.stdout
                print(chunk, end="" if chunk.endswith("\n") else "\n", file=destination)
            elif event.event_type not in {"created"}:
                summary = {
                    key: value for key, value in payload.items()
                    if key in {"reason", "error", "worker_id", "attempt"}
                }
                suffix = (
                    " · " + json.dumps(summary, ensure_ascii=False, default=str)
                    if summary else ""
                )
                print(f"[{event.event_id}] {event.event_type}{suffix}")
        if status in {"succeeded", "failed", "blocked", "cancelled"}:
            print(f"Task finished: {status} · last event #{cursor}")
            return
        time.sleep(interval_seconds)


def _guided_task_action(
    action: str, session, dispatch, *, selector: str | None = None,
    stage_id: str | None = None, artifact_selector: str | None = None,
    destination: str | None = None, after_event_id: int = 0,
) -> None:
    """Select Tasks by list position and apply a lifecycle action without UUID input."""
    from vre.application.context import WorkspaceContextService
    from vre.core.tasks import TaskAction
    from vre.storage import (
        get_engagement_task_dependency_graph,
        get_task_artifact,
        get_task_queue_overview,
        list_task_artifacts,
        list_task_dependencies,
        list_task_events,
        list_tasks,
        transition_task_record,
    )

    context = WorkspaceContextService().restore()
    active_engagement = context.engagement
    if active_engagement is None:
        print("No active assessment. Open a stage or campaign first.")
        return
    engagement_id = str(active_engagement.engagement_id)
    tasks = list_tasks(engagement_id, limit=500)
    if stage_id is not None:
        from vre.application.stage_hub import project_stage_activity
        from vre.core.operations import list_stage_operations
        from vre.storage import get_engagement_findings

        projection = project_stage_activity(
            stage_id=stage_id,
            operations=list_stage_operations(stage_id),
            plans=(),
            tasks=tasks,
            findings=get_engagement_findings(engagement_id),
        )
        tasks = list(projection.tasks)
    if action == "help":
        _print_task_help(selector)
        return
    if action == "watch" and selector is None:
        _watch_operation_status(stage_id)
        return
    if not tasks and action not in {"graph", "queue"}:
        print("No Tasks exist in the active assessment.")
        return

    action_map = {
        "start": TaskAction.OPERATOR_START,
        "approve": TaskAction.APPROVE,
        "cancel": TaskAction.CANCEL,
        "retry": TaskAction.RETRY,
    }
    eligible_statuses = {
        "start": {"awaiting_operator"},
        "approve": {"awaiting_approval"},
        "cancel": {
            "awaiting_operator", "awaiting_approval", "queued", "running", "blocked"
        },
        "retry": {"failed", "blocked"},
        "open": {str(getattr(task.status, "value", task.status)) for task in tasks},
        "show": {str(getattr(task.status, "value", task.status)) for task in tasks},
        "events": {str(getattr(task.status, "value", task.status)) for task in tasks},
        "watch": {str(getattr(task.status, "value", task.status)) for task in tasks},
        "artifacts": {str(getattr(task.status, "value", task.status)) for task in tasks},
        "results": {str(getattr(task.status, "value", task.status)) for task in tasks},
        "export": {str(getattr(task.status, "value", task.status)) for task in tasks},
    }

    def status_of(task) -> str:
        return str(getattr(task.status, "value", task.status))

    def label_of(task) -> str:
        task_type = str(getattr(task.task_type, "value", task.task_type))
        lineage = task.input.get("aptt_core_operation")
        operation_id = (
            str(lineage.get("operation_id", ""))
            if isinstance(lineage, dict) else ""
        )
        return (
            f"{task_type} · {task.target} · {task.tool_id} · "
            f"{status_of(task)}"
            + (f" · {operation_id}" if operation_id else "")
        )

    def dependency_readiness(task_id: str) -> tuple[list[dict[str, object]], str]:
        dependencies = list_task_dependencies(task_id)
        unsatisfied = [item for item in dependencies if not item.get("satisfied")]
        if not unsatisfied:
            return dependencies, "ready"
        if any(item.get("terminal_failure") for item in unsatisfied):
            return dependencies, "blocked by failed prerequisite"
        return dependencies, "waiting for prerequisites"

    if action == "graph":
        graph = get_engagement_task_dependency_graph(engagement_id)
        summary = graph.get("summary", {})
        print("TASK DEPENDENCY GRAPH // ENGAGEMENT")
        print(
            f"Tasks: {summary.get('task_count', 0)} · "
            f"Dependencies: {summary.get('dependency_count', 0)} · "
            f"Ready: {summary.get('ready_queued', 0)} · "
            f"Waiting: {summary.get('waiting_queued', 0)} · "
            f"Blocked by failed prerequisites: {summary.get('failed_prerequisite_queued', 0)}"
        )
        for node in graph.get("nodes", [])[:100]:
            if not isinstance(node, dict):
                continue
            readiness = (
                "blocked" if node.get("has_failed_prerequisite")
                else "waiting" if not node.get("prerequisites_satisfied")
                else "ready"
            )
            print(
                f"  {str(node.get('task_id', ''))[:8]} · {node.get('tool_id')} · "
                f"{node.get('target')} · {node.get('status')} · {readiness}"
            )
        for edge in graph.get("edges", [])[:200]:
            if isinstance(edge, dict):
                print(
                    f"    {str(edge.get('task_id', ''))[:8]} depends on "
                    f"{str(edge.get('depends_on_task_id', ''))[:8]} "
                    f"[{edge.get('prerequisite_status')}]"
                )
        if len(graph.get("nodes", [])) > 100 or len(graph.get("edges", [])) > 200:
            print("Graph preview truncated; use 'tasks graph' for the full JSON projection.")
        return
    if action == "queue":
        overview = get_task_queue_overview(engagement_id)
        print("TASK QUEUE // ENGAGEMENT")
        for status, count in overview.get("counts", {}).items():
            if count:
                print(f"  {status}: {count}")
        print(
            f"Queue depth: {overview.get('queue_depth', 0)} · "
            f"Running: {overview.get('running', 0)} · "
            f"Active leases: {overview.get('active_leases', 0)} · "
            f"Expired leases: {overview.get('expired_leases', 0)}"
        )
        if overview.get("oldest_queued_age_seconds") is not None:
            print(f"Oldest queued Task age: {overview['oldest_queued_age_seconds']} seconds")
        return
    if action == "dependencies":
        task = _select_task(tasks, selector, session, label_of)
        if task is None:
            return
        dependencies, readiness = dependency_readiness(str(task.task_id))
        print(f"TASK PREREQUISITES // {str(task.task_id)[:8]}")
        print(f"Readiness: {readiness}")
        if not dependencies:
            print("No prerequisites.")
        for item in dependencies:
            state = "satisfied" if item.get("satisfied") else (
                "terminal failure" if item.get("terminal_failure") else "waiting"
            )
            print(
                f"  {str(item.get('task_id', ''))[:8]} · "
                f"{item.get('tool_id')} · {item.get('status')} · {state}"
            )
        return
    if action == "list":
        _print_styled_text("TASK MANAGER // ACTIVE WORKSPACE\n")
        print("Use 'task show <id-prefix>', 'task graph' or Tab completion to inspect Tasks.")
        for index, task in enumerate(tasks, start=1):
            print(f"  {index}. {str(task.task_id)[:8]} · {label_of(task)}")
            dependencies, readiness = dependency_readiness(str(task.task_id))
            if dependencies:
                print(f"     Prerequisites: {len(dependencies)} · {readiness}")
        return
    if action == "review":
        from vre.core.operations import list_core_operations
        from vre.storage import get_core_operation_plan, get_task_artifact
        operations = {str(item["operation_id"]): item for item in list_core_operations()}
        reviewable = []
        for candidate in tasks:
            if status_of(candidate) != "succeeded":
                continue
            lineage = candidate.input.get("aptt_core_operation")
            if not isinstance(lineage, dict):
                continue
            plan_id = str(lineage.get("plan_id") or "")
            if not plan_id:
                continue
            plan = get_core_operation_plan(str(active_engagement.engagement_id), plan_id)
            if plan is None:
                continue
            expected_lineage = {
                "plan_id": plan["plan_id"],
                "plan_sha256": plan["plan_sha256"],
                "operation_id": plan["operation_id"],
                "entry_point": plan["entry_point"],
            }
            if lineage != expected_lineage:
                continue
            operation = operations.get(str(plan["operation_id"]))
            if operation is None:
                continue
            artifacts = [
                item for item in list_task_artifacts(str(candidate.task_id))
                if item.get("attempt") == candidate.attempt
            ]
            if artifacts:
                reviewable.append((candidate, plan, operation, artifacts))
        if not reviewable:
            print("No completed Core Task artifacts are awaiting review in this assessment.")
            return
        _print_styled_text("COMPLETED CORE TASKS // ARTIFACT REVIEW\n")
        for index, item in enumerate(reviewable, start=1):
            candidate, _plan, operation, artifacts = item
            op_title = str(operation.get("title", "Core operation"))
            print(f"  {index}. {op_title} · {candidate.target} · {len(artifacts)} artifact(s)")
        selected = session.prompt([("class:prompt", "Select Task [1] > ")]).strip()
        if not selected:
            chosen = reviewable[0]
        elif selected.isdigit() and 1 <= int(selected) <= len(reviewable):
            chosen = reviewable[int(selected) - 1]
        else:
            print("Select a Task by its number.")
            return
        candidate, plan, operation, artifacts = chosen
        if candidate.result:
            _print_styled_text("WORKER RESULT // NOT YET ACCEPTED AS EVIDENCE\n")
            result_preview = json.dumps(
                candidate.result, ensure_ascii=False, indent=2, default=str
            )
            print(result_preview[:8000])
            if len(result_preview) > 8000:
                print("[Worker result preview truncated at 8000 characters.]")
        _print_styled_text("CURRENT-ATTEMPT ARTIFACTS\n")
        for index, item in enumerate(artifacts, start=1):
            artifact_name = str(item.get("name", "unnamed"))
            media_type = str(item.get("media_type", "unknown"))
            size_bytes = int(item.get("size_bytes", 0))
            sha256 = str(item.get("sha256", "unavailable"))
            print(f"  {index}. {artifact_name} · {media_type} · {size_bytes} bytes")
            print(f"     SHA-256: {sha256}")
        selected_artifact = session.prompt([("class:prompt", "Select artifact [1] > ")]).strip()
        if not selected_artifact:
            artifact = artifacts[0]
        elif selected_artifact.isdigit() and 1 <= int(selected_artifact) <= len(artifacts):
            artifact = artifacts[int(selected_artifact) - 1]
        else:
            print("Select an artifact by its number.")
            return
        artifact_record = get_task_artifact(
            str(candidate.task_id), str(artifact["artifact_id"])
        )
        if artifact_record is None:
            print("Artifact content could not be loaded; no review was recorded.")
            return
        import hashlib

        content = artifact_record.get("content")
        if not isinstance(content, (bytes, bytearray, memoryview)):
            print("Artifact content is unavailable; no review was recorded.")
            return
        raw_content = bytes(content)
        actual_sha256 = hashlib.sha256(raw_content).hexdigest()
        if (
            actual_sha256 != artifact.get("sha256")
            or len(raw_content) != artifact.get("size_bytes")
            or artifact_record.get("attempt") != candidate.attempt
            or artifact_record.get("task_status") != "succeeded"
        ):
            print("Artifact integrity or attempt validation failed; review aborted.")
            return
        media_type = str(artifact_record.get("media_type", "")).casefold()
        textual = (
            media_type.startswith("text/")
            or media_type in {
                "application/json", "application/xml", "application/yaml",
                "application/x-yaml", "application/x-ndjson",
            }
        )
        if not textual:
            print(
                "This is a non-text artifact. Download and inspect it with "
                "'task artifacts' before running 'task review' again."
            )
            return
        _print_styled_text("ARTIFACT CONTENT PREVIEW // INTEGRITY VERIFIED\n")
        preview = raw_content.decode("utf-8", errors="replace")
        print(preview[:12000])
        if len(preview) > 12000:
            print("[Artifact preview truncated at 12000 characters.]")
        decision = session.prompt([
            ("class:prompt", "Review decision [accept/reject] > ")
        ]).strip().casefold()
        if decision in {"accept", "accepted", "a", "yes", "y"}:
            decision = "accepted"
        elif decision in {"reject", "rejected", "r", "no", "n"}:
            decision = "rejected"
        else:
            print("Choose accept or reject; no review was recorded.")
            return
        arguments = [
            "operations", "review-artifact",
            "--engagement-id", str(active_engagement.engagement_id),
            "--plan-id", str(plan["plan_id"]),
            "--artifact-id", str(artifact["artifact_id"]),
            "--decision", decision, "--actor", "cli",
        ]
        if decision == "accepted":
            categories = list(operation.get("expected_evidence", ()))
            if not categories:
                print("This operation declares no Evidence categories.")
                return
            print("EVIDENCE CATEGORY")
            for index, category in enumerate(categories, start=1):
                print(f"  {index}. {category}")
            selected_category = session.prompt([("class:prompt", "Select category [1] > ")]).strip()
            if not selected_category:
                category = str(categories[0])
            elif selected_category.isdigit() and 1 <= int(selected_category) <= len(categories):
                category = str(categories[int(selected_category) - 1])
            elif selected_category in categories:
                category = selected_category
            else:
                print("Select a declared Evidence category.")
                return
            arguments.extend(["--evidence-category", category])
        rationale = session.prompt([("class:prompt", "Review rationale (required) > ")]).strip()
        if not rationale:
            print("Review rationale is required; no review was recorded.")
            return
        arguments.extend(["--rationale", rationale])
        dispatch(arguments)
        return
    if action == "refresh":
        task = _select_task(tasks, selector, session, label_of)
        if task is None:
            return
        if status_of(task) != "succeeded":
            print(
                f"Planner refresh requires a succeeded Task; current status is "
                f"'{status_of(task)}'."
            )
            return
        from vre.core.operation_feedback import (
            refresh_core_operation_candidates_after_task,
        )
        event = refresh_core_operation_candidates_after_task(
            str(task.task_id), actor="cli"
        )
        if event is None:
            print("This Task has no valid Core operation lineage to refresh.")
            return
        payload = event.get("payload", {})
        if event.get("event_type") == "core_operation_candidates_refreshed":
            summary = payload.get("summary", {})
            print("PLANNER REFRESH // COMPLETED")
            print(
                f"Candidates: {payload.get('candidate_count', 0)} · "
                f"Ready: {summary.get('ready_count', 0)}"
            )
            for warning in payload.get("rejected_report_sources", []):
                if isinstance(warning, dict):
                    print(
                        "Evidence source not promoted: "
                        + str(warning.get("reason", "source validation failed"))
                    )
            print("No Task was created or executed.")
        else:
            print("PLANNER REFRESH // FAILED")
            print(str(payload.get("error", "Unknown planner refresh error")))
        return

    if action in {"open", "show", "results", "events", "artifacts", "watch"}:
        task = _select_task(tasks, selector, session, label_of)
        if task is None:
            return
        task_id = str(task.task_id)
        if action == "results":
            _print_task_results(task, engagement_id)
            return
        if action == "watch":
            _watch_task_output(task_id, after_event_id=after_event_id)
            return
        if action in {"show", "open"}:
            print("TASK DETAILS")
            print(f"  Task: {str(task.task_id)[:8]}")
            print(f"  Type: {getattr(task.task_type, 'value', task.task_type)}")
            print(f"  Target: {task.target}")
            print(f"  Tool: {task.tool_id}")
            print(f"  Status: {status_of(task)}")
            dependencies, readiness = dependency_readiness(task_id)
            print(f"  Dependency readiness: {readiness}")
            for dependency in dependencies:
                dependency_state = "satisfied" if dependency.get("satisfied") else (
                    "terminal failure" if dependency.get("terminal_failure") else "waiting"
                )
                print(
                    f"    Prerequisite {str(dependency.get('task_id', ''))[:8]} · "
                    f"{dependency.get('status')} · {dependency_state}"
                )
            print(f"  Attempt: {task.attempt}")
            print(f"  Created: {task.created_at}")
            if task.started_at:
                print(f"  Started: {task.started_at}")
            if task.finished_at:
                print(f"  Finished: {task.finished_at}")
            if task.worker_id:
                print(f"  Worker: {task.worker_id}")
            if task.heartbeat_at:
                print(f"  Last heartbeat: {task.heartbeat_at}")
            artifacts = list_task_artifacts(task_id)
            stderr_parts = []
            partial_previews = []
            for artifact in artifacts:
                if artifact.get("attempt") != task.attempt:
                    continue
                artifact_name = str(artifact.get("name", ""))
                if not artifact_name.endswith((".stderr.txt", ".stdout.txt")):
                    continue
                stored = get_task_artifact(task_id, str(artifact.get("artifact_id", "")))
                content = stored.get("content") if stored else None
                if not isinstance(content, (bytes, bytearray, memoryview)):
                    continue
                decoded = bytes(content).decode("utf-8", errors="replace")
                if artifact_name.endswith(".stderr.txt"):
                    stderr_parts.append(decoded)
                if ".partial." in artifact_name:
                    partial_previews.append((artifact_name, decoded))
            stderr_text = "\n".join(stderr_parts)
            if task.error:
                print(f"  Error: {task.error}")
            if task.error or stderr_text:
                from vre.application.worker_handoff import diagnose_task_error

                for recommendation in diagnose_task_error(
                    task.tool_id, task.error, stderr=stderr_text
                ):
                    print(f"  {recommendation}")
            if partial_previews:
                print("PARTIAL OUTPUT // CURRENT ATTEMPT")
                for artifact_name, preview in partial_previews:
                    print(f"  {artifact_name}")
                    print(preview[:6000] if preview else "  [empty]")
                    if len(preview) > 6000:
                        print("  [preview truncated at 6000 characters]")
            print(f"  Artifacts: {len(artifacts)}")
            if task.result or status_of(task) != "failed":
                _print_task_results(task, engagement_id)
            else:
                print(
                    "No normalized result was produced; inspect the error "
                    "and partial artifacts above."
                )
            event_limit = 200 if action == "open" else 20
            events = list_task_events(task_id, limit=event_limit)
            if action == "open":
                print(f"TASK HISTORY // {len(events)} EVENTS")
            else:
                print(f"LIFECYCLE // LAST {min(len(events), 20)} EVENTS")
            for event in (events if action == "open" else events[-20:]):
                to_status = event.to_status or "—"
                print(
                    f"  {event.event_type}: {event.from_status or '—'} → "
                    f"{to_status} · {event.created_at}"
                )
                if action == "open" and event.payload:
                    summary = {
                        key: value for key, value in event.payload.items()
                        if key in {"reason", "error", "worker_id", "attempt"}
                    }
                    if summary:
                        print("      " + json.dumps(summary, ensure_ascii=False, default=str))
            if action == "open":
                print("TASK ARTIFACTS")
                for index, artifact in enumerate(list_task_artifacts(task_id), start=1):
                    print(
                        f"  {index}. {artifact.get('name', 'unnamed')} · "
                        f"{artifact.get('media_type', 'unknown')} · "
                        f"{artifact.get('size_bytes', 0)} bytes · "
                        f"attempt {artifact.get('attempt', 'n/a')}"
                    )
                    print(f"     SHA-256: {artifact.get('sha256', 'unavailable')}")
            return
        if action == "events":
            if after_event_id < 0:
                print("Event cursor must be non-negative.")
                return
            events = list_task_events(
                task_id, limit=200, after_event_id=after_event_id
            )
            next_cursor = events[-1].event_id if events else after_event_id
            print(
                f"TASK HISTORY // {len(events)} EVENTS · "
                f"cursor #{after_event_id} → #{next_cursor}"
            )
            for event in events:
                to_status = event.to_status or "—"
                print(
                    f"  [{event.event_id}] {event.event_type}: "
                    f"{event.from_status or '—'} → {to_status} · {event.created_at}"
                )
                payload = event.payload if isinstance(event.payload, dict) else {}
                if event.event_type == "poc_output":
                    stream = str(payload.get("stream", "stdout")).upper()
                    print(f"      {stream}:")
                    for line in str(payload.get("chunk", "")).splitlines():
                        print(f"        {line}")
                    if payload.get("truncated"):
                        print("      [preview truncated; full output is in Task results]")
                elif payload:
                    summary = {
                        key: value for key, value in payload.items()
                        if key in {"reason", "error", "worker_id", "attempt"}
                    }
                    if summary:
                        print("      " + json.dumps(summary, ensure_ascii=False, default=str))
            if events:
                print(f"Continue with: task events {selector} {next_cursor}")
            return

        if action == "artifacts":
            artifacts = list_task_artifacts(task_id)
            if not artifacts:
                print("No artifacts have been produced by this Task.")
                return
            print("TASK ARTIFACTS // METADATA ONLY")
            for index, artifact in enumerate(artifacts, start=1):
                print(
                    f"  {index}. {artifact.get('name', 'unnamed')} · "
                    f"{artifact.get('media_type', 'unknown')} · "
                    f"{artifact.get('size_bytes', 0)} bytes"
                )
                print(f"     SHA-256: {artifact.get('sha256', 'unavailable')}")
            print(
                "Normalized results are shown by 'task results <task-number>'. "
                "Raw files are optional; export one with "
                "'task export <task-number> <artifact-number> [path]'."
            )
            return

    if action not in {*action_map, "review", "export"}:
        print(
            "Usage: task [list|start|approve|cancel|retry|show|events|artifacts|"
            "export|review]"
        )
        return

    candidates = [
        task for task in tasks
        if status_of(task) in eligible_statuses[action]
    ]
    if selector:
        selected_task = _select_task(tasks, selector, session, label_of)
        if selected_task is None:
            return
        if status_of(selected_task) not in eligible_statuses[action]:
            current_status = status_of(selected_task)
            print(f"Task is already '{current_status}' and is not eligible for '{action}'.")
            if current_status == "succeeded":
                print(
                    "The Task has completed. Use 'task results 1' to inspect "
                    "hosts/services/findings; use 'task artifacts 1' only to inspect "
                    "or optionally export raw files."
                )
            elif current_status == "queued" or current_status == "running":
                print("The Worker lifecycle is already in progress; use 'task show' or 'watch'.")
            return
        task = selected_task
        candidates = [task]
    else:
        if not candidates:
            if action == "start":
                completed = [item for item in tasks if status_of(item) == "succeeded"]
                if completed:
                    print("No Task is awaiting start; the latest Task has already succeeded.")
                    print("Use 'task results' to inspect discovered hosts, services and findings.")
                    return
            print(f"No Tasks are eligible for '{action}' in the active assessment.")
            return
        print(f"TASKS AVAILABLE FOR {action.upper()}")
        task = _select_task(candidates, None, session, label_of)
        if task is None:
            return

    task_id = str(task.task_id)
    if action in {"show", "events"}:
        dispatch(["tasks", action, task_id])
        return
    if action == "export":
        artifacts = list_task_artifacts(task_id)
        if not artifacts:
            print("No artifacts have been produced by this Task.")
            return
        if not artifact_selector:
            print("Usage: task export <task-number> <artifact-number> [path]")
            return
        if artifact_selector.isdigit() and 1 <= int(artifact_selector) <= len(artifacts):
            artifact = artifacts[int(artifact_selector) - 1]
        else:
            matches = [
                item for item in artifacts
                if artifact_selector.casefold() in str(item.get("name", "")).casefold()
            ]
            if len(matches) != 1:
                print("Select one artifact by its number or a unique name.")
                return
            artifact = matches[0]
        target_path = destination or session.prompt([
            ("class:prompt", "Export destination path > ")
        ]).strip()
        if not target_path:
            print("Artifact export cancelled; no file was written.")
            return
        output_path = Path(target_path).expanduser()
        if output_path.exists():
            overwrite = session.prompt([
                ("class:prompt", f"{output_path} exists. Overwrite? [y/N] > ")
            ]).strip().casefold()
            if overwrite not in {"y", "yes"}:
                print("Artifact export cancelled; existing file was preserved.")
                return
        stored_artifact = get_task_artifact(task_id, str(artifact["artifact_id"]))
        if stored_artifact is None:
            print("The selected artifact is no longer available.")
            return
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(stored_artifact["content"])
        _print_styled_text(
            f"ARTIFACT EXPORTED // {output_path}\n"
            f"Size: {stored_artifact['size_bytes']} bytes · "
            f"SHA-256: {stored_artifact['sha256']}\n"
        )
        return
    try:
        updated = transition_task_record(
            task_id,
            action_map[action],
            actor="cli",
        )
    except (ValueError, RuntimeError) as exc:
        print(f"Task transition rejected: {exc}")
        return
    new_status = status_of(updated)
    print(f"Task {candidates.index(task) + 1} is now {new_status}.")
    if action == "start" and new_status == "awaiting_approval":
        print("Explicit approval is required. Use 'task approve' when ready.")
    elif action in {"start", "approve"} and new_status == "queued":
        print("Task queued. A Worker may claim it when available.")
    elif action == "cancel":
        print("Cancellation was recorded; a running Worker must acknowledge it.")


def _format_shell_result(arguments: Sequence[str], output: str) -> str:
    """Format CLI output for the persistent shell without blanket success coloring."""
    plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
    hidden_value_flags = {
        "--engagement-id", "--project-id", "--task-id", "--plan-id",
        "--artifact-id", "--scope-decision-id", "--inputs-json",
        "--evidence-json", "--evidence-sources-json",
        "--inputs-by-operation-json",
    }
    display_arguments: list[str] = []
    skip_value = False
    for argument in arguments:
        if skip_value:
            skip_value = False
            continue
        if argument in hidden_value_flags:
            skip_value = True
            continue
        display_arguments.append(str(argument))
    command = " ".join(display_arguments)
    description = {
        "operations list": "Browse the registered Core operation catalog.",
        "operations plan": "Evaluate prerequisites and save a plan; does not execute it.",
        "operations refresh": "Rebuild follow-up candidates from verified Engagement evidence.",
        "stages list": "Browse all available lifecycle stages.",
        "stages open": "Enter a lifecycle stage and switch the Shell context.",
        "stage progress": "Show durable progress for all twelve campaign stages.",
        "stage start": "Explicitly start or revisit a campaign stage.",
        "stage complete": "Mark a started campaign stage complete.",
        "stage skip": "Explicitly skip a campaign stage with an optional reason.",
        "stage history": "Inspect immutable campaign stage transition events.",
        "projects list": "List saved projects.",
        "operations task-results": "Inspect results and artifact integrity for a saved plan.",
    }.get(" ".join(str(item) for item in arguments[:2]), "")
    body = plain.strip("\n")
    if not body:
        return ""
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        payload = None

    lines: list[str] = []
    if command.startswith("operations list") and isinstance(payload, list):
        lines.append(f"OPERATIONS // {len(payload)} REGISTERED")
        for index, item in enumerate(payload, start=1):
            if not isinstance(item, dict):
                continue
            lines.append(f"  {index}. {item.get('title', item.get('operation_id', 'Operation'))}")
            lines.append(f"     ID: {item.get('operation_id', 'n/a')}")
            if item.get("summary") or item.get("description"):
                lines.append(f"     Purpose: {item.get('summary') or item.get('description')}")
            if item.get("phase"):
                lines.append(f"     Stage: {item['phase']}")
            if item.get("action_category"):
                lines.append(f"     Action: {item['action_category']}")
            if item.get("entry_points"):
                lines.append(f"     Inputs: {', '.join(map(str, item['entry_points']))}")
            if item.get("expected_evidence"):
                evidence = ", ".join(map(str, item["expected_evidence"]))
                lines.append(f"     Evidence produced: {evidence}")
    elif command.startswith("operations plan") and isinstance(payload, dict):
        lines.extend([
            "PLAN SAVED // NOT EXECUTED",
            f"Operation: {payload.get('selected_operation', 'n/a')}",
            f"Stage: {payload.get('selected_phase', 'n/a')}",
            f"Entry point: {payload.get('entry_point', 'n/a')}",
            f"Plan status: {payload.get('status', 'unknown')}",
        ])
        gate = payload.get("execution_gate", {})
        if isinstance(gate, dict):
            lines.append(f"Action: {gate.get('action_category', 'n/a')}")
            lines.append(f"Scope mode: {gate.get('scope_mode', 'n/a')}")
        missing = payload.get("missing_prerequisites", ())
        if missing:
            lines.append("Missing prerequisites:")
            lines.extend(
                f"  - {item.get('key', item) if isinstance(item, dict) else item}"
                for item in missing
            )
        else:
            lines.append("Prerequisites: none missing")
        if gate.get("scope_mode") == "unscoped":
            lines.append(
                "Scope warning: unscoped mode has no target allowlist and is not authorization."
            )
        if gate.get("scope_recheck_required") or gate.get("approval_policy_recheck_required"):
            lines.append("Execution: fresh Scope and policy checks are required at Task dispatch.")
        evidence = payload.get("expected_evidence", ())
        if evidence:
            lines.append("Expected Evidence: " + ", ".join(map(str, evidence)))
        lines.append(
            "Next: run — create a Task from this plan and continue through policy checks."
        )
    elif command.startswith("operations review-artifact") and isinstance(payload, dict):
        review = payload.get("review", {})
        lines.append("ARTIFACT REVIEW // RECORDED")
        lines.append(f"Decision: {review.get('decision', 'unknown')}")
        if review.get("evidence_category"):
            lines.append(f"Evidence category: {review['evidence_category']}")
        if review.get("rationale"):
            lines.append(f"Rationale: {review['rationale']}")
        refreshed = payload.get("campaign_refresh")
        if isinstance(refreshed, dict):
            summary = refreshed.get("summary", {})
            lines.extend([
                "PLANNER REFRESH // AFTER ARTIFACT REVIEW",
                f"Operations evaluated: {summary.get('operation_count', 0)}",
                f"Ready for analysis: {summary.get('ready_count', 0)}",
            ])
            for candidate in refreshed.get("candidates", [])[:20]:
                if not isinstance(candidate, dict):
                    continue
                missing = candidate.get("missing_prerequisites", [])
                suffix = (
                    " · needs " + ", ".join(
                        str(item.get("key", item)) if isinstance(item, dict) else str(item)
                        for item in missing[:3]
                    )
                    if missing else ""
                )
                lines.append(
                    f"  {candidate.get('phase')} · {candidate.get('operation_id')}: "
                    f"{candidate.get('status')}{suffix}"
                )
            lines.append("Artifact review does not create or start a Task.")
    elif command.startswith("operations refresh") and isinstance(payload, dict):
        summary = payload.get("summary", {})
        lines.extend([
            "PLANNER REFRESH // ADVISORY CANDIDATES",
            f"Operations evaluated: {summary.get('operation_count', 0)}",
            f"Ready for analysis: {summary.get('ready_count', 0)}",
        ])
        for candidate in payload.get("candidates", [])[:20]:
            if not isinstance(candidate, dict):
                continue
            missing = candidate.get("missing_prerequisites", [])
            suffix = (
                " · needs " + ", ".join(
                    str(item.get("key", item)) if isinstance(item, dict) else str(item)
                    for item in missing[:3]
                )
                if missing else ""
            )
            lines.append(
                f"  {candidate.get('phase')} · {candidate.get('operation_id')}: "
                f"{candidate.get('status')}{suffix}"
            )
        lines.append("No Tasks were created and no tools were executed.")
    elif command.startswith("operations task-results") and isinstance(payload, dict):
        results = payload.get("task_results", [])
        lines.append(f"TASK RESULTS // {len(results)} LINKED TASK(S)")
        for index, item in enumerate(results, start=1):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"  {index}. {item.get('tool_id')} · {item.get('target')} · "
                f"{item.get('status')} · attempt {item.get('attempt')}"
            )
            artifacts = item.get("artifacts", [])
            for artifact in artifacts[:5]:
                if isinstance(artifact, dict):
                    lines.append(
                        f"     {artifact.get('name')} · "
                        f"{artifact.get('size_bytes')} bytes · "
                        f"SHA-256 {str(artifact.get('sha256', ''))[:16]}… · "
                        f"{artifact.get('semantic_review_status')}"
                    )
        lines.append(
            "Task result JSON is lifecycle-persisted; artifact hashes are rechecked. "
            "Evidence still requires semantic review."
        )
    elif isinstance(payload, dict):
        lines.append("COMMAND RESULT")
        for key, value in payload.items():
            if isinstance(value, (dict, list)):
                compact = json.dumps(value, ensure_ascii=False, default=str)
                if len(compact) > 500:
                    compact = compact[:497] + "..."
                lines.append(f"{key.replace('_', ' ').title()}: {compact}")
            else:
                lines.append(f"{key.replace('_', ' ').title()}: {value}")
    elif isinstance(payload, list):
        lines.append(f"RESULTS // {len(payload)} ITEMS")
        for item in payload:
            lines.append("  - " + json.dumps(item, ensure_ascii=False, default=str))
    else:
        lines.extend(plain.rstrip().splitlines())

    lines.insert(0, f"COMMAND // {command}")
    if description:
        lines.insert(1, description)
    rendered_lines: list[str] = []
    for line in lines:
        folded = line.casefold()
        operation_row = re.match(
            r"^(\s*\d+\.\s+)(.*?)(\s+\[([^\]]+)\])$", line
        )
        if operation_row:
            number, title, identifier, operation_id = operation_row.groups()
            rendered_lines.append(
                f"\033[38;5;245m{number}\033[0m"
                f"\033[38;5;114m{title}\033[0m"
                f"\033[38;5;180m{identifier}\033[0m"
            )
            continue
        if line.startswith((
            "COMMAND //", "OPERATIONS //", "PLAN SAVED", "RESULTS //",
            "COMMAND RESULT", "PLANNER REFRESH //", "TASK RESULTS //", "APTT //",
        )) or line.isupper():
            color = "\033[38;5;203m"
        elif line.lstrip().startswith(("ID:", "Purpose:", "Stage:", "Action:")):
            color = "\033[38;5;180m"
        elif any(
            token in folded
            for token in ("error", "failed", "invalid", "denied", "aborted", "blocked")
        ):
            color = "\033[38;5;196m"
        elif any(
            token in folded
            for token in ("succeeded", "success", "queued", "accepted", "satisfied")
        ):
            color = "\033[38;5;114m"
        elif any(
            token in folded
            for token in ("needs_prerequisites", "unscoped", "missing prerequisites")
        ):
            color = "\033[38;5;214m"
        else:
            color = "\033[38;5;223m"
        rendered_lines.append(f"{color}{line}\033[0m")
    return "\n".join(rendered_lines) + "\n"


def run_shell(
    parser: argparse.ArgumentParser,
    dispatch: Callable[[Sequence[str] | None], object],
    *,
    initial_command: str | None = None,
) -> None:
    """Run a persistent shell; every feature is dispatched by the main CLI."""
    from vre.cli.branding import print_shell_banner

    raw_dispatch = dispatch

    def shell_dispatch(arguments: Sequence[str] | None) -> object:
        """Render successful command output in the shell's result color."""
        argv = list(arguments or [])
        # Keep terminal-owned output (banner animation and argparse help) live.
        # Guided flows also retain direct stdin/stdout for their prompts.
        direct_output = (
            argv[:1] == ["info"]
            or argv[:2] in (["campaign", "start"], ["campaign", "open"])
            or argv[:2] == ["tools", "configure"]
        )
        if direct_output:
            return raw_dispatch(argv)
        output = StringIO()
        dispatch_exit: SystemExit | None = None
        result: object = None
        with redirect_stdout(output):
            try:
                result = raw_dispatch(argv)
            except SystemExit as exc:
                # argparse uses SystemExit for -h/--help; preserve its output
                # and return control to the persistent shell afterwards.
                dispatch_exit = exc
        rendered = output.getvalue()
        if rendered:
            rendered = _format_shell_result(argv, rendered)
            if _terminal_color_enabled():
                print_formatted_text(ANSI(rendered), style=_STYLE, end="")
            else:
                print(re.sub(r"\x1b\[[0-9;]*m", "", rendered), end="")
        if dispatch_exit is not None:
            raise dispatch_exit
        return result

    def run_shell_action(callback, *args, **kwargs) -> bool:
        """Keep guided workflows and command dispatch cancellable in-place."""
        try:
            callback(*args, **kwargs)
            return True
        except SystemExit as exc:
            if exc.code not in (None, 0):
                message = f"Command exited with status {exc.code}"
                if _terminal_color_enabled(sys.stderr):
                    message = f"\033[38;5;196m{message}\033[0m"
                print(message, file=sys.stderr)
                return False
            return True
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled; returning to APTT Shell.")
            return False
        except (OSError, ValueError) as exc:
            message = str(exc)
            if _terminal_color_enabled(sys.stderr):
                message = f"\033[38;5;196m{message}\033[0m"
            print(message, file=sys.stderr)
            return False

    dispatch = shell_dispatch
    tree = _command_tree(parser)
    tree.setdefault("manual", {}).setdefault("submit", None)
    tree.setdefault("followups", {})
    tree.setdefault("results", {})
    tree.setdefault("operations", {})
    tree["operations"]["configure"] = None
    tree.setdefault("task", {})
    tree["task"].update({
        "list": None, "open": None, "show": None, "results": None, "events": None,
        "artifacts": None, "export": None, "start": None, "approve": None,
        "cancel": None, "retry": None, "review": None, "refresh": None,
        "watch": None, "help": None, "graph": None, "queue": None,
        "dependencies": None,
    })
    tree.setdefault("settings", {})
    tree.setdefault("config", None)
    tree.setdefault("poc", {})["generate-exploit"] = None
    command_names = set(tree)
    from vre.application.context import WorkspaceContextService

    workspace_context_service = WorkspaceContextService()
    active_stage_id: str | None = None

    def restore_saved_stage() -> str | None:
        try:
            restored = workspace_context_service.restore()
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Could not restore saved assessment stage: {exc}")
            return None
        engagement = restored.engagement
        if engagement is None or getattr(engagement, "status", "active") != "active":
            return None
        context = getattr(restored, "context", None)
        stage_id = getattr(context, "stage_id", None)
        return stage_id if stage_id in _ASSESSMENT_STAGE_IDS else None

    def activate_stage(stage_id: str) -> None:
        nonlocal active_stage_id
        active_stage_id = stage_id
        try:
            restored = workspace_context_service.restore()
            engagement = restored.engagement
            persist_stage = getattr(workspace_context_service, "select_stage", None)
            if (
                engagement is not None
                and getattr(engagement, "status", "active") == "active"
                and callable(persist_stage)
            ):
                persist_stage(stage_id)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Could not save current assessment stage: {exc}")

    def open_stage_workspace(stage_id: str) -> None:
        activate_stage(stage_id)
        if stage_id == "poc_engineering":
            run_shell_action(_guided_poc_workbench, session, action="list")

    active_stage_id = restore_saved_stage()
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    history_file = config_home / "aptt" / "shell_history"
    history_file.parent.mkdir(parents=True, exist_ok=True)
    session: PromptSession[str] = PromptSession(
        history=FileHistory(str(history_file)),
        completer=_TaskAwareCompleter(tree, lambda: active_stage_id),
        lexer=_CommandLexer(tree),
        style=_STYLE if _terminal_color_enabled() else Style.from_dict({}),
        complete_while_typing=True,
        enable_history_search=True,
    )

    print_shell_banner()
    print("APTT SHELL  ·  help  /  update  /  exit")
    while True:
        try:
            context_label = active_stage_id or _workspace_prompt_label()
            prompt_parts = [("class:prompt", "aptt")]
            if context_label:
                prompt_parts.append(("class:context", f"[{context_label}]"))
            prompt_parts.append(("class:prompt.separator", " > "))
            if initial_command is not None:
                raw = initial_command
                initial_command = None
            else:
                raw = session.prompt(prompt_parts)
        except KeyboardInterrupt:
            # Ctrl+C clears the current input line; only Ctrl+D exits the shell.
            print()
            continue
        except EOFError:
            print()
            return
        command = raw.strip()
        if not command:
            continue
        if command in {"exit", "quit"}:
            return
        if command == "campaign":
            run_shell_action(dispatch, ["campaign", "start"])
            active_stage_id = restore_saved_stage()
            continue
        if command == "manual" or command.startswith("manual "):
            manual_arguments = shlex.split(command)[1:]
            if manual_arguments[:1] == ["submit"]:
                try:
                    from vre.application.context import WorkspaceContextService

                    active = WorkspaceContextService().restore().engagement
                except (OSError, RuntimeError, TypeError, ValueError):
                    active = None
                if active is None:
                    print("Open or select an Engagement before importing manual output.")
                else:
                    run_shell_action(
                        _guided_manual_submit, session, str(active.engagement_id)
                    )
                continue
            if len(manual_arguments) > 1:
                print("Usage: manual [stage_id] | manual submit")
                continue
            stage_id = manual_arguments[0] if manual_arguments else active_stage_id
            if stage_id is None:
                from prompt_toolkit.shortcuts import radiolist_dialog

                values = [
                    (value, value.replace("_", " ").title())
                    for value in _ASSESSMENT_STAGE_IDS
                ]
                stage_id = radiolist_dialog(
                    title="READ-ONLY MANUAL ASSESSMENT",
                    text="Select a lifecycle stage. APTT will propose commands, never launch them.",
                    values=values,
                    default=values[0][0],
                ).run()
            if stage_id is None:
                continue
            if stage_id not in _ASSESSMENT_STAGE_IDS:
                print(f"Unknown assessment stage: {stage_id}")
                continue
            if active_stage_id != stage_id:
                if not run_shell_action(dispatch, ["stages", "open", stage_id]):
                    continue
                activate_stage(stage_id)
            if run_shell_action(
                _guided_manual_operator_mode, stage_id, session, dispatch
            ):
                # Manual entry may have prepared a standalone Engagement after
                # the stage was opened; persist the stage against that context.
                activate_stage(stage_id)
            continue
        if command == "settings":
            run_shell_action(_guided_workspace_settings, session, active_stage_id)
            continue
        if command == "config":
            run_shell_action(_guided_workspace_config, session)
            continue
        if command in {"stage", "stages"}:
            run_shell_action(dispatch, ["stages", "list"])
            continue
        if command in {"task", "tasks"} or command.startswith(("task ", "tasks ")):
            task_arguments = shlex.split(command)[1:]
            help_switches = {"-h", "--help"}
            if task_arguments and (
                task_arguments[0] == "help"
                or task_arguments[0] in help_switches
                or task_arguments[-1] in help_switches
            ):
                if task_arguments[0] == "help":
                    topic = (
                        task_arguments[1]
                        if len(task_arguments) > 1
                        and task_arguments[1] not in help_switches
                        else None
                    )
                else:
                    topic = (
                        None if task_arguments[0] in help_switches
                        else task_arguments[0]
                    )
                _print_task_help(topic)
                continue
            action = task_arguments[0] if task_arguments else "list"
            if action == "watch" and len(task_arguments) == 1:
                run_shell_action(_watch_operation_status, active_stage_id, 2)
                continue
            selector = task_arguments[1] if len(task_arguments) > 1 else None
            if action == "watch":
                if len(task_arguments) not in {2, 3}:
                    print("Usage: task watch <task-number|id_prefix> [after_event_id]")
                    continue
                try:
                    watch_cursor = int(task_arguments[2]) if len(task_arguments) == 3 else 0
                except ValueError:
                    print("Event cursor must be a non-negative integer.")
                    continue
                run_shell_action(
                    _guided_task_action, "watch", session, dispatch,
                    selector=selector, stage_id=active_stage_id,
                    after_event_id=watch_cursor,
                )
                continue
            if action == "export":
                if len(task_arguments) not in {3, 4}:
                    print("Usage: task export <task-number> <artifact-number> [path]")
                    continue
                run_shell_action(
                    _guided_task_action, "export", session, dispatch,
                    selector=selector, stage_id=active_stage_id,
                    artifact_selector=task_arguments[2],
                    destination=task_arguments[3] if len(task_arguments) == 4 else None,
                )
                continue
            if len(task_arguments) > 2 and not (
                action == "events" and len(task_arguments) == 3
            ):
                print("Usage: task <command> [task_number|target|id_prefix]")
                continue
            after_event_id = 0
            if action == "events" and len(task_arguments) == 3:
                try:
                    after_event_id = int(task_arguments[2])
                except ValueError:
                    print("Event cursor must be a non-negative integer.")
                    continue
            if action in {"graph", "queue"} and selector is not None:
                print(f"Usage: task {action}")
                continue
            if action == "list" or action in {
                "open", "show", "results", "events", "artifacts", "refresh",
                "graph", "queue", "dependencies",
            }:
                task_output = StringIO()
                with redirect_stdout(task_output):
                    run_shell_action(
                        _guided_task_action, action, session, dispatch,
                        selector=selector, stage_id=active_stage_id,
                        after_event_id=after_event_id,
                    )
                _print_task_output(task_output.getvalue())
            else:
                run_shell_action(
                    _guided_task_action, action, session, dispatch,
                    selector=selector, stage_id=active_stage_id,
                )
            continue
        if command == "poc" or command.startswith("poc "):
            poc_arguments = shlex.split(command)[1:]
            action = poc_arguments[0] if poc_arguments else "list"
            if action in {"list", "show", "run", "start", "queue", "result", "edit"}:
                if action == "show" and len(poc_arguments) == 2:
                    run_shell_action(dispatch, ["poc", "show", poc_arguments[1]])
                elif len(poc_arguments) > 1:
                    print(f"Usage: poc {action}")
                else:
                    run_shell_action(
                        _guided_poc_workbench, session, action=action
                    )
                continue
            if action == "generate-templates":
                if len(poc_arguments) != 1:
                    print("Usage: poc generate-templates")
                else:
                    run_shell_action(_guided_poc_template_generation, session)
                continue
            if action in {"generate-exploit", "generate-exploit-from-finding"}:
                if len(poc_arguments) == 1:
                    run_shell_action(_guided_poc_exploit_generation, session)
                else:
                    run_shell_action(dispatch, ["poc", *poc_arguments])
                continue
            if action in {
                "generate-from-finding", "generate-exploit-from-finding",
                "generate-templates-from-finding",
            }:
                run_shell_action(dispatch, ["poc", *poc_arguments])
                continue
        if command.startswith(("stage ", "stages ")):
            stage_arguments = shlex.split(command)[1:]
            if stage_arguments[:1] in (
                ["progress"], ["history"], ["start"], ["complete"], ["skip"]
            ):
                run_shell_action(dispatch, ["stages", *stage_arguments])
                continue
            # Accept both the explicit CLI grammar (stage open <id>) and the
            # concise shell form (stage <id>). Never treat the word "open"
            # itself as a lifecycle stage identifier.
            if stage_arguments[:1] == ["open"]:
                if len(stage_arguments) == 1:
                    run_shell_action(dispatch, ["stages", "list"])
                elif len(stage_arguments) >= 2:
                    stage_id = _resolve_stage_selector(stage_arguments[1])
                    if stage_id is None:
                        print(
                            f"Unknown stage '{stage_arguments[1]}'. "
                            "Use 'stages' to list the 12 available stages."
                        )
                        continue
                    normalized_arguments = [
                        "stages", "open", stage_id, *stage_arguments[2:]
                    ]
                    if run_shell_action(dispatch, normalized_arguments):
                        open_stage_workspace(stage_id)
                else:
                    print("Usage: stage open <stage-number|stage-id> [--json]")
                continue
            if stage_arguments and stage_arguments[0] not in {
                "progress", "history", "start", "complete", "skip"
            }:
                resolved_stage = _resolve_stage_selector(stage_arguments[0])
                if resolved_stage is None:
                    print(
                        f"Unknown stage '{stage_arguments[0]}'. "
                        "Use 'stages' to list the 12 available stages."
                    )
                    continue
                stage_arguments[0] = resolved_stage
            if len(stage_arguments) == 2 and stage_arguments[1] in {"activity", "history"}:
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[0]]):
                    activate_stage(stage_arguments[0])
                    _list_stage_activity(active_stage_id)
                continue
            if len(stage_arguments) == 2 and stage_arguments[1] == "operations":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[0]]):
                    activate_stage(stage_arguments[0])
                    _list_stage_operations(active_stage_id)
                continue
            if len(stage_arguments) == 2 and stage_arguments[1] == "run":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[0]]):
                    activate_stage(stage_arguments[0])
                    selected_plan: list[str] = []
                    if run_shell_action(
                        _guided_stage_plan, active_stage_id, session, dispatch,
                        plan_result=selected_plan,
                    ):
                        if selected_plan:
                            run_shell_action(
                                _guided_stage_task, active_stage_id, session,
                                start_after_handoff=True, plan_id=selected_plan[0],
                            )
                        else:
                            print(
                                "The new plan could not be matched to its saved record; "
                                "Task handoff was stopped to avoid using an older plan."
                            )
            elif len(stage_arguments) == 2 and stage_arguments[1] == "plan":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[0]]):
                    activate_stage(stage_arguments[0])
                    run_shell_action(_guided_stage_plan, active_stage_id, session, dispatch)
            elif len(stage_arguments) == 2 and stage_arguments[1] == "task":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[0]]):
                    activate_stage(stage_arguments[0])
                    run_shell_action(
                        _guided_task_action, "list", session, dispatch,
                        stage_id=active_stage_id,
                    )
            elif len(stage_arguments) == 2 and stage_arguments[0] == "plan":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[1]]):
                    activate_stage(stage_arguments[1])
                    run_shell_action(_guided_stage_plan, active_stage_id, session, dispatch)
            elif len(stage_arguments) == 2 and stage_arguments[0] == "task":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[1]]):
                    activate_stage(stage_arguments[1])
                    run_shell_action(
                        _guided_task_action, "list", session, dispatch,
                        stage_id=active_stage_id,
                    )
            elif len(stage_arguments) == 1 and stage_arguments[0] != "list":
                if run_shell_action(dispatch, ["stages", "open", stage_arguments[0]]):
                    open_stage_workspace(stage_arguments[0])
            else:
                run_shell_action(dispatch, ["stages", *stage_arguments])
            continue
        if command == "followups" and active_stage_id is None:
            selected_stage = _guided_stage_followups(None, session, dispatch)
            if selected_stage is not None:
                activate_stage(selected_stage)
            continue
        if command == "operations configure" or command.startswith("operations configure "):
            operation_arguments = shlex.split(command)[2:]
            if active_stage_id is None:
                print("Open a lifecycle stage first with 'stage open <stage_id>'.")
            elif len(operation_arguments) > 1:
                print("Usage: operations configure [operation_id]")
            else:
                run_shell_action(
                    _configure_stage_operation,
                    active_stage_id,
                    operation_arguments[0] if operation_arguments else None,
                    session,
                    dispatch,
                )
            continue
        if command in {"operations status", "operations watch"}:
            if command.endswith("status"):
                _list_operation_status(active_stage_id)
            else:
                run_shell_action(_watch_operation_status, active_stage_id, 2)
            continue
        if command == "evidence add":
            run_shell_action(_guided_evidence_action, "add", session, dispatch)
            continue
        if command == "back":
            if active_stage_id is None:
                print("Already at the global APTT Shell.")
            else:
                previous_stage = active_stage_id
                try:
                    # Persist the cleared stage when this Shell is attached to
                    # an active Engagement. Lightweight/isolated Shell sessions
                    # may have a stage prompt without a persisted workspace; in
                    # that case leaving the local stage must still work.
                    restored = workspace_context_service.restore()
                    engagement = restored.engagement
                    if (
                        engagement is not None
                        and getattr(engagement, "status", "active") == "active"
                    ):
                        workspace_context_service.select_stage(None)
                except (OSError, RuntimeError, ValueError) as exc:
                    print(f"Could not leave stage '{previous_stage}': {exc}")
                    continue
                active_stage_id = None
                print(
                    f"Left stage '{previous_stage}'. Returned to the global APTT Shell. "
                    "The selected Project/Engagement workspace is preserved."
                )
            continue
        if command == "status":
            _list_operation_status(active_stage_id)
            continue
        if command.startswith("watch"):
            watch_arguments = shlex.split(command)
            interval = 2
            if len(watch_arguments) > 2:
                print("Usage: watch [refresh_seconds]")
                continue
            if len(watch_arguments) == 2:
                try:
                    interval = int(watch_arguments[1])
                except ValueError:
                    print("Watch interval must be an integer from 1 to 30.")
                    continue
            run_shell_action(_watch_operation_status, active_stage_id, interval)
            continue
        if active_stage_id is None and command in {
            "plan", "run", "activity", "results", "guide"
        }:
            print("Open a stage first with 'stage open <stage_id>'.")
            continue
        if active_stage_id is not None and command in {
            "operations", "plan", "run", "followups", "task", "activity", "history",
            "status", "watch", "results", "findings", "guide", "settings"
        }:
            if command == "operations":
                _list_stage_operations(active_stage_id)
            elif command == "plan":
                run_shell_action(_guided_stage_plan, active_stage_id, session, dispatch)
            elif command == "followups":
                _guided_stage_followups(active_stage_id, session, dispatch)
            elif command == "run":
                selected_plan: list[str] = []
                if run_shell_action(
                    _guided_stage_plan, active_stage_id, session, dispatch,
                    plan_result=selected_plan,
                ):
                    if selected_plan:
                        run_shell_action(
                            _guided_stage_task, active_stage_id, session,
                            start_after_handoff=True, plan_id=selected_plan[0],
                        )
                    else:
                        print(
                            "The new plan could not be matched to its saved record; "
                            "Task handoff was stopped to avoid using an older plan."
                        )
            elif command == "task":
                run_shell_action(
                    _guided_task_action, "list", session, dispatch,
                    stage_id=active_stage_id,
                )
            elif command == "status":
                _list_operation_status(active_stage_id)
            elif command == "watch":
                run_shell_action(_watch_operation_status, active_stage_id, 2)
            elif command == "results":
                run_shell_action(
                    _list_stage_results, active_stage_id, session, dispatch
                )
            elif command == "findings":
                _list_stage_findings(active_stage_id)
            elif command == "guide":
                _print_stage_guide(active_stage_id)
            elif command == "settings":
                run_shell_action(_guided_workspace_settings, session, active_stage_id)
            else:
                _list_stage_activity(active_stage_id)
            continue
        if command in {"help", "?"}:
            if active_stage_id is not None:
                _print_stage_help(active_stage_id)
            else:
                help_output = StringIO()
                with redirect_stdout(help_output):
                    print(parser.format_help())
                    print("CLI SHELL BUILT-INS")
                    print("  help [command]  Show CLI or focused command help.")
                    print("  clear           Clear the terminal.")
                    print("  back            Return from a lifecycle stage to the global Shell.")
                    print(
                        "  stage open <number|stage_id> [--json]  "
                        "Open one of the 12 lifecycle stages."
                    )
                    print("  exit / quit     Close CLI Shell.")
                    print(
                        "  update          Run scripts/update.sh, refresh the installed "
                        "APTT version, then reopen CLI Shell."
                    )
                    print(
                        "  self-update     Alias for update. Built into CLI Shell; "
                        "not a one-shot aptt command."
                    )
                    print("  status          Show operation, Task and finding status.")
                    print("  watch [seconds] Poll live persisted operation status.")
                    print("  followups       Select a Planner recommendation and prepare its Task.")
                    print(
                        "  settings        Configure profile, operating mode, Scope "
                        "and Stealth Strategy."
                    )
                    print("  config          Configure local language, theme and output density.")
                    print(
                        "Inside a lifecycle stage, use 'help' for stage commands "
                        "and 'back' to return here."
                    )
                _print_help_output(help_output.getvalue())
            continue
        if command.startswith("help "):
            help_arguments = shlex.split(command)[1:]
            if help_arguments and help_arguments[0] in {"update", "self-update"}:
                _print_help_output(
                    "APTT CLI SHELL // update\n"
                    "Runs scripts/update.sh, refreshes the installation and "
                    "reopens CLI Shell.\n"
                    "Usage: update (or self-update) inside the interactive Shell, "
                    "not as 'aptt update'.\n"
                )
                continue
            if help_arguments and help_arguments[0] == "settings":
                _print_help_output(
                    "APTT CLI SHELL // settings\n"
                    "Configure the active standalone assessment or current campaign.\n"
                    "If no assessment is active, choose one of the 12 stages and APTT prepares "
                    "its standalone workspace automatically.\n"
                    "Set assessment profile, operating mode, impact ceiling, Scope inclusions/"
                    "exclusions, ports/protocols, action categories, expiry and full Stealth "
                    "Strategy parameters.\n"
                    "Changes are persisted in the shared PostgreSQL workspace and visible to "
                    "CLI Shell, TUI and regular CLI.\n"
                    "Usage: settings; no campaign wizard or UUID is required.\n"
                )
                continue
            if help_arguments and help_arguments[0] == "config":
                _print_help_output(
                    "APTT CLI SHELL // config\n"
                    "Configure local interactive-workspace preferences: language, "
                    "color theme and result density.\n"
                    "These values are stored on this workstation and do not change "
                    "an Engagement profile, Scope or Stealth Strategy.\n"
                    "Usage: config\n"
                )
                continue

            if help_arguments and help_arguments[0] == "followups":
                _print_help_output(
                    "APTT CLI SHELL // followups\n"
                    "Select a recommendation from the latest successful Planner "
                    "snapshot, collect any missing inputs, save a fresh plan and "
                    "continue through the normal Task/Scope lifecycle.\n"
                    "Usage: followups (global) or followups (inside a stage).\n"
                    "No Task is created or executed automatically.\n"
                )
                continue
            if help_arguments[:2] in (
                ["poc", "generate-exploit"],
                ["poc", "generate-exploit-from-finding"],
            ):
                _print_help_output(
                    "APTT CLI SHELL // poc generate-exploit\\n"
                    "Select a Finding by its displayed number and create an editable "
                    "exploit PoC revision.\\n"
                    "Usage: poc generate-exploit\\n"
                )
                continue
            if help_arguments[:2] == ["poc", "generate-templates"]:
                _print_help_output(
                    "APTT CLI SHELL // poc generate-templates\n"
                    "Select a Finding by its displayed number in the active Engagement, "
                    "then generate one editable PoC revision for every declared CWE and CVE.\n"
                    "Usage: poc generate-templates\n"
                )
                continue
            if active_stage_id is not None and len(help_arguments) >= 2:
                stage_topic = " ".join(help_arguments[:2])
                if stage_topic in {
                    "poc generate-templates",
                    "poc generate-templates-from-finding",
                    "poc generate-diagnostic",
                }:
                    _print_stage_help(active_stage_id, stage_topic)
                    continue
            if help_arguments and help_arguments[0] == "task":
                _print_task_help(help_arguments[1] if len(help_arguments) > 1 else None)
                continue
            if help_arguments and help_arguments[0] in {"status", "watch"}:
                _print_help_output(
                    "APTT CLI SHELL // operation monitoring\n"
                    "status\n"
                    "  Show registered operations, saved plans, Task lifecycle states, "
                    "Worker heartbeats, artifacts and normalized findings.\n"
                    "watch [seconds]\n"
                    "  Poll the same persisted state until Ctrl+C. Default interval: "
                    "2 seconds; allowed interval: 1–30 seconds.\n"
                    "Findings appear as soon as the Worker persists normalized results; "
                    "scanner subprocess output is currently retained as Task Artifacts "
                    "after the adapter finishes.\n"
                )
                continue
            if len(help_arguments) >= 2 and help_arguments[:2] in (
                ["operations", "status"], ["operations", "watch"]
            ):
                _print_help_output(
                    "APTT CLI SHELL // operations "
                    + help_arguments[1]
                    + "\n"
                    + (
                        "Show every registered Core operation and its latest Task state.\n"
                        if help_arguments[1] == "status"
                        else "Poll operation and finding state until Ctrl+C.\n"
                    )
                )
                continue
            if active_stage_id is not None and help_arguments[0] in {
                "operations", "plan", "run", "task", "activity", "history",
                "status", "watch", "followups", "settings", "back", "help"
            }:
                _print_stage_help(active_stage_id, help_arguments[0])
                continue
            help_output = StringIO()
            try:
                with redirect_stdout(help_output):
                    parser.parse_args([*help_arguments, "--help"])
            except SystemExit as exc:
                if exc.code not in (None, 0):
                    print(
                        f"\033[38;5;196mHelp lookup failed: {exc.code}\033[0m",
                        file=sys.stderr,
                    )
            if help_output.getvalue():
                _print_help_output(help_output.getvalue())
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
                print_formatted_text(
                    ANSI(f"\033[38;5;196mUnknown command: {arguments[0]}\033[0m"),
                    style=_STYLE,
                    file=sys.stderr,
                )
                continue
            dispatch(_with_active_engagement_id(parser, arguments))
        except SystemExit as exc:
            if exc.code not in (None, 0):
                print(f"\033[38;5;196mCommand exited with status {exc.code}\033[0m")
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled; returning to APTT Shell.")
        except (OSError, ValueError) as exc:
            print(f"\033[38;5;196m{exc}\033[0m", file=sys.stderr)
