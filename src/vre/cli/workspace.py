"""Interactive, context-first terminal workspace for APTT."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

Input = Callable[[str], str]
Output = Callable[[str], None]


def _prompt_nonempty(prompt: str, *, input_fn: Input, output_fn: Output) -> str:
    while True:
        value = input_fn(prompt).strip()
        if value:
            return value
        output_fn("This value cannot be empty.")


def _choose_value(
    prompt: str,
    values: tuple[str, ...],
    *,
    input_fn: Input,
    output_fn: Output,
) -> str:
    output_fn(prompt)
    for index, value in enumerate(values, start=1):
        output_fn(f"  {index}. {value.replace('_', ' ').title()}")
    while True:
        answer = input_fn("Select: ").strip()
        if answer.isdigit() and 1 <= int(answer) <= len(values):
            return values[int(answer) - 1]
        output_fn(f"Enter a number from 1 to {len(values)}.")


def run_interactive_workspace(
    *,
    input_fn: Input | None = None,
    output_fn: Output | None = None,
) -> None:
    """Run the portable operator workspace backed by shared APTT services."""
    import asyncio
    import getpass
    import hashlib
    import os
    import socket
    import threading
    from datetime import UTC, datetime, timedelta

    from vre.application.context import WorkspaceContext, WorkspaceContextService
    from vre.core.access_context import AccessContextRecord
    from vre.core.operating import LifecycleEntryPoint, StealthStrategy
    from vre.core.scope import ScopeAction, ScopePolicy, ScopeRequest, ScopeRule
    from vre.input import kubernetes, kubernetes_analysis
    from vre.storage import (
        add_asset_observation,
        add_asset_relationship,
        create_access_context,
        create_engagement,
        create_project,
        get_asset,
        get_engagement,
        get_engagement_findings,
        get_engagement_recommendations,
        get_engagement_timeline,
        get_kubernetes_assessment_analysis,
        get_project,
        get_report,
        get_scope_policy,
        import_docker_image_inventory,
        import_docker_inventory,
        import_kubernetes_inventory,
        list_access_context_events,
        list_access_contexts,
        list_asset_observations,
        list_asset_relationships,
        list_assets,
        list_engagement_stealth_strategy_events,
        list_engagements,
        list_finding_events,
        list_kubernetes_assessment_analyses,
        list_projects,
        list_reports,
        list_scope_decisions,
        list_scope_policy_history,
        record_scope_decision,
        save_kubernetes_assessment_analysis,
        save_scope_policy,
        set_engagement_status,
        set_project_status,
        transition_access_context,
        update_engagement_stealth_strategy,
        update_finding_status,
        update_recommendation_status,
    )
    from vre.tools.registry import create_default_tool_registry

    read = input_fn or input
    write = output_fn or print
    active_project: Any | None = None
    active_engagement: Any | None = None
    context_service = WorkspaceContextService()
    registry = create_default_tool_registry()

    def persist_context() -> bool:
        try:
            context_service.save(
                WorkspaceContext(
                    project_id=active_project.project_id if active_project else None,
                    engagement_id=(
                        active_engagement.engagement_id if active_engagement else None
                    ),
                )
            )
        except OSError as exc:
            write(
                "The operation succeeded, but the active workspace context could not "
                f"be saved ({exc}). Check the configured APTT context directory "
                "permissions; the selection remains active for this session."
            )
            return False
        return True

    try:
        restored = context_service.restore()
        active_project = restored.project
        active_engagement = restored.engagement
        if restored.notice:
            write(restored.notice)
    except (OSError, ValueError) as exc:
        write(f"Workspace context could not be restored: {exc}")
        if isinstance(exc, ValueError):
            try:
                context_service.clear()
            except OSError as clear_error:
                write(f"Could not clear the invalid workspace context: {clear_error}")

    def show_context() -> None:
        project_name = getattr(active_project, "name", None) or "Not selected"
        engagement_name = getattr(active_engagement, "name", None) or "Not selected"
        write(f"Project: {project_name}  |  Engagement: {engagement_name}")

    def switch_context() -> None:
        nonlocal active_project, active_engagement
        projects = list_projects()
        if not projects:
            write("No Projects are available. Create a Project first.")
            return
        query = read("Search Projects by name or description (Enter for all): ").strip().casefold()
        matches = [
            project for project in projects
            if not query
            or query in project.name.casefold()
            or query in (project.description or "").casefold()
        ]
        if not matches:
            write("No Projects match that search.")
            return
        write("\nSELECT PROJECT")
        for index, project in enumerate(matches, start=1):
            write(f"  {index}. {project.name} [{project.status}]")
        write("  0. Cancel")
        selected = read("Project: ").strip()
        if not selected.isdigit() or not 1 <= int(selected) <= len(matches):
            write("Context switch cancelled.")
            return
        project = matches[int(selected) - 1]
        engagements = list_engagements(project.project_id)
        engagement = None
        if engagements:
            engagement_query = read(
                "Search Engagements by name, objective or status (Enter for all): "
            ).strip().casefold()
            engagement_matches = [
                item for item in engagements
                if not engagement_query
                or engagement_query in item.name.casefold()
                or engagement_query in (item.objective or "").casefold()
                or engagement_query in item.status.casefold()
            ]
            if engagement_matches:
                write(f"\nSELECT ENGAGEMENT — {project.name}")
                for index, item in enumerate(engagement_matches, start=1):
                    write(f"  {index}. {item.name} [{item.status}]")
                write("  0. Project only")
                write("  B. Back / cancel")
                choice = read("Engagement: ").strip().casefold()
                if choice == "b":
                    write("Context switch cancelled.")
                    return
                if choice != "0":
                    if not choice.isdigit() or not 1 <= int(choice) <= len(engagement_matches):
                        write("Context switch cancelled.")
                        return
                    engagement = engagement_matches[int(choice) - 1]
            else:
                write("No Engagements match that search; selecting the Project only.")
        try:
            selected_context = context_service.select(
                project.project_id,
                engagement.engagement_id if engagement else None,
            )
        except (OSError, ValueError) as exc:
            write(f"Could not switch context: {exc}")
            return
        active_project = selected_context.project
        active_engagement = selected_context.engagement
        write(
            f"Active context updated: {active_project.name}"
            + (f" / {active_engagement.name}" if active_engagement else "")
        )

    def prompt_stealth_extensions() -> dict[str, Any]:
        """Collect the visibility and recovery controls shared by create/edit flows."""
        def values(prompt: str) -> list[str]:
            raw = read(prompt).strip()
            return [item.strip() for item in raw.split(",") if item.strip()]

        informed = _choose_value(
            "Are defenders informed?",
            ("unknown", "yes", "no"),
            input_fn=read, output_fn=write,
        )
        return {
            "scheduling_windows": values(
                "Approved scheduling windows (comma-separated, optional): "
            ),
            "defenders_informed": (
                None if informed == "unknown" else informed == "yes"
            ),
            "expected_telemetry": values(
                "Expected telemetry (comma-separated, optional): "
            ),
            "detection_objectives": values(
                "Detection objectives (comma-separated, optional): "
            ),
            "stop_conditions": values(
                "Stop conditions (comma-separated, optional): "
            ),
            "recovery_plan": read("Recovery plan (optional): ").strip(),
        }

    def manage_projects() -> None:
        nonlocal active_project, active_engagement
        while True:
            write("\nPROJECTS")
            projects = list_projects()
            for index, project in enumerate(projects, start=1):
                write(f"  {index}. {project.name} [{project.status}]")
            write("  N. New project")
            write("  D. Project details")
            write("  A. Archive a project")
            write("  0. Back")
            choice = read("Action: ").strip().casefold()
            if choice == "0":
                return
            if choice == "d":
                selected = read("Project number for details: ").strip()
                if selected.isdigit() and 1 <= int(selected) <= len(projects):
                    project = get_project(projects[int(selected) - 1].project_id)
                    if project is not None:
                        write(f"\n{project.name}")
                        write(f"Status: {project.status}")
                        write(f"Description: {project.description or 'Not provided'}")
                        read("Press Enter to return: ")
                else:
                    write("Choose a listed project number.")
                continue
            if choice == "a":
                selected = read("Project number to archive: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(projects):
                    write("Choose a listed project number.")
                    continue
                project = projects[int(selected) - 1]
                if project.status == "archived":
                    write("This Project is already archived.")
                    continue
                confirmation = read(f"Type ARCHIVE to archive '{project.name}': ").strip()
                if confirmation == "ARCHIVE":
                    try:
                        set_project_status(project.project_id, "archived")
                    except ValueError as exc:
                        write(f"Could not archive Project: {exc}")
                    else:
                        if active_project and active_project.project_id == project.project_id:
                            active_project = None
                            active_engagement = None
                            context_service.clear()
                        write(f"Archived Project: {project.name}")
                else:
                    write("Archive cancelled.")
                continue
            if choice == "n":
                name = _prompt_nonempty("Project name: ", input_fn=read, output_fn=write)
                description = read("Project description (optional): ").strip()
                active_project = create_project(name, description or None)
                active_engagement = None
                persist_context()
                write(f"Created project: {active_project.name}")
                continue
            if choice.isdigit() and 1 <= int(choice) <= len(projects):
                active_project = projects[int(choice) - 1]
                active_engagement = None
                persist_context()
                write(f"Active project: {active_project.name}")
                return
            write("Choose a listed project, N, or 0.")

    def manage_engagements() -> None:
        nonlocal active_project, active_engagement
        if active_project is None:
            projects = list_projects()
            if not projects:
                write("Create a Project before creating an Engagement.")
                return
            write("\nSELECT PROJECT")
            for index, project in enumerate(projects, start=1):
                write(f"  {index}. {project.name} [{project.status}]")
            write("  0. Back")
            choice = read("Project: ").strip()
            if not choice.isdigit() or not 1 <= int(choice) <= len(projects):
                return
            active_project = projects[int(choice) - 1]
            active_engagement = None
            persist_context()
        while True:
            engagements = list_engagements(active_project.project_id)
            write(f"\nENGAGEMENTS — {active_project.name}")
            for index, engagement in enumerate(engagements, start=1):
                write(
                    f"  {index}. {engagement.name} "
                    f"[{engagement.status}; {engagement.operating_mode}]"
                )
            write("  N. New engagement")
            write("  D. Engagement details")
            write("  S. Change engagement status")
            write("  T. Edit Stealth Strategy")
            write("  H. Stealth Strategy history")
            write("  0. Back")
            choice = read("Action: ").strip().casefold()
            if choice == "0":
                return
            if choice == "d":
                selected = read("Engagement number for details: ").strip()
                if selected.isdigit() and 1 <= int(selected) <= len(engagements):
                    engagement = get_engagement(engagements[int(selected) - 1].engagement_id)
                    if engagement is not None:
                        write(f"\n{engagement.name}")
                        write(f"Status: {engagement.status}")
                        write(f"Assessment profile: {engagement.assessment_profile}")
                        write(f"Operating mode: {engagement.operating_mode}")
                        write(f"Scope mode: {engagement.scope_mode}")
                        write(f"Execution impact: {engagement.execution_impact_profile}")
                        write(f"Lifecycle entry point: {engagement.lifecycle_entry_point}")
                        read("Press Enter to return: ")
                else:
                    write("Choose a listed Engagement number.")
                continue
            if choice == "s":
                selected = read("Engagement number to update: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(engagements):
                    write("Choose a listed Engagement number.")
                    continue
                engagement = engagements[int(selected) - 1]
                status = _choose_value(
                    "New Engagement status:",
                    ("active", "closed", "archived"),
                    input_fn=read,
                    output_fn=write,
                )
                if status != engagement.status:
                    confirmation = read(
                        f"Type {status.upper()} to confirm status change for "
                        f"'{engagement.name}': "
                    ).strip()
                    if confirmation != status.upper():
                        write("Status change cancelled.")
                        continue
                    try:
                        set_engagement_status(engagement.engagement_id, status)
                    except ValueError as exc:
                        write(f"Could not update Engagement status: {exc}")
                        continue
                    if (
                        active_engagement
                        and active_engagement.engagement_id == engagement.engagement_id
                        and status != "active"
                    ):
                        active_engagement = None
                        persist_context()
                    write(f"Engagement status set to {status}.")
                continue
            if choice == "h":
                selected = read("Engagement number for strategy history: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(engagements):
                    write("Choose a listed Engagement number.")
                    continue
                engagement = engagements[int(selected) - 1]
                events = list_engagement_stealth_strategy_events(engagement.engagement_id)
                if not events:
                    write("No Stealth Strategy changes have been recorded.")
                for event in events:
                    write(
                        f"Version {event.version} · {event.actor} · {event.created_at}"
                    )
                    write(f"Reason: {event.change_reason}")
                    write(
                        f"Strategy: {event.strategy.profile} / "
                        f"{event.strategy.execution_mode}; "
                        f"{event.strategy.request_rate_per_second} req/s; "
                        f"concurrency {event.strategy.max_concurrency}"
                    )
                read("Press Enter to return: ")
                continue
            if choice == "t":
                selected = read("Engagement number to edit: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(engagements):
                    write("Choose a listed Engagement number.")
                    continue
                engagement = get_engagement(engagements[int(selected) - 1].engagement_id)
                if engagement is None:
                    write("Engagement could not be loaded.")
                    continue
                current = StealthStrategy.model_validate(engagement.stealth_strategy)
                write(
                    f"Current Stealth Strategy version: "
                    f"{engagement.stealth_strategy_version}"
                )
                profile = _choose_value(
                    "Visibility profile:",
                    ("standard", "low_observability", "controlled_detection_validation"),
                    input_fn=read, output_fn=write,
                )
                execution = _choose_value(
                    "Execution approach:",
                    ("controlled_validation", "simulation", "analysis"),
                    input_fn=read, output_fn=write,
                )
                rate = _choose_value(
                    "Request rate per second:", ("1", "3", "5", "10", "25"),
                    input_fn=read, output_fn=write,
                )
                concurrency = _choose_value(
                    "Maximum concurrency:", ("1", "2", "4", "8"),
                    input_fn=read, output_fn=write,
                )
                depth = _choose_value(
                    "Collection depth:", ("minimal", "standard", "comprehensive"),
                    input_fn=read, output_fn=write,
                )
                retries = _choose_value(
                    "Retry budget:", ("0", "1", "2", "3", "4", "5"),
                    input_fn=read, output_fn=write,
                )
                pause = _choose_value(
                    "Pause between lifecycle phases:", ("no", "yes"),
                    input_fn=read, output_fn=write,
                ) == "yes"
                extensions = prompt_stealth_extensions()
                updated_strategy = StealthStrategy.model_validate(
                    current.model_dump() | {
                        "profile": profile,
                        "execution_mode": execution,
                        "request_rate_per_second": int(rate),
                        "max_concurrency": int(concurrency),
                        "collection_depth": depth,
                        "retry_budget": int(retries),
                        "operator_pause_between_phases": pause,
                        **extensions,
                    }
                )
                actor = _prompt_nonempty("Change author/operator: ", input_fn=read, output_fn=write)
                reason = _prompt_nonempty(
                    "Reason for this strategy change: ", input_fn=read, output_fn=write
                )
                confirmation = read(
                    f"Save Stealth Strategy version "
                    f"{engagement.stealth_strategy_version + 1}? Type SAVE: "
                ).strip()
                if confirmation != "SAVE":
                    write("Strategy update cancelled.")
                    continue
                try:
                    updated = update_engagement_stealth_strategy(
                        engagement.engagement_id,
                        updated_strategy,
                        expected_version=engagement.stealth_strategy_version,
                        actor=actor,
                        change_reason=reason,
                    )
                except ValueError as exc:
                    write(f"Could not update Stealth Strategy: {exc}")
                    continue
                if (
                    active_engagement
                    and active_engagement.engagement_id == updated.engagement_id
                ):
                    active_engagement = updated
                    persist_context()
                write(
                    f"Stealth Strategy updated to version "
                    f"{updated.stealth_strategy_version}."
                )
                continue
            if choice == "n":
                name = _prompt_nonempty("Engagement name: ", input_fn=read, output_fn=write)
                objective = read("Assessment objective (optional): ").strip()
                profile = _choose_value(
                    "Assessment profile:",
                    ("black_box", "gray_box", "white_box", "hybrid"),
                    input_fn=read,
                    output_fn=write,
                )
                operating_mode = _choose_value(
                    "Operating mode:",
                    ("manual", "assisted", "automated"),
                    input_fn=read,
                    output_fn=write,
                )
                scope_mode = _choose_value(
                    "Scope mode:",
                    ("scoped", "unscoped"),
                    input_fn=read,
                    output_fn=write,
                )
                impact = _choose_value(
                    "Execution-impact profile:",
                    ("passive", "low_impact", "active", "intrusive"),
                    input_fn=read,
                    output_fn=write,
                )
                lifecycle_entry = _choose_value(
                    "Campaign lifecycle starting phase (any phase is valid):",
                    tuple(item.value for item in LifecycleEntryPoint),
                    input_fn=read,
                    output_fn=write,
                )
                stealth_profile = _choose_value(
                    "Stealth visibility profile:",
                    ("standard", "low_observability", "controlled_detection_validation"),
                    input_fn=read,
                    output_fn=write,
                )
                stealth_execution = _choose_value(
                    "Stealth execution approach:",
                    ("controlled_validation", "simulation", "analysis"),
                    input_fn=read,
                    output_fn=write,
                )
                rate = _choose_value(
                    "Request rate per second:", ("1", "3", "5", "10", "25"),
                    input_fn=read, output_fn=write,
                )
                concurrency = _choose_value(
                    "Maximum concurrency:", ("1", "2", "4", "8"),
                    input_fn=read, output_fn=write,
                )
                depth = _choose_value(
                    "Collection depth:", ("minimal", "standard", "comprehensive"),
                    input_fn=read, output_fn=write,
                )
                retries = _choose_value(
                    "Retry budget:", ("0", "1", "2", "3", "4", "5"),
                    input_fn=read, output_fn=write,
                )
                pause = _choose_value(
                    "Pause between lifecycle phases:", ("no", "yes"),
                    input_fn=read, output_fn=write,
                ) == "yes"
                strategy = StealthStrategy(
                    profile=stealth_profile,
                    execution_mode=stealth_execution,
                    request_rate_per_second=int(rate),
                    max_concurrency=int(concurrency),
                    collection_depth=depth,
                    retry_budget=int(retries),
                    operator_pause_between_phases=pause,
                    **prompt_stealth_extensions(),
                )
                import json
                from pathlib import Path

                scope_raw = read(
                    "Initial declared Scope JSON (optional; paste JSON or use @file): "
                ).strip()
                initial_scope = None
                if scope_raw:
                    if scope_raw.startswith("@"):
                        scope_raw = Path(scope_raw[1:]).expanduser().read_text(encoding="utf-8")
                    parsed_scope = json.loads(scope_raw)
                    if not isinstance(parsed_scope, dict) or any(
                        not isinstance(key, str)
                        or not key
                        or not isinstance(values, list)
                        or any(not isinstance(value, str) for value in values)
                        for key, values in parsed_scope.items()
                    ):
                        raise ValueError(
                            "Initial Scope must be a JSON object with string keys and string-list "
                            "values."
                        )
                    initial_scope = parsed_scope
                active_engagement = create_engagement(
                    active_project.project_id,
                    name,
                    objective=objective,
                    scope=initial_scope,
                    assessment_profile=profile,
                    operating_mode=operating_mode,
                    scope_mode=scope_mode,
                    execution_impact_profile=impact,
                    lifecycle_entry_point=lifecycle_entry,
                    stealth_strategy=strategy,
                )
                persist_context()
                write(f"Created engagement: {active_engagement.name}")
                continue
            if choice.isdigit() and 1 <= int(choice) <= len(engagements):
                active_engagement = engagements[int(choice) - 1]
                persist_context()
                write(f"Active engagement: {active_engagement.name}")
                return
            write("Choose a listed engagement, N, or 0.")

    def manage_scope() -> None:
        if active_engagement is None:
            write("Select an active Engagement before managing Scope.")
            return
        from vre.storage import list_tasks

        while True:
            write("\nSCOPE")
            policy = get_scope_policy(active_engagement.engagement_id)
            mode = active_engagement.scope_mode
            write(f"Engagement mode: {mode}")
            write(
                f"Current policy: v{policy.version}" if policy
                else "Current policy: not configured"
            )
            write("  1. Show current policy")
            write("  2. Create next policy version")
            write("  3. Policy history")
            write("  4. Evaluate target/action")
            write("  5. Decision history")
            write("  0. Back")
            choice = read("Scope action: ").strip()
            if choice == "0":
                return
            try:
                if choice == "1":
                    if policy is None:
                        write("No policy is configured. Scoped decisions fail closed.")
                    else:
                        write(policy.model_dump_json(indent=2))
                elif choice == "2":
                    if mode != "scoped":
                        write(
                            "Note: this Engagement is unscoped; the saved policy will not "
                            "act as an allowlist while unscoped mode remains selected."
                        )
                    policy_mode = _choose_value(
                        "Policy target mode:",
                        ("explicit", "unrestricted_targets"),
                        input_fn=read, output_fn=write,
                    )

                    def prompt_scope_rule(label: str) -> ScopeRule:
                        write(label)
                        rule_kind = _choose_value(
                            "Rule type:", ("ip", "cidr", "hostname", "domain"),
                            input_fn=read, output_fn=write,
                        )
                        rule_value = _prompt_nonempty(
                            "Rule target: ", input_fn=read, output_fn=write
                        )
                        ports_raw = read(
                            "Ports (comma-separated, optional): "
                        ).strip()
                        protocols_raw = read(
                            "Protocols (tcp, udp, sctp, icmp, http, https; optional): "
                        ).strip()
                        ports = tuple(
                            int(item.strip())
                            for item in ports_raw.split(",")
                            if item.strip()
                        )
                        protocols = tuple(
                            item.strip().lower()
                            for item in protocols_raw.split(",")
                            if item.strip()
                        )
                        return ScopeRule(
                            kind=rule_kind,
                            value=rule_value,
                            ports=ports,
                            protocols=protocols,
                        )

                    inclusions: list[ScopeRule] = []
                    if policy_mode == "explicit":
                        inclusions.append(prompt_scope_rule("INCLUSION RULE 1"))
                        while len(inclusions) < 100 and _choose_value(
                            "Add another inclusion rule?", ("no", "yes"),
                            input_fn=read, output_fn=write,
                        ) == "yes":
                            inclusions.append(
                                prompt_scope_rule(f"INCLUSION RULE {len(inclusions) + 1}")
                            )
                    exclusions: list[ScopeRule] = []
                    while len(exclusions) < 100 and _choose_value(
                        "Add an exclusion rule?", ("no", "yes"),
                        input_fn=read, output_fn=write,
                    ) == "yes":
                        exclusions.append(
                            prompt_scope_rule(f"EXCLUSION RULE {len(exclusions) + 1}")
                        )
                    available_actions = tuple(item.value for item in ScopeAction)
                    permitted_actions = [
                        _choose_value(
                            "First permitted action category:",
                            available_actions,
                            input_fn=read, output_fn=write,
                        )
                    ]
                    while len(permitted_actions) < len(available_actions):
                        if _choose_value(
                            "Add another permitted action?", ("no", "yes"),
                            input_fn=read, output_fn=write,
                        ) != "yes":
                            break
                        remaining_actions = tuple(
                            item for item in available_actions if item not in permitted_actions
                        )
                        permitted_actions.append(
                            _choose_value(
                                "Additional permitted action:",
                                remaining_actions,
                                input_fn=read, output_fn=write,
                            )
                        )
                    now = datetime.now(UTC)
                    valid_from_raw = read(
                        "Policy valid from (timezone-aware ISO-8601, Enter for now): "
                    ).strip()
                    valid_until_raw = read(
                        "Policy valid until (timezone-aware ISO-8601, Enter for 30 days): "
                    ).strip()
                    valid_from = (
                        datetime.fromisoformat(valid_from_raw.replace("Z", "+00:00"))
                        if valid_from_raw else now
                    )
                    valid_until = (
                        datetime.fromisoformat(valid_until_raw.replace("Z", "+00:00"))
                        if valid_until_raw else now + timedelta(days=30)
                    )
                    if any(
                        item.tzinfo is None or item.utcoffset() is None
                        for item in (valid_from, valid_until)
                    ):
                        raise ValueError("Scope policy timestamps must include a timezone.")
                    actor = _prompt_nonempty(
                        "Policy author/operator: ", input_fn=read, output_fn=write
                    )
                    reason = _prompt_nonempty(
                        "Reason for this Scope policy: ", input_fn=read, output_fn=write
                    )
                    confirmation = read(
                        "Type SAVE to append this policy version: "
                    ).strip()
                    if confirmation != "SAVE":
                        write("Scope policy change cancelled.")
                        continue
                    history = list_scope_policy_history(active_engagement.engagement_id)
                    next_policy = ScopePolicy(
                        engagement_id=active_engagement.engagement_id,
                        version=history[-1]["version"] + 1 if history else 1,
                        mode=policy_mode,
                        inclusions=tuple(inclusions),
                        exclusions=tuple(exclusions),
                        permitted_actions=tuple(ScopeAction(item) for item in permitted_actions),
                        valid_from=valid_from,
                        valid_until=valid_until,
                        unrestricted_reason=(
                            reason if policy_mode == "unrestricted_targets" else None
                        ),
                    )
                    saved = save_scope_policy(
                        next_policy, created_by=actor, change_reason=reason
                    )
                    write(
                        f"Saved Scope policy version {saved.version}: "
                        f"{len(saved.inclusions)} inclusions, {len(saved.exclusions)} exclusions, "
                        f"{len(saved.permitted_actions)} permitted actions."
                    )
                elif choice == "3":
                    history = list_scope_policy_history(active_engagement.engagement_id)
                    if not history:
                        write("No Scope policy versions have been saved.")
                    for item in history:
                        write(
                            f"v{item['version']} · {item['created_by']} · "
                            f"{item['created_at']} · {item['change_reason']}"
                        )
                        write(item["policy"].model_dump_json(indent=2))
                elif choice == "4":
                    target = _prompt_nonempty(
                        "Target to evaluate (IP, hostname or URL): ",
                        input_fn=read, output_fn=write,
                    )
                    action = _choose_value(
                        "Requested action:",
                        tuple(item.value for item in ScopeAction),
                        input_fn=read, output_fn=write,
                    )
                    raw_port = read("Port (1–65535, optional): ").strip()
                    if raw_port and (
                        not raw_port.isdigit() or not 1 <= int(raw_port) <= 65535
                    ):
                        write("Port must be a whole number from 1 to 65535.")
                        continue
                    protocol_value = _choose_value(
                        "Protocol:",
                        ("none", "tcp", "udp", "sctp", "icmp", "http", "https"),
                        input_fn=read, output_fn=write,
                    )
                    third_party_value = _choose_value(
                        "Is this target a third party?",
                        ("unknown", "no", "yes"),
                        input_fn=read, output_fn=write,
                    )
                    task_id = None
                    available_tasks = list_tasks(active_engagement.engagement_id)
                    if available_tasks:
                        write("Associate this decision with a Task (optional):")
                        write("  0. No Task")
                        for index, item in enumerate(available_tasks, start=1):
                            write(
                                f"  {index}. {item.task_type} — {item.target} "
                                f"[{item.status.value}]"
                            )
                        task_choice = read("Task number: ").strip()
                        if task_choice.isdigit() and 1 <= int(task_choice) <= len(available_tasks):
                            task_id = available_tasks[int(task_choice) - 1].task_id
                        elif task_choice not in {"", "0"}:
                            write("Choose a listed Task number or 0.")
                            continue
                    actor = _prompt_nonempty(
                        "Decision author/operator: ", input_fn=read, output_fn=write
                    )
                    request = ScopeRequest(
                        engagement_id=active_engagement.engagement_id,
                        target=target,
                        action=ScopeAction(action),
                        port=int(raw_port) if raw_port else None,
                        protocol=None if protocol_value == "none" else protocol_value,
                        third_party=(
                            None if third_party_value == "unknown"
                            else third_party_value == "yes"
                        ),
                    )
                    decision = record_scope_decision(
                        request, created_by=actor, task_id=task_id
                    )
                    write(
                        f"{'ALLOWED' if decision.allowed else 'DENIED'}: "
                        f"{decision.reason}"
                    )
                    write(f"Decision ID: {decision.decision_id}")
                elif choice == "5":
                    filter_mode = _choose_value(
                        "Decision history filter:",
                        ("all_tasks", "specific_task"),
                        input_fn=read, output_fn=write,
                    )
                    task_id = None
                    if filter_mode == "specific_task":
                        available_tasks = list_tasks(active_engagement.engagement_id)
                        if not available_tasks:
                            write("No Tasks are available for filtering.")
                            continue
                        for index, item in enumerate(available_tasks, start=1):
                            write(
                                f"  {index}. {item.task_type} — {item.target} "
                                f"[{item.status.value}]"
                            )
                        selected = read("Task number: ").strip()
                        if not selected.isdigit() or not 1 <= int(selected) <= len(available_tasks):
                            write("Choose a listed Task number.")
                            continue
                        task_id = available_tasks[int(selected) - 1].task_id
                    raw_limit = read("Maximum decisions to show (1–500, default 100): ").strip()
                    if raw_limit and (
                        not raw_limit.isdigit() or not 1 <= int(raw_limit) <= 500
                    ):
                        write("Enter a whole number from 1 to 500.")
                        continue
                    decisions = list_scope_decisions(
                        active_engagement.engagement_id,
                        task_id=task_id,
                        limit=int(raw_limit) if raw_limit else 100,
                    )
                    if not decisions:
                        write("No Scope decisions match this filter.")
                    for item in decisions:
                        decision = item["decision"]
                        request = item["request"]
                        third_party_label = (
                            request.third_party
                            if request.third_party is not None else "unknown"
                        )
                        write(
                            f"{'ALLOW' if decision.allowed else 'DENY'} · "
                            f"{decision.target} · {decision.action.value} · "
                            f"port={request.port or 'any'} · "
                            f"protocol={request.protocol or 'any'} · "
                            f"third-party={third_party_label} · "
                            f"task={item['task_id'] or 'none'} · "
                            f"{item['created_by']} · {decision.reason}"
                        )
                else:
                    write("Choose one of the displayed actions.")
            except (ValueError, TypeError) as exc:
                write(f"Scope operation failed: {exc}")

    def manage_assets() -> None:
        if active_engagement is None:
            write("Select an active Engagement before managing assets.")
            return
        asset_types = (
            "ip_address", "hostname", "domain", "network", "url",
            "application", "cloud_resource", "device", "host",
            "software_component", "network_service", "container_instance",
            "container_image", "oci_image",
            "sbom_document", "k8s_cluster", "k8s_node", "k8s_namespace",
            "k8s_workload", "k8s_pod", "k8s_service",
        )

        def read_inventory(label: str, limit: int) -> tuple[str, str]:
            from pathlib import Path

            write(f"{label}: choose a source")
            source_mode = _choose_value(
                "Input source:", ("file", "paste"),
                input_fn=read, output_fn=write,
            )
            if source_mode == "file":
                source_path = _prompt_nonempty(
                    "JSON file path: ", input_fn=read, output_fn=write
                )
                path = Path(source_path).expanduser()
                if path.stat().st_size > limit:
                    raise ValueError(f"Input file exceeds the {limit:,}-byte limit.")
                with path.open("r", encoding="utf-8", newline="") as source_stream:
                    raw = source_stream.read(limit + 1)
                if len(raw.encode("utf-8")) > limit:
                    raise ValueError(f"Input file exceeds the {limit:,}-byte limit.")
                return raw, source_path
            write("Paste JSON. Enter .end on a separate line when finished.")
            lines: list[str] = []
            size = 0
            while True:
                line = read("")
                if line.strip() == ".end":
                    break
                size += len(line.encode("utf-8")) + 1
                if size > limit:
                    raise ValueError(f"Pasted input exceeds the {limit:,}-byte limit.")
                lines.append(line)
            return "\n".join(lines), "interactive paste"

        def review_dns_httpx_consistency() -> None:
            """Compare DNS and HTTP endpoint observations without asserting compromise."""
            from urllib.parse import urlsplit

            assets = list_assets(active_engagement.engagement_id)
            dns_by_domain: dict[str, list[dict[str, Any]]] = {}
            http_by_domain: dict[str, list[dict[str, Any]]] = {}
            for item in assets:
                asset = item["asset"]
                observations = list_asset_observations(
                    asset.asset_id, active_engagement.engagement_id
                )
                if asset.asset_type == "domain":
                    for observation in observations:
                        if observation.source != "dnsx":
                            continue
                        records = observation.details.get("record_types", {})
                        if not isinstance(records, dict):
                            continue
                        addresses = {
                            str(value)
                            for record_type in ("A", "AAAA")
                            for value in records.get(record_type, [])
                            if isinstance(value, str)
                        }
                        if addresses:
                            dns_by_domain.setdefault(asset.canonical_value, []).append({
                                "addresses": addresses,
                                "observed_at": observation.observed_at,
                                "source_ref": observation.source_ref,
                            })
                elif asset.asset_type == "url":
                    parsed = urlsplit(asset.canonical_value)
                    hostname = (parsed.hostname or "").rstrip(".").lower()
                    if not hostname:
                        continue
                    for observation in observations:
                        if observation.source != "httpx":
                            continue
                        address = observation.details.get("host_ip")
                        if isinstance(address, str) and address:
                            http_by_domain.setdefault(hostname, []).append({
                                "address": address,
                                "observed_at": observation.observed_at,
                                "source_ref": observation.source_ref,
                            })

            common = sorted(set(dns_by_domain) & set(http_by_domain))
            if not common:
                write("No matching domain has both DNSx A/AAAA and HTTPX endpoint evidence.")
                return
            write("DNSx ↔ HTTPX RESOLUTION REVIEW")
            write("Comparison window: 24 hours. Older or mismatched timestamps are inconclusive.")
            for domain in common:
                dns_items = sorted(
                    dns_by_domain[domain], key=lambda value: value["observed_at"], reverse=True
                )
                http_items = sorted(
                    http_by_domain[domain], key=lambda value: value["observed_at"], reverse=True
                )
                dns_latest = dns_items[0]
                http_latest = http_items[0]
                dns_addresses = dns_latest["addresses"]
                http_address = http_latest["address"]
                age = abs((dns_latest["observed_at"] - http_latest["observed_at"]).total_seconds())
                if age > 24 * 60 * 60:
                    status = "INCONCLUSIVE · observations are more than 24h apart"
                elif http_address in dns_addresses:
                    status = "CONSISTENT · HTTPX endpoint IP appears in DNS A/AAAA"
                else:
                    status = (
                        "DISCREPANCY · HTTPX endpoint IP is absent from latest DNS A/AAAA; "
                        "CDN, geo-DNS, split-horizon or DNS changes may explain this"
                    )
                write(f"\n{domain}: {status}")
                write(
                    f"  DNSx: {', '.join(sorted(dns_addresses))} · "
                    f"{dns_latest['observed_at']} · "
                    f"{dns_latest['source_ref'] or 'artifact unavailable'}"
                )
                write(
                    f"  HTTPX: {http_address} · "
                    f"{http_latest['observed_at']} · "
                    f"{http_latest['source_ref'] or 'artifact unavailable'}"
                )
                write(
                    "  Review only: this comparison is inventory evidence, not a vulnerability "
                    "or a confirmed Attack Graph path."
                )

        while True:
            write("\nASSETS")
            items = list_assets(active_engagement.engagement_id)
            write(f"Assets linked to this Engagement: {len(items)}")
            write("  1. List assets")
            write("  2. Add asset and observation")
            write("  3. Show asset details")
            write("  4. Show asset observations")
            write("  5. Create evidence-backed relationship")
            write("  6. Show relationships for an asset")
            write("  7. Show all Engagement relationships")
            write("  8. Import Docker container inventory")
            write("  9. Import Docker image inventory")
            write("  10. Import Kubernetes inventory and review RBAC")
            write("  11. Assess Kubernetes snapshots and Audit Events")
            write("  12. Browse Kubernetes assessment history")
            write("  13. Show Kubernetes assessment details")
            write("  14. Diff Kubernetes workload templates")
            write("  15. Compare DNSx and HTTPX resolution evidence")
            write("  16. Classify asset evidence")
            write("  17. View evidence-backed attack surface map")
            write("  0. Back")
            choice = read("Asset action: ").strip()
            if choice == "0":
                return
            try:
                if choice == "17":
                    from vre.core.attack_surface import build_attack_surface_map

                    observations = [
                        observation
                        for item in items
                        for observation in list_asset_observations(
                            item["asset"].asset_id, active_engagement.engagement_id
                        )
                    ]
                    surface = build_attack_surface_map(
                        engagement_id=active_engagement.engagement_id,
                        assets=items,
                        observations=observations,
                        relationships=list_asset_relationships(
                            active_engagement.engagement_id
                        ),
                    )
                    write(
                        f"Attack Surface Map: {len(surface.nodes)} assets · "
                        f"{len(surface.edges)} relationships"
                    )
                    write(
                        f"Confirmed relationships: {surface.confirmed_edge_count} · "
                        f"Hypotheses: {surface.hypothesis_edge_count} · "
                        f"Unknown asset domains: {len(surface.unknown_asset_ids)}"
                    )
                    for domain, asset_ids in surface.domains.items():
                        write(f"  {domain}: {len(asset_ids)} assets")
                    if surface.unknown_asset_ids:
                        write("  unknown: " + ", ".join(
                            asset_id[:8] for asset_id in surface.unknown_asset_ids
                        ))
                    labels = {
                        node.asset_id: f"{node.asset_type}:{node.canonical_value}"
                        for node in surface.nodes
                    }
                    for edge in surface.edges:
                        write(
                            f"  {edge.status.upper()} · "
                            f"{labels[edge.source_asset_id]} --{edge.relationship_type}--> "
                            f"{labels[edge.target_asset_id]}"
                        )
                        write(
                            f"    {edge.source} · {edge.source_ref} · "
                            f"confidence={edge.confidence}"
                        )
                    from vre.core.surface_workflows import build_surface_workflow_registry

                    workflows = build_surface_workflow_registry(
                        surface=surface,
                        assessment_profile=str(
                            getattr(active_engagement, "assessment_profile", "black_box")
                            or "black_box"
                        ),
                    )
                    from vre.core.coverage import build_engagement_coverage_summary
                    from vre.storage import (
                        list_engagement_evidence_gaps,
                        list_engagement_evidence_records,
                    )

                    coverage = build_engagement_coverage_summary(
                        surface=surface,
                        evidence_gaps=list_engagement_evidence_gaps(
                            active_engagement.engagement_id
                        ),
                        evidence_records=list_engagement_evidence_records(
                            active_engagement.engagement_id, limit=None
                        ),
                    )
                    write(
                        f"Coverage: {coverage.overall_status} · "
                        f"{len(coverage.assessed_domains)} domains with observations"
                    )
                    for dimension in coverage.dimensions:
                        write(
                            f"  {dimension.domain}: {dimension.status} · "
                            f"{dimension.evidence_record_count} evidence records · "
                            f"{dimension.unresolved_gap_count} open gaps"
                        )
                    write(
                        f"Domain workflow candidates: {workflows.candidate_count} · "
                        f"profile-incompatible: {workflows.profile_incompatible_count}"
                    )
                    for group in workflows.groups:
                        write(f"  {group.domain} / {group.phase}")
                        for candidate in group.candidates:
                            write(
                                f"    {candidate.status} · {candidate.title} · "
                                f"{candidate.asset_type}:{candidate.asset_id[:8]}"
                            )
                    if workflows.unsupported_asset_ids:
                        write(
                            "No declared entry-point workflow for: "
                            + ", ".join(item[:8] for item in workflows.unsupported_asset_ids)
                        )
                    write(
                        "Read-only projection over existing assets and relationships. "
                        "Scope and prerequisites are not evaluated here; review candidates "
                        "in Core Planner. No Tasks or tools are started."
                    )
                    read("Press Enter to return to Assets: ")
                    continue

                if choice == "16":
                    from vre.core.classification import classify_asset

                    if not items:
                        write("No assets are available for classification.")
                        continue
                    for index, item in enumerate(items, start=1):
                        asset = item["asset"]
                        write(
                            f"  {index}. {asset.asset_type} · {asset.canonical_value} "
                            f"({item['observation_count']} observations)"
                        )
                    selected = read("Asset number to classify: ").strip()
                    if not selected.isdigit() or not 1 <= int(selected) <= len(items):
                        write("Choose a listed asset number.")
                        continue
                    asset = items[int(selected) - 1]["asset"]
                    observations = list_asset_observations(
                        asset.asset_id, active_engagement.engagement_id
                    )
                    result = classify_asset(
                        asset=asset,
                        engagement_id=active_engagement.engagement_id,
                        observations=observations,
                    )
                    write(
                        f"Classification: {result.status} · "
                        f"{result.evaluated_observation_count} engagement observations"
                    )
                    write("Evidence-backed claims:")
                    for claim in result.claims:
                        write(
                            f"  {claim.category}: {claim.value} "
                            f"[{claim.confidence}] · rule={claim.rule_id}"
                        )
                        if claim.observation_id:
                            write(
                                f"    {claim.source} · {claim.source_ref or 'no source ref'} "
                                f"· observation={claim.observation_id}"
                            )
                    if result.conflicts:
                        write("Contradictory classifications:")
                        for conflict in result.conflicts:
                            write(
                                f"  {conflict.category}: {' vs '.join(conflict.values)}"
                            )
                            write(f"    {conflict.reason}")
                    else:
                        write("No mutually exclusive classification conflicts detected.")
                    write(
                        "This is a read-only projection. Source observations remain unchanged; "
                        "insufficient evidence is not evidence of absence."
                    )
                    continue

                if choice == "15":
                    review_dns_httpx_consistency()
                    read("Press Enter to return to Assets: ")
                    continue
                if choice == "11":
                    cluster_id = _prompt_nonempty(
                        "Explicit Kubernetes cluster ID: ",
                        input_fn=read, output_fn=write,
                    )
                    previous_time = _prompt_nonempty(
                        "Previous snapshot capture time (timezone-aware ISO-8601): ",
                        input_fn=read, output_fn=write,
                    )
                    current_time = _prompt_nonempty(
                        "Current snapshot capture time (timezone-aware ISO-8601): ",
                        input_fn=read, output_fn=write,
                    )
                    previous_captured_at = datetime.fromisoformat(
                        previous_time.replace("Z", "+00:00")
                    )
                    current_captured_at = datetime.fromisoformat(
                        current_time.replace("Z", "+00:00")
                    )
                    if any(
                        timestamp.tzinfo is None or timestamp.utcoffset() is None
                        for timestamp in (previous_captured_at, current_captured_at)
                    ):
                        raise ValueError(
                            "Both Kubernetes snapshot timestamps must include a timezone."
                        )
                    if current_captured_at <= previous_captured_at:
                        raise ValueError(
                            "Current Kubernetes snapshot time must be later than previous."
                        )
                    previous_raw, previous_source = read_inventory(
                        "Previous Kubernetes snapshot", 8_000_000
                    )
                    current_raw, current_source = read_inventory(
                        "Current Kubernetes snapshot", 8_000_000
                    )
                    audit_raw, audit_source = read_inventory(
                        "Kubernetes Audit Events", 8_000_000
                    )
                    previous_inventory = kubernetes.parse_kubernetes_inventory_json(
                        previous_raw, cluster_id=cluster_id
                    )
                    current_inventory = kubernetes.parse_kubernetes_inventory_json(
                        current_raw, cluster_id=cluster_id
                    )
                    audit_events = kubernetes.parse_kubernetes_audit_events_json(audit_raw)
                    analysis = kubernetes_analysis.analyze_kubernetes_assessment(
                        previous_inventory,
                        current_inventory,
                        audit_events,
                        previous_captured_at=previous_captured_at,
                        current_captured_at=current_captured_at,
                    )
                    previous_summary = analysis["inventory"]["previous"]
                    current_summary = analysis["inventory"]["current"]
                    write(
                        f"Cluster: {cluster_id} · objects: "
                        f"{previous_summary['object_count']} → "
                        f"{current_summary['object_count']}"
                    )
                    write(
                        f"Workload changes: {analysis['workload_changes']['count']} · "
                        f"Audit Events: {analysis['audit_analysis']['event_count']} · "
                        f"correlations: {analysis['audit_analysis']['correlation_count']}"
                    )
                    rbac = analysis["rbac_analysis"]
                    write(
                        f"RBAC grants: {rbac.get('grant_count', 0)} · "
                        f"candidate privilege paths: {rbac.get('privilege_path_count', 0)}"
                    )
                    write(
                        f"Runtime correlations: "
                        f"{analysis['runtime_analysis']['correlation_count']} · "
                        f"controller chains: {analysis['controller_analysis']['chain_count']}"
                    )
                    ownership = analysis["controller_ownership_analysis"]["current"]
                    write(
                        "Controller ownership: "
                        f"resolved {ownership['resolved_controller_count']} · "
                        f"ambiguous {ownership['ambiguous_controller_count']} · "
                        f"unresolved {ownership['unresolved_controller_count']}"
                    )
                    for source_label, raw in (
                        ("Previous snapshot", previous_raw),
                        ("Current snapshot", current_raw),
                        ("Audit Events", audit_raw),
                    ):
                        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
                        write(f"{source_label} SHA-256: {digest}")
                    for warning in (
                        *previous_inventory.warnings,
                        *current_inventory.warnings,
                    ):
                        write(f"Inventory warning: {warning}")
                    write(
                        "Interpretation: RBAC paths and temporal correlations are "
                        "review evidence, not proof of compromise or causation."
                    )
                    actor = _prompt_nonempty(
                        "Analysis author/operator: ", input_fn=read, output_fn=write
                    )
                    if read("Type SAVE to persist this immutable analysis: ").strip() != "SAVE":
                        write("Kubernetes assessment cancelled; no history record was created.")
                        continue
                    persisted = save_kubernetes_assessment_analysis(
                        active_engagement.engagement_id,
                        cluster_id=cluster_id,
                        previous_source_sha256=hashlib.sha256(
                            previous_raw.encode("utf-8")
                        ).hexdigest(),
                        current_source_sha256=hashlib.sha256(
                            current_raw.encode("utf-8")
                        ).hexdigest(),
                        audit_source_sha256=hashlib.sha256(
                            audit_raw.encode("utf-8")
                        ).hexdigest(),
                        previous_source_size_bytes=len(previous_raw.encode("utf-8")),
                        current_source_size_bytes=len(current_raw.encode("utf-8")),
                        audit_source_size_bytes=len(audit_raw.encode("utf-8")),
                        previous_captured_at=previous_captured_at,
                        current_captured_at=current_captured_at,
                        analyzer_version=kubernetes_analysis.KUBERNETES_ANALYZER_VERSION,
                        analysis=analysis,
                        created_by=actor,
                    )
                    write(f"Saved Kubernetes assessment: {persisted['analysis_id']}")
                    write(f"Analysis SHA-256: {persisted['analysis_sha256']}")
                    write(
                        f"Sources: {previous_source}; {current_source}; {audit_source}"
                    )
                elif choice == "14":
                    import json

                    cluster_id = _prompt_nonempty(
                        "Explicit Kubernetes cluster ID: ",
                        input_fn=read, output_fn=write,
                    )
                    previous_raw, previous_source = read_inventory(
                        "Previous Kubernetes snapshot", 8_000_000
                    )
                    current_raw, current_source = read_inventory(
                        "Current Kubernetes snapshot", 8_000_000
                    )
                    previous_inventory = kubernetes.parse_kubernetes_inventory_json(
                        previous_raw, cluster_id=cluster_id
                    )
                    current_inventory = kubernetes.parse_kubernetes_inventory_json(
                        current_raw, cluster_id=cluster_id
                    )
                    changes = kubernetes.diff_kubernetes_workload_templates(
                        previous_inventory, current_inventory
                    )
                    result = {
                        "cluster_id": cluster_id,
                        "change_count": len(changes),
                        "changes": [change.__dict__ for change in changes],
                        "interpretation": (
                            "Snapshot differences only; not proof of actor, accepted "
                            "mutation, admission, reconciliation, or resulting runtime access."
                        ),
                    }
                    if read(
                        "Add capture-window runtime correlation? (y/N): "
                    ).strip().casefold() == "y":
                        previous_time = _prompt_nonempty(
                            "Previous capture time (timezone-aware ISO-8601): ",
                            input_fn=read, output_fn=write,
                        )
                        current_time = _prompt_nonempty(
                            "Current capture time (timezone-aware ISO-8601): ",
                            input_fn=read, output_fn=write,
                        )
                        previous_captured_at = datetime.fromisoformat(
                            previous_time.replace("Z", "+00:00")
                        )
                        current_captured_at = datetime.fromisoformat(
                            current_time.replace("Z", "+00:00")
                        )
                        if any(
                            item.tzinfo is None or item.utcoffset() is None
                            for item in (previous_captured_at, current_captured_at)
                        ):
                            raise ValueError(
                                "Both Kubernetes snapshot timestamps must include a timezone."
                            )
                        if current_captured_at <= previous_captured_at:
                            raise ValueError(
                                "Current Kubernetes snapshot time must be later than previous."
                            )
                        runtime = kubernetes.correlate_kubernetes_workload_changes(
                            previous_inventory,
                            current_inventory,
                            changes,
                            previous_captured_at=previous_captured_at,
                            current_captured_at=current_captured_at,
                        )
                        result["runtime_correlation_count"] = len(runtime)
                        result["runtime_correlations"] = [item.__dict__ for item in runtime]
                        result["runtime_correlation_interpretation"] = (
                            "Pod owner UID chains and creation timestamps establish "
                            "temporal compatibility only, not causation or runtime access."
                        )
                        if read(
                            "Correlate optional Kubernetes Audit Events? (y/N): "
                        ).strip().casefold() == "y":
                            audit_raw, audit_source = read_inventory(
                                "Kubernetes Audit Events", 8_000_000
                            )
                            audit_events = kubernetes.parse_kubernetes_audit_events_json(
                                audit_raw
                            )
                            audit_correlations = kubernetes.correlate_kubernetes_audit_events(
                                changes,
                                audit_events,
                                cluster_id=cluster_id,
                                previous_captured_at=previous_captured_at,
                                current_captured_at=current_captured_at,
                            )
                            result["audit_event_count"] = len(audit_events)
                            result["audit_correlation_count"] = len(audit_correlations)
                            result["audit_correlations"] = [
                                {
                                    **item.__dict__,
                                    "admission_webhooks": [
                                        observation.__dict__
                                        for observation in item.admission_webhooks
                                    ],
                                }
                                for item in audit_correlations
                            ]
                            runtime_with_audit = (
                                kubernetes.correlate_kubernetes_workload_changes(
                                    previous_inventory,
                                    current_inventory,
                                    changes,
                                    previous_captured_at=previous_captured_at,
                                    current_captured_at=current_captured_at,
                                    audit_correlations=audit_correlations,
                                )
                            )
                            result["runtime_correlations"] = [
                                item.__dict__ for item in runtime_with_audit
                            ]
                            controller_chains = (
                                kubernetes.correlate_kubernetes_controller_audit_chains(
                                    changes,
                                    audit_correlations,
                                    previous_inventory,
                                    current_inventory,
                                    audit_events,
                                    cluster_id=cluster_id,
                                    previous_captured_at=previous_captured_at,
                                    current_captured_at=current_captured_at,
                                )
                            )
                            result["controller_audit_chain_count"] = len(controller_chains)
                            result["controller_audit_chains"] = [
                                item.__dict__ for item in controller_chains
                            ]
                            result["audit_source"] = audit_source
                    write(f"Workload template changes: {len(changes)}")
                    for change in changes:
                        namespace = change.namespace or "<cluster-scoped>"
                        write(
                            f"{change.change_kind}: {change.workload_kind} "
                            f"{namespace}/{change.workload_name}"
                        )
                        write(
                            "  Changed fields: "
                            + (", ".join(change.changed_fields) or "none")
                        )
                    if "runtime_correlation_count" in result:
                        write(
                            f"Runtime correlations: {result['runtime_correlation_count']}"
                        )
                    if "audit_correlation_count" in result:
                        write(
                            f"Audit correlations: {result['audit_correlation_count']} · "
                            f"controller chains: {result['controller_audit_chain_count']}"
                        )
                    write(
                        "No findings or Attack Graph edges are created by this comparison."
                    )
                    write(f"Sources: {previous_source}; {current_source}")
                    if read("Print complete comparison JSON? (y/N): ").strip().casefold() == "y":
                        write(json.dumps(result, ensure_ascii=False, indent=2, default=str))
                elif choice == "12":
                    cluster_filter = read(
                        "Cluster ID filter (blank for all clusters): "
                    ).strip() or None
                    records = list_kubernetes_assessment_analyses(
                        active_engagement.engagement_id,
                        cluster_id=cluster_filter,
                        limit=100,
                    )
                    if not records:
                        write("No Kubernetes assessment history for this filter.")
                    for index, record in enumerate(records, start=1):
                        write(
                            f"{index}. {record['cluster_id']} · "
                            f"{record['created_at']} · {record['analysis_id']}"
                        )
                        write(
                            f"  capture window: {record['previous_captured_at']} → "
                            f"{record['current_captured_at']} · "
                            f"analyzer {record['analyzer_version']} · "
                            f"by {record['created_by']}"
                        )
                elif choice == "13":
                    records = list_kubernetes_assessment_analyses(
                        active_engagement.engagement_id, limit=100
                    )
                    if not records:
                        write("No Kubernetes assessment history is available.")
                        continue
                    for index, record in enumerate(records, start=1):
                        write(
                            f"{index}. {record['cluster_id']} · "
                            f"{record['created_at']} · {record['analysis_id']}"
                        )
                    selected = read("Assessment number: ").strip()
                    if not selected.isdigit() or not 1 <= int(selected) <= len(records):
                        write("Choose a listed assessment number.")
                        continue
                    record = get_kubernetes_assessment_analysis(
                        active_engagement.engagement_id,
                        str(records[int(selected) - 1]["analysis_id"]),
                    )
                    if record is None:
                        write("Kubernetes assessment record was not found.")
                        continue
                    analysis = record["analysis"]
                    write(
                        f"Verified analysis SHA-256: {record['analysis_sha256']}"
                    )
                    write(
                        f"Cluster {record['cluster_id']} · "
                        f"workload changes {analysis['workload_changes']['count']} · "
                        f"audit correlations "
                        f"{analysis['audit_analysis']['correlation_count']}"
                    )
                    write(
                        f"RBAC candidate paths: "
                        f"{analysis['rbac_analysis'].get('privilege_path_count', 0)} · "
                        f"runtime correlations: "
                        f"{analysis['runtime_analysis']['correlation_count']}"
                    )
                    write(
                        "Full detail is integrity-checked by Storage before it is returned."
                    )
                elif choice in {"8", "9", "10"}:
                    from vre.input.docker import parse_docker_inspect_json
                    from vre.input.docker_image import parse_docker_image_inspect_json
                    from vre.input.kubernetes import parse_kubernetes_inventory_json
                    from vre.input.kubernetes_rbac import summarize_kubernetes_privilege_analysis

                    if choice == "8":
                        raw, source_name = read_inventory("Docker container inspect", 2_000_000)
                        inventory = parse_docker_inspect_json(raw)
                        imported = None
                        importer = import_docker_inventory
                        label = "Docker container"
                    elif choice == "9":
                        raw, source_name = read_inventory("Docker image inspect", 2_000_000)
                        inventory = parse_docker_image_inspect_json(raw)
                        imported = None
                        importer = import_docker_image_inventory
                        label = "Docker image"
                    else:
                        cluster_id = _prompt_nonempty(
                            "Explicit Kubernetes cluster ID: ",
                            input_fn=read, output_fn=write,
                        )
                        cluster_name = read("Cluster display name (optional): ").strip() or None
                        raw, source_name = read_inventory(
                            "Kubernetes API/kubectl inventory", 8_000_000
                        )
                        inventory = parse_kubernetes_inventory_json(
                            raw, cluster_id=cluster_id, cluster_name=cluster_name
                        )
                        rbac = summarize_kubernetes_privilege_analysis(inventory)
                        write(
                            f"RBAC review: {rbac.get('grant_count', 0)} grants; "
                            f"{rbac.get('privilege_path_count', 0)} candidate privilege paths"
                        )
                        imported = None
                        importer = import_kubernetes_inventory
                        label = "Kubernetes"
                    write(f"{label} source: {source_name}")
                    write(f"Original source SHA-256: {inventory.source_sha256}")
                    records = (
                        inventory.containers if choice == "8"
                        else inventory.images if choice == "9"
                        else inventory.objects
                    )
                    write(f"Validated records: {len(records)}")
                    for warning in inventory.warnings:
                        write(f"Warning: {warning}")
                    actor = _prompt_nonempty(
                        "Imported by/operator: ", input_fn=read, output_fn=write
                    )
                    confirmation = read(
                        f"Type IMPORT to persist {len(records)} {label} records: "
                    ).strip()
                    if confirmation != "IMPORT":
                        write("Inventory import cancelled; no assets were changed.")
                        continue
                    imported = importer(
                        active_engagement.engagement_id,
                        inventory,
                        source_name=source_name,
                        created_by=actor,
                    )
                    if choice == "10":
                        imported["rbac_analysis"] = rbac
                    write(
                        f"Recorded {imported.get('asset_observations', 0)} asset observations "
                        f"and {imported.get('relationships_created', 0)} relationships."
                    )
                    write(f"Import ID: {imported.get('import_id', 'recorded')}")
                    write(
                        f"Normalized artifact SHA-256: "
                        f"{imported.get('artifact_sha256', 'recorded')}"
                    )
                    if choice == "10":
                        write("RBAC analysis is a review signal, not proof of exploitability.")
                    for warning in imported.get("warnings", []):
                        write(f"Warning: {warning}")
                if choice == "1":
                    if not items:
                        write("No assets are linked to this Engagement.")
                    for index, item in enumerate(items, start=1):
                        asset = item["asset"]
                        write(
                            f"{index}. {asset.asset_type}: {asset.canonical_value} "
                            f"({item['observation_count']} observations)"
                        )
                elif choice == "2":
                    asset_type = _choose_value(
                        "Asset type:", asset_types, input_fn=read, output_fn=write
                    )
                    value = _prompt_nonempty(
                        "Asset value: ", input_fn=read, output_fn=write
                    )
                    display_name = read("Display name (optional): ").strip() or None
                    import json

                    source = _prompt_nonempty(
                        "Observation source (e.g. manual, nmap): ",
                        input_fn=read, output_fn=write,
                    )
                    source_ref = read("Source reference (optional): ").strip() or None
                    confidence = _choose_value(
                        "Confidence:", ("high", "medium", "low", "unverified"),
                        input_fn=read, output_fn=write,
                    )
                    details_raw = read(
                        "Observation details JSON (optional, default {}): "
                    ).strip() or "{}"
                    details = json.loads(details_raw)
                    if not isinstance(details, dict):
                        raise ValueError("Asset observation details must be a JSON object.")
                    observed_raw = read(
                        "Observed at (optional, timezone-aware ISO-8601): "
                    ).strip()
                    observed_at = (
                        datetime.fromisoformat(observed_raw.replace("Z", "+00:00"))
                        if observed_raw else None
                    )
                    if observed_at is not None and (
                        observed_at.tzinfo is None or observed_at.utcoffset() is None
                    ):
                        raise ValueError("Asset observation timestamp must include a timezone.")
                    actor = _prompt_nonempty(
                        "Observed by: ", input_fn=read, output_fn=write
                    )
                    asset, observation = add_asset_observation(
                        active_engagement.engagement_id,
                        asset_type,
                        value,
                        display_name=display_name,
                        source=source,
                        source_ref=source_ref,
                        confidence=confidence,
                        details=details,
                        observed_at=observed_at,
                        created_by=actor,
                    )
                    write(
                        f"Linked {asset.asset_type} {asset.canonical_value}; "
                        f"observation {observation.observation_id} recorded."
                    )
                elif choice == "5":
                    if len(items) < 2:
                        write("At least two assets must be linked before creating a relationship.")
                        continue
                    for index, item in enumerate(items, start=1):
                        asset = item["asset"]
                        write(f"{index}. {asset.asset_type}: {asset.canonical_value}")
                    source_choice = read("Source asset number: ").strip()
                    if not source_choice.isdigit() or not 1 <= int(source_choice) <= len(items):
                        write("Choose a listed source asset number.")
                        continue
                    source_asset = items[int(source_choice) - 1]["asset"]
                    target_choice = read("Target asset number: ").strip()
                    if not target_choice.isdigit() or not 1 <= int(target_choice) <= len(items):
                        write("Choose a listed target asset number.")
                        continue
                    target_asset = items[int(target_choice) - 1]["asset"]
                    if source_asset.asset_id == target_asset.asset_id:
                        write("A relationship must connect two different assets.")
                        continue
                    relationship_types = (
                        "contains_component", "runs_component", "serves_application",
                        "hosts_service", "depends_on", "runs_image", "runs_on_host",
                        "has_manifest", "describes_image", "contains_node",
                        "contains_namespace", "contains_resource", "owns_workload",
                        "manages_pod", "schedules_pod", "selects_pod", "routes_to_pod",
                    )
                    relationship_type = _choose_value(
                        "Relationship type (source asset → target asset):",
                        relationship_types, input_fn=read, output_fn=write,
                    )
                    source = _prompt_nonempty(
                        "Evidence source (e.g. nmap, Docker, manual): ",
                        input_fn=read, output_fn=write,
                    )
                    source_ref = _prompt_nonempty(
                        "Evidence reference (URL, artifact ID, or location): ",
                        input_fn=read, output_fn=write,
                    )
                    confidence = _choose_value(
                        "Confidence:", ("high", "medium", "low", "unverified"),
                        input_fn=read, output_fn=write,
                    )
                    evidence_note = read("Evidence note (optional): ").strip()
                    actor = _prompt_nonempty(
                        "Recorded by: ", input_fn=read, output_fn=write
                    )
                    write(
                        f"Proposed: {source_asset.canonical_value} "
                        f"--{relationship_type}--> {target_asset.canonical_value}"
                    )
                    write(f"Evidence: {source} · {source_ref} · {confidence}")
                    if read("Type SAVE to record this relationship: ").strip() != "SAVE":
                        write("Relationship creation cancelled.")
                        continue
                    relationship = add_asset_relationship(
                        active_engagement.engagement_id,
                        source_asset.asset_id,
                        target_asset.asset_id,
                        relationship_type,
                        source=source,
                        source_ref=source_ref,
                        confidence=confidence,
                        evidence={"note": evidence_note} if evidence_note else {},
                        created_by=actor,
                    )
                    write(
                        f"Relationship recorded: {relationship.relationship_id} "
                        f"({relationship.relationship_type})."
                    )
                elif choice in {"6", "7"}:
                    selected_asset_id = None
                    if choice == "6":
                        if not items:
                            write("No assets are available.")
                            continue
                        for index, item in enumerate(items, start=1):
                            asset = item["asset"]
                            write(f"{index}. {asset.asset_type}: {asset.canonical_value}")
                        selected = read("Asset number: ").strip()
                        if not selected.isdigit() or not 1 <= int(selected) <= len(items):
                            write("Choose a listed asset number.")
                            continue
                        selected_asset_id = items[int(selected) - 1]["asset"].asset_id
                    relationships = list_asset_relationships(
                        active_engagement.engagement_id, asset_id=selected_asset_id
                    )
                    if not relationships:
                        write("No evidence-backed relationships recorded.")
                    asset_names = {
                        item["asset"].asset_id: item["asset"].canonical_value
                        for item in items
                    }
                    for relationship in relationships:
                        source_name = asset_names.get(
                            relationship.source_asset_id, relationship.source_asset_id
                        )
                        target_name = asset_names.get(
                            relationship.target_asset_id, relationship.target_asset_id
                        )
                        write(
                            f"{source_name} --{relationship.relationship_type}--> "
                            f"{target_name}"
                        )
                        write(
                            f"  Evidence: {relationship.source} · {relationship.source_ref} "
                            f"· confidence={relationship.confidence} "
                            f"· by {relationship.created_by}"
                        )
                        if relationship.evidence:
                            write(f"  Details: {relationship.evidence}")
                elif choice in {"3", "4"}:
                    if not items:
                        write("No assets are available.")
                        continue
                    for index, item in enumerate(items, start=1):
                        asset = item["asset"]
                        write(f"{index}. {asset.asset_type}: {asset.canonical_value}")
                    selected = read("Asset number: ").strip()
                    if not selected.isdigit() or not 1 <= int(selected) <= len(items):
                        write("Choose a listed asset number.")
                        continue
                    asset = items[int(selected) - 1]["asset"]
                    if choice == "3":
                        detail = get_asset(asset.asset_id, active_engagement.engagement_id)
                        write(detail["asset"].model_dump_json(indent=2))
                        write(
                            f"First seen: {detail['first_seen']} · "
                            f"Last seen: {detail['last_seen']} · "
                            f"Observations: {detail['observation_count']}"
                        )
                    else:
                        observations = list_asset_observations(
                            asset.asset_id, active_engagement.engagement_id
                        )
                        if not observations:
                            write("No observations recorded.")
                        for observation in observations:
                            write(
                                f"{observation.observed_at} · {observation.source} · "
                                f"{observation.confidence} · by {observation.created_by}"
                            )
                            if observation.source_ref:
                                write(f"  Source reference: {observation.source_ref}")
                else:
                    write("Choose one of the displayed actions.")
            except (OSError, ValueError, TypeError) as exc:
                write(f"Asset operation failed: {exc}")

    def manage_tasks() -> None:
        if active_engagement is None:
            write("Select an active Engagement before managing tasks.")
            return

        from json import JSONDecodeError, loads
        from uuid import uuid4

        from vre.core.tasks import TaskAction, TaskStatus
        from vre.storage import (
            create_task,
            create_task_from_core_operation_plan,
            get_task,
            get_task_artifact,
            list_core_operation_plans,
            list_task_artifacts,
            list_task_events,
            list_tasks,
            transition_task_record,
        )

        def render_task(task: Any) -> None:
            write(
                f"{task.task_type} · {task.target} · {task.status.value} "
                f"· attempt {task.attempt}"
            )

        def select_task(prompt: str) -> Any | None:
            items = list_tasks(active_engagement.engagement_id)
            if not items:
                write("No tasks are recorded for this Engagement.")
                return None
            for index, task in enumerate(items, start=1):
                write(f"  {index}. {task.task_type} — {task.target} [{task.status.value}]")
            selected = read(prompt).strip()
            if not selected.isdigit() or not 1 <= int(selected) <= len(items):
                write("Choose a listed task number.")
                return None
            return get_task(items[int(selected) - 1].task_id)

        while True:
            write("\nTASK MANAGER")
            items = list_tasks(active_engagement.engagement_id)
            write(f"Tasks in this Engagement: {len(items)}")
            write("  1. List tasks")
            write("  2. Create task")
            write("  3. Show task details")
            write("  4. Apply operator transition")
            write("  5. Show task event history")
            write("  6. Show task artifacts")
            write("  7. Download a task artifact")
            write("  8. Create Task from a saved Core plan")
            write("  0. Back")
            choice = read("Task action: ").strip()
            if choice == "0":
                return
            if choice == "8":
                try:
                    plans = list_core_operation_plans(
                        active_engagement.engagement_id, limit=100
                    )
                except (ValueError, RuntimeError) as exc:
                    write(f"Unable to load Core plans: {exc}")
                    continue
                eligible = [
                    item for item in plans
                    if item["operation_id"] in {
                        "network.subdomain_enumeration",
                        "network.dns_resolution",
                        "web.endpoint_inventory",
                        "web.vulnerability_scan",
                        "network.service_inventory",
                    }
                    and item["plan"].get("status") == "ready_for_analysis"
                ]
                if not eligible:
                    write(
                        "No ready Core plans with a supported Worker adapter are available."
                    )
                    continue
                write(
                    "Ready Core plans supported by Subfinder, dnsx, HTTPX, Nuclei, "
                    "and Nmap Workers:"
                )
                for index, item in enumerate(eligible, start=1):
                    operator_inputs = item["request"].get("operator_inputs", {})
                    target_key = {
                        "network.subdomain_enumeration": "domain",
                        "network.dns_resolution": "domain",
                        "web.endpoint_inventory": "base_url",
                        "web.vulnerability_scan": "base_url",
                        "network.service_inventory": "target",
                    }[item["operation_id"]]
                    target = operator_inputs.get(target_key, "<missing target>")
                    adapter_name = {
                        "network.subdomain_enumeration": "Subfinder (passive)",
                        "network.dns_resolution": "dnsx (DNS records)",
                        "web.endpoint_inventory": "HTTPX",
                        "web.vulnerability_scan": "Nuclei (bounded web scan)",
                        "network.service_inventory": "Nmap quick_tcp",
                    }[item["operation_id"]]
                    write(
                        f"  {index}. {adapter_name} · {target} · "
                        f"plan={item['plan_id']} · author={item['created_by']}"
                    )
                selected = read("Core plan number (0 to cancel): ").strip()
                if selected == "0":
                    continue
                if not selected.isdigit() or not 1 <= int(selected) <= len(eligible):
                    write("Choose a listed Core plan number.")
                    continue
                selected_plan = eligible[int(selected) - 1]
                actor = _prompt_nonempty(
                    "Task operator: ", input_fn=read, output_fn=write
                )
                third_party_value = _choose_value(
                    "Is this target a third party?",
                    ("unknown", "no", "yes"), input_fn=read, output_fn=write,
                )
                approval_required = _choose_value(
                    "Require an additional approval?",
                    ("no", "yes"), input_fn=read, output_fn=write,
                ) == "yes"
                plan_inputs = selected_plan["request"].get("operator_inputs", {})
                selected_operation = selected_plan["operation_id"]
                target_key, adapter_name, action_name = {
                    "network.subdomain_enumeration": (
                        "domain", "Subfinder (passive)", "passive_collection"
                    ),
                    "network.dns_resolution": (
                        "domain", "dnsx (DNS records)", "low_impact_discovery"
                    ),
                    "web.vulnerability_scan": (
                        "base_url", "Nuclei (bounded web scan)", "active_scanning"
                    ),
                    "web.endpoint_inventory": (
                        "base_url", "HTTPX", "low_impact_discovery"
                    ),
                    "network.service_inventory": (
                        "target", "Nmap quick_tcp", "active_scanning"
                    ),
                }[selected_operation]
                plan_target = (
                    plan_inputs.get(target_key)
                    if isinstance(plan_inputs, dict)
                    else "<missing target>"
                )
                write(
                    f"Proposed {adapter_name} Task: {plan_target} · "
                    f"{action_name} · fresh Scope decision required"
                )
                write(
                    f"Core plan SHA-256: {selected_plan['plan_sha256']} · "
                    f"additional approval: {approval_required}"
                )
                if (
                    read("Type CREATE TASK to submit through Scope preflight: ").strip()
                    != "CREATE TASK"
                ):
                    write("Core plan Task handoff cancelled.")
                    continue
                try:
                    task = create_task_from_core_operation_plan(
                        active_engagement.engagement_id,
                        selected_plan["plan_id"],
                        created_by=actor,
                        third_party=(
                            None if third_party_value == "unknown"
                            else third_party_value == "yes"
                        ),
                        approval_required=approval_required,
                    )
                except (ValueError, RuntimeError) as exc:
                    write(f"Core plan Task handoff rejected: {exc}")
                    continue
                write(f"Task created from Core plan: {task.task_id}")
                write(f"Worker adapter: {task.tool_id} · status: {task.status.value}")
                write(f"Persisted Scope decision: {task.scope_decision_id}")
                write(
                    "The Task is not executed automatically; normal operator start, "
                    "approval, Worker dispatch, and execution-time Scope checks "
                    "remain required."
                )
                continue
            if choice == "1":
                from vre.core.tasks import TaskStatus

                statuses = ("all", *(item.value for item in TaskStatus))
                selected_status = _choose_value(
                    "Filter tasks by status:",
                    statuses,
                    input_fn=read, output_fn=write,
                )
                filtered = list_tasks(
                    active_engagement.engagement_id,
                    status=(
                        None if selected_status == "all"
                        else TaskStatus(selected_status)
                    ),
                )
                write(f"Matching tasks: {len(filtered)}")
                if not filtered:
                    write("No tasks match this status.")
                for index, task in enumerate(filtered, start=1):
                    write(f"{index}. ",)
                    render_task(task)
                continue
            if choice == "2":
                task_type = _prompt_nonempty("Task type: ", input_fn=read, output_fn=write)
                target = _prompt_nonempty("Target: ", input_fn=read, output_fn=write)
                action = _choose_value(
                    "Requested Scope action:",
                    tuple(item.value for item in ScopeAction),
                    input_fn=read,
                    output_fn=write,
                )
                tool_id = _prompt_nonempty("Tool ID: ", input_fn=read, output_fn=write)
                actor = _prompt_nonempty("Created by/operator: ", input_fn=read, output_fn=write)
                third_party_value = _choose_value(
                    "Is this target a third party?",
                    ("unknown", "no", "yes"),
                    input_fn=read,
                    output_fn=write,
                )
                approval_required = _choose_value(
                    "Require an additional approval?",
                    ("no", "yes"),
                    input_fn=read,
                    output_fn=write,
                ) == "yes"
                raw_input = read('Task input JSON object ({} for none): ').strip() or "{}"
                try:
                    input_data = loads(raw_input)
                except JSONDecodeError as exc:
                    write(f"Invalid JSON: {exc.msg} at position {exc.pos}.")
                    continue
                if not isinstance(input_data, dict):
                    write("Task input must be a JSON object.")
                    continue
                suggested_key = str(uuid4())
                idempotency_key = read(
                    f"Idempotency key (Enter to generate {suggested_key}): "
                ).strip() or suggested_key
                write(
                    f"Proposed task: {task_type} · {target} · {action} · {tool_id}"
                )
                write(
                    f"Approval required: {approval_required}; "
                    f"third-party: {third_party_value}; idempotency key: {idempotency_key}"
                )
                confirmation = read(
                    "Type CREATE to submit through Scope/impact preflight: "
                ).strip()
                if confirmation != "CREATE":
                    write("Task creation cancelled.")
                    continue
                try:
                    task = create_task(
                        engagement_id=active_engagement.engagement_id,
                        task_type=task_type,
                        target=target,
                        action=ScopeAction(action),
                        tool_id=tool_id,
                        idempotency_key=idempotency_key,
                        created_by=actor,
                        input_data=input_data,
                        approval_required=approval_required,
                        third_party=(
                            None if third_party_value == "unknown"
                            else third_party_value == "yes"
                        ),
                    )
                except (ValueError, RuntimeError) as exc:
                    write(f"Could not create task: {exc}")
                    continue
                write(f"Task recorded: {task.task_id}")
                write(f"Initial status: {task.status.value}")
                write(
                    f"Scope decision: {task.scope_decision_id or 'not recorded'} "
                    "(advisory; it does not prevent operator-selected execution)."
                )
                if task.status is TaskStatus.BLOCKED:
                    write(
                        "The Task is blocked by a technical or lifecycle condition. "
                        "Inspect its error and event history, correct the cause, then retry."
                    )
                elif task.status is TaskStatus.AWAITING_OPERATOR:
                    write("Operator start is required before the task can enter the queue.")
                elif task.status is TaskStatus.AWAITING_APPROVAL:
                    write("An explicit operator approval is required before queueing.")
                continue
            if choice == "3":
                task = select_task("Task number for details: ")
                if task is None:
                    continue
                write(f"Task ID: {task.task_id}")
                write(f"Type: {task.task_type}")
                write(f"Target: {task.target}")
                write(f"Action: {task.action}")
                write(f"Tool: {task.tool_id}")
                write(f"Status: {task.status.value}")
                write(f"Operating mode: {task.operating_mode}")
                write(f"Execution impact: {task.execution_impact_profile}")
                write(f"Scope decision: {task.scope_decision_id or 'Not recorded'}")
                write(f"Approval required: {task.approval_required}")
                write(f"Attempt: {task.attempt}")
                write(f"Idempotency key: {task.idempotency_key}")
                write(f"Created by: {task.created_by} · {task.created_at}")
                write(f"Updated: {task.updated_at}")
                if task.error:
                    write(f"Last error: {task.error}")
                if task.result is not None:
                    write(f"Result: {task.result}")
                write(f"Input: {task.input}")
                read("Press Enter to return: ")
                continue
            if choice == "4":
                task = select_task("Task number to transition: ")
                if task is None:
                    continue
                allowed: list[TaskAction] = []
                if task.status is TaskStatus.AWAITING_OPERATOR:
                    allowed.append(TaskAction.OPERATOR_START)
                if task.status is TaskStatus.AWAITING_APPROVAL:
                    allowed.append(TaskAction.APPROVE)
                if task.status in {
                    TaskStatus.AWAITING_OPERATOR, TaskStatus.AWAITING_APPROVAL,
                    TaskStatus.QUEUED, TaskStatus.RUNNING, TaskStatus.FAILED,
                    TaskStatus.BLOCKED,
                }:
                    allowed.append(TaskAction.CANCEL)
                if task.status in {TaskStatus.FAILED, TaskStatus.BLOCKED}:
                    allowed.append(TaskAction.RETRY)
                if not allowed:
                    write(
                        f"No operator transition is available from {task.status.value}. "
                        "Worker-owned dispatch/completion transitions are not exposed here."
                    )
                    continue
                action_value = _choose_value(
                    "Available operator action:",
                    tuple(item.value for item in allowed),
                    input_fn=read,
                    output_fn=write,
                )
                action = TaskAction(action_value)
                actor = _prompt_nonempty("Operator: ", input_fn=read, output_fn=write)
                confirmation = read(
                    f"Type {action.value.upper()} to confirm: "
                ).strip()
                if confirmation != action.value.upper():
                    write("Task transition cancelled.")
                    continue
                try:
                    updated = transition_task_record(
                        task.task_id, action, actor=actor
                    )
                except ValueError as exc:
                    write(f"Task transition rejected: {exc}")
                    continue
                write(f"Task status: {updated.status.value}")
                continue
            if choice == "5":
                task = select_task("Task number for event history: ")
                if task is None:
                    continue
                events = list_task_events(task.task_id)
                if not events:
                    write("No task events are recorded.")
                for event in events:
                    write(
                        f"#{event.event_id} {event.event_type}: "
                        f"{event.from_status.value if event.from_status else '—'} → "
                        f"{event.to_status.value} · {event.actor} · {event.created_at}"
                    )
                    if event.payload:
                        write(f"  Details: {event.payload}")
                read("Press Enter to return: ")
                continue
            if choice == "6":
                task = select_task("Task number for artifacts: ")
                if task is None:
                    continue
                artifacts = list_task_artifacts(task.task_id)
                if not artifacts:
                    write("No artifacts are attached to this task.")
                for artifact in artifacts:
                    write(
                        f"{artifact['name']} · {artifact['media_type']} · "
                        f"{artifact['size_bytes']} bytes · SHA-256 {artifact['sha256']}"
                    )
                    write(
                        f"Artifact ID: {artifact['artifact_id']} · "
                        f"{artifact['created_by']} · {artifact['created_at']}"
                    )
                read("Press Enter to return: ")
                continue
            if choice == "7":
                task = select_task("Task number for artifact download: ")
                if task is None:
                    continue
                artifacts = list_task_artifacts(task.task_id)
                if not artifacts:
                    write("No artifacts are attached to this task.")
                    continue
                for index, artifact in enumerate(artifacts, start=1):
                    write(
                        f"{index}. {artifact['name']} · {artifact['media_type']} · "
                        f"{artifact['size_bytes']} bytes · SHA-256 {artifact['sha256']}"
                    )
                    write(f"   Artifact ID: {artifact['artifact_id']}")
                selected = read("Artifact number to download: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(artifacts):
                    write("Choose a listed artifact number.")
                    continue
                metadata = artifacts[int(selected) - 1]
                from pathlib import Path

                output_path = Path(
                    _prompt_nonempty(
                        "Destination file path: ", input_fn=read, output_fn=write
                    )
                ).expanduser()
                if output_path.exists() and read(
                    "Output exists. Type OVERWRITE to replace it: "
                ).strip() != "OVERWRITE":
                    write("Artifact download cancelled; existing file was preserved.")
                    continue
                artifact = get_task_artifact(task.task_id, str(metadata["artifact_id"]))
                if artifact is None:
                    write("Artifact is no longer available for this task.")
                    continue
                content = artifact["content"]
                if not isinstance(content, bytes):
                    write("Artifact content has an unsupported storage representation.")
                    continue
                digest = hashlib.sha256(content).hexdigest()
                if digest != artifact["sha256"] or len(content) != artifact["size_bytes"]:
                    write("Artifact integrity verification failed; no file was written.")
                    continue
                try:
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    output_path.write_bytes(content)
                except OSError as exc:
                    write(f"Could not write artifact: {exc}")
                    continue
                write(
                    f"Artifact downloaded: {output_path} · {len(content)} bytes · "
                    f"SHA-256 {digest}"
                )
                continue
            write("Choose one of the displayed task actions.")


    def manage_access_contexts() -> None:
        """Review and audit operator-observed post-access context metadata."""
        if active_engagement is None:
            write("Select an Engagement before managing Access Contexts.")
            return

        methods = (
            "ssh", "rdp", "winrm", "smb", "http", "database",
            "kubernetes", "cloud_console", "local", "other",
        )
        privileges = ("unknown", "user", "administrator", "root", "service", "system")
        states = ("observed", "validated", "expired", "revoked", "inconclusive")

        def select_context() -> Any | None:
            items = list_access_contexts(active_engagement.engagement_id)
            if not items:
                write("No Access Context records exist in this Engagement.")
                return None
            for index, item in enumerate(items, start=1):
                write(
                    f"  {index}. {item.principal} · {item.method} · "
                    f"{item.privilege} · {item.state} · {item.session_id}"
                )
            selected = read("Access Context number: ").strip()
            if not selected.isdigit() or not 1 <= int(selected) <= len(items):
                write("Choose a listed Access Context number.")
                return None
            return items[int(selected) - 1]

        while True:
            items = list_access_contexts(active_engagement.engagement_id)
            write("\nACCESS CONTEXT")
            write(f"Records in this Engagement: {len(items)}")
            write("  1. List Access Context records")
            write("  2. Register observed access metadata")
            write("  3. Change lifecycle state")
            write("  4. Show lifecycle event history")
            write("  0. Back")
            choice = read("Access Context action: ").strip()
            if choice == "0":
                return
            if choice == "1":
                if not items:
                    write("No Access Context records exist in this Engagement.")
                for item in items:
                    write(
                        f"{item.session_id} · {item.principal} · {item.method} · "
                        f"{item.privilege} · {item.state} · asset={item.asset_id or 'none'}"
                    )
                    write(
                        f"  Source: {item.source} · Actor: {item.actor} · "
                        f"Evidence refs: {len(item.evidence_record_ids)}"
                    )
                continue
            if choice == "2":
                principal = _prompt_nonempty(
                    "Principal (for example DOMAIN\\user): ", input_fn=read, output_fn=write
                )
                method = _choose_value(
                    "Access method:", methods, input_fn=read, output_fn=write
                )
                privilege = _choose_value(
                    "Observed privilege:", privileges, input_fn=read, output_fn=write
                )
                source = _prompt_nonempty(
                    "Observation source: ", input_fn=read, output_fn=write
                )
                actor = _prompt_nonempty(
                    "Operator / actor: ", input_fn=read, output_fn=write
                )
                assets = list_assets(active_engagement.engagement_id)
                asset_id = None
                if assets:
                    write("Associate an asset (0 for none):")
                    for index, entry in enumerate(assets, start=1):
                        asset = entry["asset"]
                        write(f"  {index}. {asset.asset_type} · {asset.canonical_value}")
                    selected = read("Asset number: ").strip()
                    if selected.isdigit() and int(selected) > 0:
                        if int(selected) > len(assets):
                            write("Invalid asset selection.")
                            continue
                        asset_id = assets[int(selected) - 1]["asset"].asset_id
                    elif selected != "0":
                        write("Invalid asset selection.")
                        continue
                evidence_raw = read(
                    "Evidence record IDs (comma-separated, optional): "
                ).strip()
                evidence_ids = tuple(
                    item.strip() for item in evidence_raw.split(",") if item.strip()
                )
                note = read("Non-secret operator note (optional): ").strip()
                if any(
                    marker in note.casefold()
                    for marker in ("password", "token", "secret", "private key", "cookie")
                ):
                    write(
                        "The note appears to contain credential material; registration cancelled."
                    )
                    continue
                record = AccessContextRecord(
                    engagement_id=active_engagement.engagement_id,
                    asset_id=asset_id,
                    principal=principal,
                    method=method,
                    privilege=privilege,
                    state="observed",
                    source=source,
                    actor=actor,
                    evidence_record_ids=evidence_ids,
                    context={"operator_note": note} if note else {},
                )
                try:
                    saved = create_access_context(
                        record, reason="Initial operator-observed access context"
                    )
                except (ValueError, RuntimeError) as exc:
                    write(f"Could not register Access Context: {exc}")
                else:
                    write(
                        f"Access Context recorded: {saved.session_id} "
                        f"[{saved.state}]. No live session was opened."
                    )
                continue
            if choice == "3":
                selected = select_context()
                if selected is None:
                    continue
                requested = _choose_value(
                    "New lifecycle state:", states, input_fn=read, output_fn=write
                )
                actor = _prompt_nonempty(
                    "Operator / actor: ", input_fn=read, output_fn=write
                )
                reason = _prompt_nonempty(
                    "Reason for state change: ", input_fn=read, output_fn=write
                )
                try:
                    updated = transition_access_context(
                        active_engagement.engagement_id,
                        selected.session_id,
                        requested,
                        actor=actor,
                        reason=reason,
                    )
                except (ValueError, RuntimeError) as exc:
                    write(f"Access Context transition rejected: {exc}")
                else:
                    write(f"Access Context state is now {updated.state}.")
                continue
            if choice == "4":
                selected = select_context()
                if selected is None:
                    continue
                events = list_access_context_events(
                    active_engagement.engagement_id, selected.session_id
                )
                for event in events:
                    previous = event["from_state"] or "created"
                    write(
                        f"{event['created_at']} · {previous} → {event['to_state']} · "
                        f"{event['actor']} · {event['reason']}"
                    )
                continue
            write("Choose one of the displayed actions.")

    def manage_findings() -> None:
        if active_engagement is None:
            write("Select an Engagement before reviewing findings.")
            return

        statuses = ("new", "confirmed", "false_positive", "accepted", "fixed")

        def matching_network_services(finding: Any) -> list[tuple[str, str]]:
            """Return only exact IP/port/protocol service identity matches."""
            import ipaddress
            from urllib.parse import urlsplit

            host = finding.host
            port = finding.port
            protocol = finding.raw.get("protocol")
            if finding.matched_at:
                try:
                    parsed = urlsplit(finding.matched_at)
                    if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                        host = parsed.hostname
                        port = port or parsed.port or (
                            443 if parsed.scheme.lower() == "https" else 80
                        )
                        protocol = "tcp"
                except ValueError:
                    pass
            if not isinstance(host, str) or not isinstance(port, int):
                return []
            if protocol not in {"tcp", "udp"}:
                return []
            try:
                address = ipaddress.ip_address(host.strip("[]")).compressed
            except ValueError:
                return []
            endpoint_host = f"[{address}]" if ":" in address else address
            endpoint = f"{protocol}://{endpoint_host}:{port}"
            matches = []
            for item in list_assets(active_engagement.engagement_id):
                asset = item["asset"]
                if asset.asset_type == "network_service" and asset.canonical_value == endpoint:
                    matches.append((asset.asset_id, endpoint))
            return matches

        def select_finding(prompt: str) -> Any | None:
            records = get_engagement_findings(active_engagement.engagement_id)
            if not records:
                write("No findings are recorded for this Engagement.")
                return None
            for index, record in enumerate(records, start=1):
                finding = record.finding
                location = finding.host or "unknown host"
                if finding.port is not None:
                    location += f":{finding.port}"
                write(
                    f"  {index}. [{record.status}] {finding.severity or 'unknown'} · "
                    f"{finding.title} · {location} · "
                    f"seen {record.occurrence_count} time(s)"
                )
            selected = read(prompt).strip()
            if not selected.isdigit() or not 1 <= int(selected) <= len(records):
                write("Choose a listed finding number.")
                return None
            return records[int(selected) - 1]

        while True:
            records = get_engagement_findings(active_engagement.engagement_id)
            write("\nFINDINGS")
            write(f"Findings in this Engagement: {len(records)}")
            write("  1. List findings")
            write("  2. Show finding details")
            write("  3. Change finding status")
            write("  4. Show finding event history")
            write("  0. Back")
            choice = read("Finding action: ").strip()
            if choice == "0":
                return
            if choice == "1":
                if not records:
                    write("No findings are recorded for this Engagement.")
                for index, record in enumerate(records, start=1):
                    finding = record.finding
                    location = finding.host or "unknown host"
                    if finding.port is not None:
                        location += f":{finding.port}"
                    write(
                        f"{index}. [{record.status}] {finding.severity or 'unknown'} · "
                        f"{finding.title} · {location} · "
                        f"occurrences {record.occurrence_count}"
                    )
                continue
            if choice == "2":
                record = select_finding("Finding number for details: ")
                if record is None:
                    continue
                finding = record.finding
                write(f"Finding ID: {record.finding_id}")
                write(f"Title: {finding.title}")
                write(f"Status: {record.status}")
                write(f"Severity: {finding.severity or 'Not provided'}")
                write(f"Source: {finding.source}")
                write(f"Target: {finding.host or 'Not provided'}")
                write(f"Port: {finding.port or 'Not provided'}")
                service_matches = matching_network_services(finding)
                if service_matches:
                    write("Exact network service asset matches:")
                    for _asset_id, endpoint in service_matches:
                        write(f"  {endpoint}")
                else:
                    write(
                        "Network service asset: no exact match "
                        "(requires IP address, port and TCP/UDP protocol evidence)."
                    )
                write(f"Description: {finding.description or 'Not provided'}")
                write(f"CVE: {', '.join(finding.cve_ids) or 'None'}")
                write(f"CWE: {', '.join(finding.cwe_ids) or 'None'}")
                write(f"References: {', '.join(finding.references) or 'None'}")
                write(f"First seen: {record.first_seen}")
                write(f"Last seen: {record.last_seen}")
                write(f"Occurrences: {record.occurrence_count}")
                write(f"Last report ID: {record.last_report_id}")
                read("Press Enter to return: ")
                continue
            if choice == "3":
                record = select_finding("Finding number to update: ")
                if record is None:
                    continue
                status = _choose_value(
                    "New finding status:",
                    statuses,
                    input_fn=read,
                    output_fn=write,
                )
                actor = _prompt_nonempty(
                    "Changed by/operator: ", input_fn=read, output_fn=write
                )
                note = read("Audit note (optional): ").strip() or None
                if read("Type UPDATE to confirm: ").strip() != "UPDATE":
                    write("Finding status change cancelled.")
                    continue
                try:
                    update_finding_status(
                        active_engagement.engagement_id,
                        record.finding_id,
                        status,
                        actor=actor,
                        note=note,
                    )
                except ValueError as exc:
                    write(f"Finding status update rejected: {exc}")
                    continue
                write(f"Finding status updated to {status}.")
                continue
            if choice == "4":
                record = select_finding("Finding number for event history: ")
                if record is None:
                    continue
                events = list_finding_events(
                    active_engagement.engagement_id, record.finding_id
                )
                if not events:
                    write("No lifecycle events are recorded for this finding.")
                for event in events:
                    previous = event.from_status or "—"
                    write(
                        f"#{event.event_id} {previous} → {event.to_status} · "
                        f"{event.actor} · {event.created_at}"
                    )
                    if event.note:
                        write(f"  Note: {event.note}")
                read("Press Enter to return: ")
                continue
            write("Choose one of the displayed finding actions.")

    def manage_recommendations() -> None:
        if active_engagement is None:
            write("Select an Engagement before reviewing recommendations.")
            return

        statuses = ("suggested", "executed", "inconclusive", "completed")

        def select_recommendation(prompt: str) -> Any | None:
            records = get_engagement_recommendations(active_engagement.engagement_id)
            if not records:
                write("No recommendations are recorded for this Engagement.")
                return None
            for index, record in enumerate(records, start=1):
                item = record.recommendation
                write(
                    f"  {index}. [{item.status}] {item.priority} · {item.objective} · "
                    f"{item.target} · {item.tool}"
                )
            selected = read(prompt).strip()
            if not selected.isdigit() or not 1 <= int(selected) <= len(records):
                write("Choose a listed recommendation number.")
                return None
            return records[int(selected) - 1]

        while True:
            records = get_engagement_recommendations(active_engagement.engagement_id)
            write("\nRECOMMENDATIONS")
            write(f"Recommendations in this Engagement: {len(records)}")
            write("  1. List recommendations")
            write("  2. Show recommendation details")
            write("  3. Change recommendation status")
            write("  0. Back")
            choice = read("Recommendation action: ").strip()
            if choice == "0":
                return
            if choice == "1":
                if not records:
                    write("No recommendations are recorded for this Engagement.")
                for index, record in enumerate(records, start=1):
                    item = record.recommendation
                    write(
                        f"{index}. [{item.status}] {item.priority} · "
                        f"{item.objective} · {item.target} · {item.tool} · "
                        f"occurrences {record.occurrence_count}"
                    )
                continue
            if choice == "2":
                record = select_recommendation("Recommendation number for details: ")
                if record is None:
                    continue
                item = record.recommendation
                write(f"Recommendation ID: {record.recommendation_id}")
                write(f"Status: {item.status}")
                write(f"Priority: {item.priority}")
                write(f"Reason: {item.reason}")
                write(f"Target: {item.target}")
                write(f"Objective: {item.objective}")
                write(f"Tool: {item.tool}")
                write(f"Command guidance: {item.command}")
                write(f"Expected evidence: {item.expected_evidence}")
                write(f"Next action: {item.next_action}")
                write(f"Missing data: {', '.join(item.missing_data) or 'None'}")
                write(
                    f"Knowledge references: "
                    f"{', '.join(item.knowledge_base_refs) or 'None'}"
                )
                write(f"First seen: {record.first_seen}")
                write(f"Last seen: {record.last_seen}")
                write(f"Occurrences: {record.occurrence_count}")
                write(f"Last report ID: {record.last_report_id}")
                read("Press Enter to return: ")
                continue
            if choice == "3":
                record = select_recommendation("Recommendation number to update: ")
                if record is None:
                    continue
                status = _choose_value(
                    "New recommendation status:",
                    statuses,
                    input_fn=read,
                    output_fn=write,
                )
                if read("Type UPDATE to confirm: ").strip() != "UPDATE":
                    write("Recommendation status change cancelled.")
                    continue
                try:
                    update_recommendation_status(
                        record.recommendation_id,
                        status,
                        active_engagement.engagement_id,
                    )
                except ValueError as exc:
                    write(f"Recommendation status update rejected: {exc}")
                    continue
                write(f"Recommendation status updated to {status}.")
                continue
            write("Choose one of the displayed recommendation actions.")

    def manage_analysis() -> None:
        import contextlib
        import io

        from vre.main import _analyze

        write("\nSCAN ANALYSIS")
        write("  1. Analyze a scanner output file")
        write("  2. Paste scanner output")
        write("  0. Back")
        mode = read("Input method: ").strip()
        if mode == "0":
            return
        if mode not in {"1", "2"}:
            write("Choose 1, 2 or 0.")
            return

        formats = (
            "auto", "source_code", "nmap", "nmap_xml", "nmap_grepable",
            "nessus_xml", "zap_xml", "nuclei_jsonl", "nuclei_json",
            "nuclei_text", "sarif", "trivy_json", "sqlmap_text",
            "whatweb_json", "masscan_json", "openvas_xml", "nikto_text",
            "burp_xml", "grype_json", "osv_scanner_json",
            "cyclonedx_json", "spdx_json", "json",
        )
        if mode == "1":
            input_name = _prompt_nonempty(
                "Scanner output file path: ", input_fn=read, output_fn=write
            )
            raw_text = None
        else:
            input_name = "interactive paste"
            write(
                "Paste the complete scanner output. "
                "Enter .end on a separate line when finished."
            )
            pasted_lines: list[str] = []
            while True:
                line = read("")
                if line.strip() == ".end":
                    break
                pasted_lines.append(line + "\n")
            raw_text = "".join(pasted_lines)

        input_format = _choose_value(
            "Select the scanner format (Auto-detect is recommended):",
            formats,
            input_fn=read,
            output_fn=write,
        )
        engagement_id = None
        if active_engagement is not None and active_engagement.status == "active":
            attach = read(
                f"Attach this report to '{active_engagement.name}'? [Y/n]: "
            ).strip().casefold()
            if attach not in {"n", "no"}:
                engagement_id = active_engagement.engagement_id
        enrich = (
            read("Run online CVE/service/component enrichment? [Y/n]: ")
            .strip()
            .casefold() not in {"n", "no"}
        )
        store = (
            read("Save the report in local history? [Y/n]: ")
            .strip()
            .casefold() not in {"n", "no"}
        )
        as_json = (
            read("Display the full JSON report? [y/N]: ").strip().casefold()
            in {"y", "yes"}
        )

        stdout_buffer = io.StringIO()
        stderr_buffer = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout_buffer),
            contextlib.redirect_stderr(stderr_buffer),
        ):
            result = _analyze(
                input_name,
                input_format,
                None,
                as_json,
                enrich,
                store,
                False,
                engagement_id,
                raw_text,
            )
        for stream in (stdout_buffer, stderr_buffer):
            for line in stream.getvalue().splitlines():
                write(line)
        if result == 0:
            write("Analysis completed.")
        else:
            write(f"Analysis failed (exit code {result}).")

    def manage_knowledge_base() -> None:
        from vre.knowledge_base import KnowledgeBase, KnowledgeBaseError

        try:
            knowledge_base = KnowledgeBase()
        except KnowledgeBaseError as exc:
            write(f"Knowledge Base is unavailable: {exc}")
            return

        def show_article(article: Any) -> None:
            write(f"\n{article.title}")
            write(f"KB ID: {article.kb_id or 'index'}")
            write(f"Category: {article.category}")
            write(f"Status: {article.status}")
            write(f"Path: {article.path}")
            if article.tags:
                write(f"Tags: {', '.join(article.tags)}")
            write("")
            write(article.content.rstrip())
            while True:
                write("\n  S. Show source records")
                write("  0. Back to Knowledge Base")
                action = read("Article action: ").strip().casefold()
                if action == "0":
                    return
                if action == "s":
                    sources = knowledge_base.sources(article.kb_id or article.path)
                    if not sources:
                        write("No source records are declared for this article.")
                    for index, source in enumerate(sources, start=1):
                        write(f"  {index}. {source.get('title', 'Untitled source')}")
                        write(
                            f"     Publisher: {source.get('publisher', 'Not provided')} "
                            f"| Type: {source.get('source_type', 'Not provided')}"
                        )
                        write(f"     URL: {source.get('url', 'Not provided')}")
                        write(
                            f"     Accessed: {source.get('accessed', 'Not provided')} "
                            f"| Reliability: {source.get('reliability', 'Not provided')}"
                        )
                    read("Press Enter to return to the article: ")
                    continue
                write("Choose S or 0.")

        def choose_article(articles: list[Any]) -> None:
            if not articles:
                write("No articles are available in this selection.")
                return
            for index, article in enumerate(articles, start=1):
                write(
                    f"  {index}. {article.title} "
                    f"[{article.status}] · {article.kb_id or article.path}"
                )
            selected = read("Article number (0 to cancel): ").strip()
            if selected == "0":
                return
            if selected.isdigit() and 1 <= int(selected) <= len(articles):
                show_article(articles[int(selected) - 1])
            else:
                write("Choose one of the listed article numbers.")

        while True:
            write("\nKNOWLEDGE BASE")
            write("  1. Browse categories")
            write("  2. Search articles")
            write("  3. Open article by KB ID or relative path")
            write("  4. Validate corpus metadata and local links")
            write("  0. Back")
            choice = read("Knowledge Base action: ").strip()
            try:
                if choice == "0":
                    return
                if choice == "1":
                    categories = knowledge_base.categories()
                    if not categories:
                        write("No Knowledge Base categories were found.")
                        continue
                    for index, category in enumerate(categories, start=1):
                        write(
                            f"  {index}. {category['name']} "
                            f"({category['article_count']} articles)"
                        )
                    selected = read("Category number (0 to cancel): ").strip()
                    if selected == "0":
                        continue
                    if not selected.isdigit() or not 1 <= int(selected) <= len(categories):
                        write("Choose one of the listed category numbers.")
                        continue
                    category_path = categories[int(selected) - 1]["path"]
                    articles = [
                        article for article in knowledge_base.articles()
                        if article.path.startswith(category_path + "/")
                        and article.path.rsplit("/", 1)[-1] not in {"README.md", "KB-INDEX.md"}
                    ]
                    choose_article(articles)
                    continue
                if choice == "2":
                    query = _prompt_nonempty(
                        "Search terms: ", input_fn=read, output_fn=write
                    )
                    category = read(
                        "Category filter (Enter for all categories): "
                    ).strip() or None
                    tag = read("Tag filter (Enter for any tag): ").strip() or None
                    results = knowledge_base.search(
                        query, category=category, tag=tag, limit=20
                    )
                    if not results:
                        write("No matching Knowledge Base articles.")
                        continue
                    for index, result in enumerate(results, start=1):
                        write(
                            f"  {index}. {result['title']} "
                            f"[{result['status']}] · {result['kb_id'] or result['path']}"
                        )
                        write(f"     {result['snippet']}")
                    selected = read("Article number (0 to cancel): ").strip()
                    if selected == "0":
                        continue
                    if not selected.isdigit() or not 1 <= int(selected) <= len(results):
                        write("Choose one of the listed article numbers.")
                        continue
                    show_article(knowledge_base.show(
                        results[int(selected) - 1]["kb_id"]
                        or results[int(selected) - 1]["path"]
                    ))
                    continue
                if choice == "3":
                    identifier = _prompt_nonempty(
                        "KB ID or article path: ", input_fn=read, output_fn=write
                    )
                    show_article(knowledge_base.show(identifier))
                    continue
                if choice == "4":
                    errors = knowledge_base.validate()
                    if not errors:
                        write(
                            f"Knowledge Base validation passed "
                            f"({len(knowledge_base.articles())} Markdown documents checked)."
                        )
                    else:
                        write(f"Knowledge Base validation found {len(errors)} issue(s):")
                        for item in errors[:50]:
                            write(f"  {item['path']}: {item['error']}")
                        if len(errors) > 50:
                            write(f"  ... and {len(errors) - 50} more issue(s).")
                    continue
                write("Choose one of the displayed Knowledge Base actions.")
            except KnowledgeBaseError as exc:
                write(f"Knowledge Base operation failed: {exc}")

    def manage_operations() -> None:
        import json
        from uuid import uuid4

        from vre.core.evidence_resolver import resolve_core_evidence_sources
        from vre.core.operations import build_operation_plan, list_core_operations
        from vre.core.task_handoff import handoff_core_operation_plan
        from vre.storage import (
            get_core_operation_plan,
            get_kubernetes_assessment_analysis,
            list_core_operation_plans,
            list_core_operation_task_results,
            list_core_task_artifact_reviews,
            resolve_core_task_artifact_evidence,
            review_core_task_artifact,
            save_core_operation_plan,
        )

        if active_engagement is None:
            write("Select an active Engagement before using Operations.")
            return
        if active_engagement.status != "active":
            write("Operations require an active Engagement.")
            return

        def choose_plan(plans: list[dict[str, Any]]) -> dict[str, Any] | None:
            if not plans:
                write("No saved operation plans are available.")
                return None
            for index, item in enumerate(plans, start=1):
                write(
                    f"  {index}. {item['operation_id']} · {item['entry_point']} · "
                    f"{item['created_at']} · {item['plan'].get('status', 'unknown')}"
                )
            selected = read("Plan number: ").strip()
            if not selected.isdigit() or not 1 <= int(selected) <= len(plans):
                write("Choose a listed plan number.")
                return None
            return plans[int(selected) - 1]

        while True:
            write("\nOPERATIONS")
            write("  1. Browse operation catalog")
            write("  2. Build and save an operation plan")
            write("  3. View plan history")
            write("  4. Inspect Task results and artifact integrity")
            write("  5. Hand off a ready plan to Task Manager")
            write("  6. Review artifact history")
            write("  7. Review a Task artifact")
            write("  8. Discover from an assessment entry point")
            write("  0. Back")
            choice = read("Operations action: ").strip()
            if choice == "0":
                return
            try:
                if choice == "8":
                    from vre.core.discovery import build_assessment_discovery_plan

                    entry_point_type = _choose_value(
                        "Select the supplied entry-point type:",
                        (
                            "ip_address", "network", "hostname", "domain", "url",
                            "source_repository", "source_archive", "sbom_document",
                            "k8s_cluster", "k8s_node", "k8s_namespace",
                            "k8s_workload", "k8s_pod", "k8s_service",
                        ),
                        input_fn=read,
                        output_fn=write,
                    )
                    discovery = build_assessment_discovery_plan(
                        entry_point_type=entry_point_type,
                        assessment_profile=active_engagement.assessment_profile,
                    )
                    write(
                        f"Discovery candidates: {len(discovery['candidates'])} "
                        f"· profile={discovery['assessment_profile']}"
                    )
                    write(
                        "Discovery is advisory. Scope and action policy are evaluated "
                        "separately; no Task is created and no tool is executed."
                    )
                    if not discovery["candidates"]:
                        write("No Core operation is registered for this entry point.")
                        continue
                    for index, item in enumerate(discovery["candidates"], start=1):
                        write(
                            f"  {index}. {item['title']} [{item['status']}] "
                            f"· {item['operation_id']}"
                        )
                        write(
                            "     Entry-point match: "
                            + ", ".join(item["matched_entry_points"])
                            + f" · Domain: {item['domain']} · Phase: {item['phase']}"
                        )
                    selectable = [
                        item for item in discovery["candidates"]
                        if item["status"] == "candidate"
                    ]
                    if not selectable:
                        write("No candidate is compatible with the active assessment profile.")
                        continue
                    selected = read("Candidate number to prepare (0 to cancel): ").strip()
                    if selected == "0":
                        continue
                    if not selected.isdigit() or not 1 <= int(selected) <= len(
                        discovery["candidates"]
                    ):
                        write("Choose a listed candidate number.")
                        continue
                    selected_candidate = discovery["candidates"][int(selected) - 1]
                    if selected_candidate["status"] != "candidate":
                        write("This operation is incompatible with the active profile.")
                        continue
                    operation = next(
                        item for item in list_core_operations()
                        if item["operation_id"] == selected_candidate["operation_id"]
                    )
                    entry_point = str(selected_candidate["matched_entry_points"][0])
                    inputs: dict[str, Any] = {}
                    for requirement in operation["prerequisites"]:
                        if requirement["kind"] == "input":
                            value = read(
                                f"{requirement['description']} "
                                f"({requirement['key']}): "
                            ).strip()
                            if value:
                                inputs[str(requirement["key"])] = value
                    verified = resolve_core_evidence_sources(
                        active_engagement.engagement_id,
                        [],
                        load_kubernetes_analysis=get_kubernetes_assessment_analysis,
                    )
                    reviewed = resolve_core_task_artifact_evidence(
                        active_engagement.engagement_id
                    )
                    for category, record in reviewed.items():
                        current = verified.setdefault(
                            category,
                            {"resolver": "combined_verified_sources", "sources": []},
                        )
                        current["sources"].extend(record["sources"])
                    plan = build_operation_plan(
                        engagement=active_engagement.model_dump(mode="json"),
                        operation_id=str(selected_candidate["operation_id"]),
                        entry_point=entry_point,
                        inputs=inputs,
                        evidence=(),
                        verified_evidence=verified,
                    )
                    stored = save_core_operation_plan(
                        active_engagement.engagement_id,
                        request={
                            "origin": "assessment_discovery",
                            "entry_point_type": entry_point_type,
                            "operation_id": selected_candidate["operation_id"],
                            "entry_point": entry_point,
                            "inputs": inputs,
                        },
                        plan=plan,
                        created_by="operator",
                    )
                    write(f"Saved Discovery plan: {stored['plan_id']}")
                    write(f"Integrity SHA-256: {stored['plan_sha256']}")
                    write(f"Plan status: {plan.get('status', 'unknown')}")
                    write(
                        "The immutable plan is saved; Task Manager handoff remains "
                        "a separate operator decision."
                    )
                    continue

                if choice == "1":
                    operations = list_core_operations()
                    for index, item in enumerate(operations, start=1):
                        write(f"  {index}. {item['title']} [{item['operation_id']}]")
                        write(
                            f"     Domain: {item['domain']} · Phase: {item['phase']} · "
                            f"Action: {item['action_category']}"
                        )
                        write(f"     {item['summary']}")
                        write("     Entry points: " + ", ".join(item["entry_points"]))
                        for requirement in item["prerequisites"]:
                            write(
                                f"     Requires {requirement['kind']}: "
                                f"{requirement['key']} — {requirement['description']}"
                            )
                    continue

                if choice == "2":
                    operations = list_core_operations()
                    for index, item in enumerate(operations, start=1):
                        write(f"  {index}. {item['title']} [{item['operation_id']}]")
                    selected = read("Operation number: ").strip()
                    if not selected.isdigit() or not 1 <= int(selected) <= len(operations):
                        write("Choose a listed operation number.")
                        continue
                    operation = operations[int(selected) - 1]
                    entry_point = _choose_value(
                        "Select the assessment entry point:",
                        tuple(operation["entry_points"]),
                        input_fn=read,
                        output_fn=write,
                    )
                    inputs: dict[str, Any] = {}
                    for requirement in operation["prerequisites"]:
                        if requirement["kind"] == "input":
                            value = read(
                                f"{requirement['description']} "
                                f"({requirement['key']}; Enter to leave missing): "
                            ).strip()
                            if value:
                                inputs[requirement["key"]] = value
                    raw_sources = read(
                        "Trusted evidence source records as JSON list (Enter for none): "
                    ).strip()
                    evidence_sources = json.loads(raw_sources or "[]")
                    if not isinstance(evidence_sources, list) or any(
                        not isinstance(item, dict) for item in evidence_sources
                    ):
                        raise ValueError("Evidence sources must be a JSON list of objects.")
                    raw_claims = read(
                        "Unverified evidence claims as JSON string list (Enter for none): "
                    ).strip()
                    evidence_claims = json.loads(raw_claims or "[]")
                    if not isinstance(evidence_claims, list) or any(
                        not isinstance(item, str) for item in evidence_claims
                    ):
                        raise ValueError("Evidence claims must be a JSON list of strings.")
                    verified = resolve_core_evidence_sources(
                        active_engagement.engagement_id,
                        evidence_sources,
                        load_kubernetes_analysis=get_kubernetes_assessment_analysis,
                    )
                    reviewed = resolve_core_task_artifact_evidence(
                        active_engagement.engagement_id
                    )
                    for category, record in reviewed.items():
                        current = verified.setdefault(
                            category,
                            {"resolver": "combined_verified_sources", "sources": []},
                        )
                        current["sources"].extend(record["sources"])
                    plan = build_operation_plan(
                        engagement=active_engagement.model_dump(mode="json"),
                        operation_id=operation["operation_id"],
                        entry_point=entry_point,
                        inputs=inputs,
                        evidence=evidence_claims,
                        verified_evidence=verified,
                    )
                    stored = save_core_operation_plan(
                        active_engagement.engagement_id,
                        request={
                            "operation_id": operation["operation_id"],
                            "entry_point": entry_point,
                            "inputs": inputs,
                            "evidence": evidence_claims,
                            "evidence_sources": evidence_sources,
                        },
                        plan=plan,
                        created_by="operator",
                    )
                    write(f"Saved plan: {stored['plan_id']}")
                    write(f"Integrity SHA-256: {stored['plan_sha256']}")
                    write(f"Plan status: {plan.get('status', 'unknown')}")
                    missing = plan.get("missing_prerequisites", [])
                    write("Missing prerequisites:")
                    if missing:
                        for item in missing:
                            write(
                                f"  - {item.get('kind')}: {item.get('key')} — "
                                f"{item.get('description')}"
                            )
                    else:
                        write("  None")
                    for item in plan.get("suggested_branches", []):
                        write(
                            f"Suggested prerequisite operation: {item.get('title')} "
                            f"[{item.get('operation_id')}]"
                        )
                    for claim in plan.get("unverified_evidence_claims", []):
                        if isinstance(claim, dict):
                            write(
                                "Unverified evidence claim (not accepted): "
                                f"{claim.get('key')} — {claim.get('reason')}"
                            )
                    continue

                if choice == "3":
                    selected_plan = choose_plan(
                        list_core_operation_plans(active_engagement.engagement_id, limit=100)
                    )
                    if selected_plan is not None:
                        write(json.dumps(selected_plan, ensure_ascii=False, indent=2, default=str))
                    continue

                if choice == "4":
                    selected_plan = choose_plan(
                        list_core_operation_plans(active_engagement.engagement_id, limit=100)
                    )
                    if selected_plan is None:
                        continue
                    results = list_core_operation_task_results(
                        active_engagement.engagement_id, str(selected_plan["plan_id"])
                    )
                    if not results:
                        write("No Task results are linked to this plan.")
                    for result in results:
                        write(
                            f"Task {result['task_id']} · {result['status']} · "
                            f"{result['target']} · {result['tool_id']}"
                        )
                        write(f"Result provenance: {result['result_provenance_status']}")
                        for artifact in result["artifacts"]:
                            write(
                                f"  Artifact {artifact['artifact_id']} · {artifact['name']} "
                                "· SHA-256 verified"
                            )
                        write("Evidence eligible: no — semantic operator review is required.")
                        if result.get("error"):
                            write(f"  Error: {result['error']}")
                    continue

                if choice == "5":
                    selected_plan = choose_plan(
                        list_core_operation_plans(active_engagement.engagement_id, limit=100)
                    )
                    if selected_plan is None:
                        continue
                    stored = get_core_operation_plan(
                        active_engagement.engagement_id, str(selected_plan["plan_id"])
                    )
                    if stored is None:
                        write("Selected plan could not be loaded.")
                        continue
                    saved_request = stored.get("request", {})
                    saved_inputs = (
                        saved_request.get("inputs", {})
                        if isinstance(saved_request, dict) else {}
                    )
                    operation_metadata = next(
                        item for item in list_core_operations()
                        if item["operation_id"] == stored["operation_id"]
                    )
                    domain = str(operation_metadata["domain"])
                    target_key = {
                        "network": "target",
                        "web_api": "base_url",
                        "source": "source_ref",
                    }.get(domain)
                    default_target = (
                        str(saved_inputs.get(target_key, ""))
                        if isinstance(saved_inputs, dict) and target_key else ""
                    )
                    target = (
                        read(f"Task target [{default_target or 'required'}]: ").strip()
                        or default_target
                    )
                    if not target:
                        write("A Task target is required.")
                        continue
                    tool_id = _prompt_nonempty(
                        "Tool ID from the APTT catalog: ", input_fn=read, output_fn=write
                    )
                    actor = _prompt_nonempty("Created by: ", input_fn=read, output_fn=write)
                    approval = (
                        read("Require operator approval before dispatch? [y/N]: ")
                        .strip().casefold() == "y"
                    )
                    third_party_raw = (
                        read("Is the target a third party? [y/N/Enter unknown]: ")
                        .strip().casefold()
                    )
                    if third_party_raw not in {"", "y", "n"}:
                        write("Enter y, n, or leave blank.")
                        continue
                    third_party = (
                        True if third_party_raw == "y"
                        else False if third_party_raw == "n"
                        else None
                    )
                    idempotency_key = f"aptt-workspace-{uuid4()}"
                    confirmation = read(
                        f"Type HANDOFF to create a Task (not execute it), key {idempotency_key}: "
                    ).strip()
                    if confirmation != "HANDOFF":
                        write("Handoff cancelled.")
                        continue
                    result = handoff_core_operation_plan(
                        engagement_id=active_engagement.engagement_id,
                        engagement=active_engagement,
                        stored_plan=stored,
                        target=target,
                        tool_id=tool_id,
                        idempotency_key=idempotency_key,
                        created_by=actor,
                        approval_required=approval,
                        third_party=third_party,
                    )
                    write(f"Task created: {result['task']['task_id']}")
                    write(f"Task status: {result['task']['status']}")
                    write("Automatic execution: disabled; manage the Task in Task Manager.")
                    continue

                if choice == "6":
                    selected_plan = choose_plan(
                        list_core_operation_plans(active_engagement.engagement_id, limit=100)
                    )
                    if selected_plan is not None:
                        reviews = list_core_task_artifact_reviews(
                            active_engagement.engagement_id, str(selected_plan["plan_id"])
                        )
                        write(json.dumps(reviews, ensure_ascii=False, indent=2, default=str))
                    continue

                if choice == "7":
                    selected_plan = choose_plan(
                        list_core_operation_plans(active_engagement.engagement_id, limit=100)
                    )
                    if selected_plan is None:
                        continue
                    results = list_core_operation_task_results(
                        active_engagement.engagement_id, str(selected_plan["plan_id"])
                    )
                    artifacts = [a for result in results for a in result["artifacts"]]
                    if not artifacts:
                        write("This plan has no integrity-verified Task artifacts to review.")
                        continue
                    for index, artifact in enumerate(artifacts, start=1):
                        write(
                            f"  {index}. {artifact['name']} · {artifact['artifact_id']} · "
                            "SHA-256 verified"
                        )
                    selected = read("Artifact number: ").strip()
                    if not selected.isdigit() or not 1 <= int(selected) <= len(artifacts):
                        write("Choose a listed artifact number.")
                        continue
                    artifact = artifacts[int(selected) - 1]
                    decision = _choose_value(
                        "Review decision:", ("accepted", "rejected"),
                        input_fn=read, output_fn=write,
                    )
                    evidence_category = None
                    allowed_categories: tuple[str, ...] = ()
                    if decision == "accepted":
                        operation = next(
                            item for item in list_core_operations()
                            if item["operation_id"] == selected_plan["operation_id"]
                        )
                        allowed_categories = tuple(operation["expected_evidence"])
                        evidence_category = _choose_value(
                            "Evidence category to grant:", allowed_categories,
                            input_fn=read, output_fn=write,
                        )
                    actor = _prompt_nonempty(
                        "Reviewer: ", input_fn=read, output_fn=write
                    )
                    rationale = _prompt_nonempty(
                        "Review rationale: ", input_fn=read, output_fn=write
                    )
                    if read("Type REVIEW to append this review: ").strip() != "REVIEW":
                        write("Artifact review cancelled.")
                        continue
                    review = review_core_task_artifact(
                        active_engagement.engagement_id,
                        str(selected_plan["plan_id"]),
                        str(artifact["artifact_id"]),
                        decision=decision,
                        evidence_category=evidence_category,
                        allowed_categories=allowed_categories,
                        actor=actor,
                        rationale=rationale,
                    )
                    write(f"Review recorded: {review['review_id']}")
                    write(
                        "Reviewed evidence is reusable only while its lineage and "
                        "integrity remain valid."
                    )
                    continue

                write("Choose one of the displayed Operations actions.")
            except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
                write(f"Operation could not be completed: {exc}")

    def browse_timeline() -> None:
        import json

        if active_engagement is None:
            write("Select an active Engagement before opening its Timeline.")
            return
        limit = 50
        while True:
            events = get_engagement_timeline(
                active_engagement.engagement_id, limit=limit
            )
            write("\nENGAGEMENT TIMELINE")
            write(f"Recent events: {len(events)} (limit {limit})")
            if not events:
                write("No timeline events are recorded for this Engagement.")
            for index, event in enumerate(events, start=1):
                write(
                    f"  {index}. {event.occurred_at} · {event.event_type} · "
                    f"{event.summary} · {event.actor}"
                )
            write("  1. Refresh event list")
            write("  2. Show event details")
            write("  3. Change event limit")
            write("  0. Back")
            choice = read("Timeline action: ").strip()
            if choice == "0":
                return
            if choice == "1":
                continue
            if choice == "2":
                selected = read("Event number for details: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(events):
                    write("Choose a listed event number.")
                    continue
                event = events[int(selected) - 1]
                write(f"Event ID: {event.event_id}")
                write(f"Occurred at: {event.occurred_at}")
                write(f"Type: {event.event_type}")
                write(f"Entity: {event.entity_type} / {event.entity_id}")
                write(f"Actor: {event.actor}")
                write(f"Summary: {event.summary}")
                write("Details:")
                write(json.dumps(event.details, ensure_ascii=False, indent=2, default=str))
                read("Press Enter to return to the Timeline: ")
                continue
            if choice == "3":
                raw_limit = read("Maximum events to show (1–500): ").strip()
                if not raw_limit.isdigit() or not 1 <= int(raw_limit) <= 500:
                    write("Enter a whole number from 1 to 500.")
                    continue
                limit = int(raw_limit)
                continue
            write("Choose one of the displayed Timeline actions.")

    def browse_tools() -> None:
        async def inspect_tool_availability(tool_id: str) -> None:
            adapters = {
                "nmap": ("vre.tools.nmap", "NmapAdapter"),
                "subfinder": ("vre.tools.subfinder", "SubfinderAdapter"),
                "httpx": ("vre.tools.httpx", "HttpxAdapter"),
                "dnsx": ("vre.tools.dnsx", "DnsxAdapter"),
            }
            adapter_spec = adapters.get(tool_id)
            if adapter_spec is None:
                write("This catalog entry has no executable availability probe.")
                return
            try:
                import importlib

                module = importlib.import_module(adapter_spec[0])
                adapter_type = getattr(module, adapter_spec[1])
                availability = await adapter_type().detect()
            except Exception as exc:
                write(
                    f"Availability check failed: {type(exc).__name__}: {exc}"
                )
                return
            state = "AVAILABLE" if availability.available else "MISSING"
            write(f"Local tool status: {state}")
            if availability.version:
                write(f"Version: {availability.version}")
            if availability.executable_path:
                write(f"Executable: {availability.executable_path}")
            if availability.version_supported is False:
                write("Compatibility: detected version is below the supported minimum.")
            elif availability.version_supported is None and availability.available:
                write("Compatibility: version requirement could not be verified.")
            write(f"Details: {availability.reason}")

        while True:
            write("\nTOOL CATALOG")
            query = read(
                "Search name, ID, domain, action, platform or import format "
                "(Enter for all, 0 to return): "
            ).strip().casefold()
            if query == "0":
                return
            tools = registry.list()
            if query:
                tools = [
                    item
                    for item in tools
                    if query in item.display_name.casefold()
                    or query in item.tool_id.casefold()
                    or any(query in value for value in item.domains)
                    or any(query in value for value in item.actions)
                    or any(query in value for value in item.supported_platforms)
                    or any(query in value.casefold() for value in item.import_formats)
                ]
            if not tools:
                write("No matching tools. Try another search.")
                continue
            for index, item in enumerate(tools, start=1):
                state = (
                    "EXECUTABLE"
                    if item.execution_adapter
                    else item.integration_level.replace("_", " ").upper()
                )
                write(
                    f"  {index}. {item.display_name} [{state}] "
                    f"— {', '.join(item.domains)}"
                )
            write(
                f"{len(tools)} matching capabilities. "
                "Catalog presence does not imply execution support."
            )
            choice = read("Tool number for details, S to search again, Enter to return: ")
            if choice.casefold() == "s":
                continue
            if choice.isdigit() and 1 <= int(choice) <= len(tools):
                item = tools[int(choice) - 1]
                write(f"\n{item.display_name} ({item.tool_id})")
                write(f"Integration: {item.integration_level}")
                write(f"Execution adapter: {'yes' if item.execution_adapter else 'no'}")
                write(f"Domains: {', '.join(item.domains)}")
                write(f"Actions: {', '.join(item.actions)}")
                write(f"Platforms: {', '.join(item.supported_platforms)}")
                write(f"Import formats: {', '.join(item.import_formats) or 'None'}")
                write(f"Output formats: {', '.join(item.output_formats) or 'Not declared'}")
                write(f"Notes: {item.notes or 'No additional notes.'}")
                executable_task_tools = {"nmap", "subfinder", "httpx", "dnsx"}
                can_prepare_task = (
                    item.tool_id in executable_task_tools and item.execution_adapter
                )
                if can_prepare_task:
                    write(f"  E. Prepare a {item.display_name} execution task")
                can_check_availability = item.tool_id in {
                    "nmap", "subfinder", "httpx", "dnsx"
                } and item.execution_adapter
                if can_check_availability:
                    write("  C. Check local installation and version")
                actions = []
                if can_prepare_task:
                    actions.append("E to prepare a task")
                if can_check_availability:
                    actions.append("C to check local availability")
                detail_action = read(
                    "Press Enter to return to the catalog"
                    + (f" or {' / '.join(actions)}: " if actions else ": ")
                ).strip().casefold()
                if detail_action == "c" and can_check_availability:
                    asyncio.run(inspect_tool_availability(item.tool_id))
                    read("Press Enter to return to the catalog: ")
                    continue
                if detail_action == "e" and item.tool_id == "nmap" and can_prepare_task:
                    if active_engagement is None:
                        write("Select an active Engagement before preparing an execution task.")
                        return
                    from uuid import uuid4

                    from vre.core.tasks import TaskStatus
                    from vre.storage import create_task

                    target = _prompt_nonempty(
                        "Target IP, CIDR or DNS hostname: ", input_fn=read, output_fn=write
                    )
                    from vre.tools.nmap import NmapAdapter

                    adapter = NmapAdapter()
                    profile = _choose_value(
                        "Nmap discovery profile",
                        (
                            "quick_tcp", "top_tcp", "syn_tcp", "full_tcp",
                            "os_detection", "nse", "top_udp", "common_udp", "tcp_udp",
                        ),
                        input_fn=read,
                        output_fn=write,
                    )
                    try:
                        target = adapter.normalize_target(target)
                        adapter.build_command(
                            target=target, options={"profile": profile}
                        )
                    except ValueError as exc:
                        write(f"Unsupported Nmap target or profile: {exc}")
                        read("Press Enter to return to the catalog: ")
                        continue
                    actor = _prompt_nonempty(
                        "Operator: ", input_fn=read, output_fn=write
                    )
                    third_party_value = _choose_value(
                        "Is this target a third party?",
                        ("unknown", "no", "yes"),
                        input_fn=read,
                        output_fn=write,
                    )
                    write(
                        f"Execution profile: Nmap {profile}; "
                        "Scope action: active_scanning"
                    )
                    write(
                        f"Engagement: {active_engagement.name} · "
                        f"target: {target} · operator: {actor}"
                    )
                    confirmation = read(
                        "Type CREATE to submit through persisted Scope/impact preflight: "
                    ).strip()
                    if confirmation != "CREATE":
                        write("Execution task creation cancelled.")
                    else:
                        try:
                            task = create_task(
                                engagement_id=active_engagement.engagement_id,
                                task_type="network_discovery",
                                target=target,
                                action=ScopeAction.ACTIVE_SCANNING,
                                tool_id="nmap",
                                idempotency_key=str(uuid4()),
                                created_by=actor,
                                input_data={"profile": profile},
                                third_party=(
                                    None if third_party_value == "unknown"
                                    else third_party_value == "yes"
                                ),
                            )
                        except (ValueError, RuntimeError) as exc:
                            write(f"Could not prepare Nmap task: {exc}")
                        else:
                            write(f"Task created: {task.task_id}")
                            write(f"Task status: {task.status.value}")
                            if task.status is TaskStatus.BLOCKED:
                                write(
                                    "The Task is blocked by a technical or lifecycle condition; "
                                    "inspect its error and event history before retrying."
                                )
                            elif task.status is TaskStatus.AWAITING_OPERATOR:
                                write(
                                    "Operator start is required in Task Manager before "
                                    "the task can enter the Worker queue."
                                )
                            elif task.status is TaskStatus.AWAITING_APPROVAL:
                                write(
                                    "Explicit approval is required in Task Manager "
                                    "before the task can enter the Worker queue."
                                )
                            elif task.status is TaskStatus.QUEUED:
                                write(
                                    "Task is queued. A running APTT Worker can claim it; "
                                    "a fresh advisory Scope decision is recorded "
                                    "immediately before launch."
                                )
                    read("Press Enter to return to the catalog: ")
                    continue
                elif (
                    detail_action == "e"
                    and item.tool_id in {"subfinder", "httpx", "dnsx"}
                    and item.execution_adapter
                ):
                    if active_engagement is None:
                        write("Select an active Engagement before preparing an execution task.")
                        return
                    from uuid import uuid4

                    from vre.core.tasks import TaskStatus
                    from vre.storage import create_task

                    raw_target = _prompt_nonempty(
                        {
                            "subfinder": "Root domain: ",
                            "httpx": "HTTP(S) origin URL: ",
                            "dnsx": "DNS domain: ",
                        }[item.tool_id],
                        input_fn=read,
                        output_fn=write,
                    )
                    try:
                        if item.tool_id == "subfinder":
                            from vre.tools.subfinder import SubfinderAdapter

                            adapter = SubfinderAdapter()
                            target = adapter.normalize_target(raw_target)
                            adapter.build_command(target=target)
                            action = ScopeAction.PASSIVE_COLLECTION
                        elif item.tool_id == "httpx":
                            from vre.tools.httpx import HttpxAdapter

                            adapter = HttpxAdapter()
                            target, _, _ = adapter.normalize_target(raw_target)
                            action = ScopeAction.LOW_IMPACT_DISCOVERY
                        else:
                            from vre.tools.dnsx import DnsxAdapter

                            adapter = DnsxAdapter()
                            target = adapter.normalize_target(raw_target)
                            adapter.build_command(target=target)
                            action = ScopeAction.LOW_IMPACT_DISCOVERY
                    except ValueError as exc:
                        write(f"Unsupported {item.display_name} target: {exc}")
                        read("Press Enter to return to the catalog: ")
                        continue

                    actor = _prompt_nonempty(
                        "Operator: ", input_fn=read, output_fn=write
                    )
                    third_party_value = _choose_value(
                        "Is this target a third party?",
                        ("unknown", "no", "yes"),
                        input_fn=read,
                        output_fn=write,
                    )
                    write(
                        f"Execution profile: {item.display_name}; "
                        f"Scope action: {action.value}"
                    )
                    write(
                        f"Engagement: {active_engagement.name} · "
                        f"target: {target} · operator: {actor}"
                    )
                    confirmation = read(
                        "Type CREATE to submit through persisted Scope/impact preflight: "
                    ).strip()
                    if confirmation != "CREATE":
                        write("Execution task creation cancelled.")
                    else:
                        try:
                            task = create_task(
                                engagement_id=active_engagement.engagement_id,
                                task_type="external_reconnaissance",
                                target=target,
                                action=action,
                                tool_id=item.tool_id,
                                idempotency_key=str(uuid4()),
                                created_by=actor,
                                input_data={},
                                third_party=(
                                    None if third_party_value == "unknown"
                                    else third_party_value == "yes"
                                ),
                            )
                        except (ValueError, RuntimeError) as exc:
                            write(f"Could not prepare {item.display_name} task: {exc}")
                        else:
                            write(f"Task created: {task.task_id}")
                            write(f"Task status: {task.status.value}")
                            if task.status is TaskStatus.BLOCKED:
                                write(
                                    "The Task is blocked by a technical or lifecycle condition; "
                                    "inspect its error and event history before retrying."
                                )
                            elif task.status is TaskStatus.AWAITING_OPERATOR:
                                write(
                                    "Operator start is required in Task Manager before "
                                    "the task can enter the Worker queue."
                                )
                            elif task.status is TaskStatus.AWAITING_APPROVAL:
                                write(
                                    "Explicit approval is required in Task Manager "
                                    "before the task can enter the Worker queue."
                                )
                            elif task.status is TaskStatus.QUEUED:
                                write(
                                    "Task is queued. A running APTT Worker can claim it; "
                                    "execution revalidates Scope immediately before launch."
                                )
                    read("Press Enter to return to the catalog: ")
                    continue
            return

    def manage_history() -> None:
        import json

        from vre.comparison import compare_reports

        limit = 50
        engagement_filter = (
            active_engagement.engagement_id if active_engagement else None
        )
        while True:
            reports = list_reports(limit=limit, engagement_id=engagement_filter)
            write("\nREPORT HISTORY")
            if engagement_filter:
                write(f"Filtered to active Engagement: {active_engagement.name}")
            else:
                write("Showing reports across all Engagements and standalone analyses.")
            write(f"Saved reports: {len(reports)} (limit {limit})")
            if not reports:
                write("No saved reports match this history view.")
            for index, item in enumerate(reports, start=1):
                created_at = item["created_at"]
                created_text = (
                    created_at.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
                    if hasattr(created_at, "strftime")
                    else str(created_at).replace("T", " ", 1)[:26]
                )
                write(
                    f"  {index}. Report #{item['id']} · {created_text} · "
                    f"{item['parser']} · services {item['service_count']} · "
                    f"findings {item['finding_count']} · CVEs {item['vulnerability_count']}"
                )
            write("  1. Show report details")
            write("  2. Compare two reports")
            write("  3. Toggle active-Engagement filter")
            write("  4. Change history limit")
            write("  5. Refresh")
            write("  0. Back")
            choice = read("History action: ").strip()
            if choice == "0":
                return
            if choice == "1":
                selected = read("Report number for details: ").strip()
                if not selected.isdigit() or not 1 <= int(selected) <= len(reports):
                    write("Choose a listed report number.")
                    continue
                summary = reports[int(selected) - 1]
                report = get_report(int(summary["id"]))
                if report is None:
                    write("That report is no longer available in local history.")
                    continue
                write(f"\nREPORT #{summary['id']}")
                write(f"Parser: {report.parser}")
                write(f"Source: {report.source_name or 'Not recorded'}")
                write(f"Generated: {report.generated_at}")
                write(f"Engagement: {report.engagement_id or 'Standalone'}")
                write(f"Hosts: {len(report.hosts)}")
                write(f"Services: {len(report.services)}")
                write(f"Findings: {len(report.findings)}")
                write(f"Components: {len(report.components)}")
                write(f"Vulnerability candidates: {len(report.vulnerabilities)}")
                if report.hosts:
                    write("Hosts:")
                    for host in report.hosts:
                        write(f"  · {host.address}")
                if report.services:
                    write("Services:")
                    for service in report.services:
                        item = service.fingerprint
                        write(
                            f"  · {item.host}:{item.port}/{item.protocol} "
                            f"{item.service or 'unknown'} {item.version or ''}".rstrip()
                        )
                if report.findings:
                    write("Findings:")
                    for finding in report.findings:
                        location = finding.matched_at or finding.host or "location unknown"
                        write(f"  · [{finding.severity}] {finding.title} — {location}")
                if report.vulnerabilities:
                    write("Vulnerability candidates:")
                    for candidate in report.vulnerabilities:
                        description = candidate.description or "No description"
                        write(f"  · {candidate.cve_id} — {description}")
                if report.warnings:
                    write("Warnings:")
                    for warning in report.warnings:
                        write(f"  · {warning}")
                if read("Print complete report JSON? (y/N): ").strip().casefold() == "y":
                    write(json.dumps(
                        report.model_dump(mode="json"),
                        ensure_ascii=False,
                        indent=2,
                        default=str,
                    ))
                read("Press Enter to return to History: ")
                continue
            if choice == "2":
                if len(reports) < 2:
                    write("At least two saved reports are required for comparison.")
                    continue
                before_raw = read("Earlier report number: ").strip()
                after_raw = read("Later report number: ").strip()
                if (
                    not before_raw.isdigit()
                    or not after_raw.isdigit()
                    or not 1 <= int(before_raw) <= len(reports)
                    or not 1 <= int(after_raw) <= len(reports)
                ):
                    write("Choose two listed report numbers.")
                    continue
                if before_raw == after_raw:
                    write("Choose two different reports.")
                    continue
                before_summary = reports[int(before_raw) - 1]
                after_summary = reports[int(after_raw) - 1]
                before = get_report(int(before_summary["id"]))
                after = get_report(int(after_summary["id"]))
                if before is None or after is None:
                    write("One of the selected reports is no longer available.")
                    continue
                result = compare_reports(before, after)
                write(
                    f"\nCOMPARISON: report #{before_summary['id']} → "
                    f"report #{after_summary['id']}"
                )
                for section in (
                    "hosts", "services", "findings", "components",
                    "component_research", "vulnerabilities",
                ):
                    item = result[section]
                    write(
                        f"{section.replace('_', ' ').title()}: "
                        f"+{len(item['added'])} added · "
                        f"-{len(item['removed'])} removed · "
                        f"~{len(item['changed'])} changed · "
                        f"={item['unchanged']} unchanged"
                    )
                    for change in item["changed"]:
                        after_item = change["after"]
                        label = (
                            after_item.get("title")
                            or after_item.get("cve_id")
                            or after_item.get("address")
                            or after_item.get("host")
                            or after_item.get("name")
                            or "record"
                        )
                        write(f"  Changed: {label}")
                if read("Print complete comparison JSON? (y/N): ").strip().casefold() == "y":
                    write(json.dumps(result, ensure_ascii=False, indent=2, default=str))
                read("Press Enter to return to History: ")
                continue
            if choice == "3":
                if active_engagement is None:
                    write("Select an active Engagement first to enable this filter.")
                else:
                    engagement_filter = (
                        None if engagement_filter else active_engagement.engagement_id
                    )
                continue
            if choice == "4":
                raw_limit = read("Maximum reports to show (1–200): ").strip()
                if not raw_limit.isdigit() or not 1 <= int(raw_limit) <= 200:
                    write("Enter a whole number from 1 to 200.")
                    continue
                limit = int(raw_limit)
                continue
            if choice == "5":
                continue
            write("Choose one of the displayed History actions.")

    def run_worker_once() -> None:
        from vre.storage import list_tasks
        from vre.worker import TaskWorker, WorkerConfig

        if active_engagement is not None and active_engagement.status == "active":
            scope_choice = _choose_value(
                "One-shot Worker scope:",
                ("active_engagement", "all_engagements"),
                input_fn=read, output_fn=write,
            )
        else:
            write("No active Engagement is selected; only global Worker scope is available.")
            scope_choice = "all_engagements"
        engagement_filter_id = (
            active_engagement.engagement_id
            if scope_choice == "active_engagement" and active_engagement is not None
            else None
        )
        if engagement_filter_id is not None:
            tasks = list_tasks(engagement_filter_id)
            scope_label = active_engagement.name
        else:
            active_engagements = [
                item
                for project in list_projects()
                for item in list_engagements(project.project_id)
                if item.status == "active"
            ]
            tasks = [
                task
                for engagement in active_engagements
                for task in list_tasks(engagement.engagement_id)
            ]
            scope_label = "all active Engagements"
        status_counts: dict[str, int] = {}
        for task in tasks:
            status = task.status.value
            status_counts[status] = status_counts.get(status, 0) + 1
        write(f"Worker scope: {scope_label}")
        write(f"Recorded tasks: {len(tasks)}")
        if status_counts:
            write("Task states: " + ", ".join(
                f"{status}={count}" for status, count in sorted(status_counts.items())
            ))
        write(
            "One-shot mode processes at most one eligible task; "
            "it does not start a background loop."
        )
        write("The Worker performs its normal claim, lease, Scope and execution-impact checks.")
        default_worker_id = (
            os.environ.get("APTT_WORKER_ID")
            or f"{getpass.getuser()}-{socket.gethostname()}-{os.getpid()}"
        )
        worker_id = read(
            f"Worker ID (Enter for {default_worker_id}): "
        ).strip() or default_worker_id
        raw_lease = read("Lease duration in seconds (5–3600, default 60): ").strip()
        if raw_lease and (not raw_lease.isdigit() or not 5 <= int(raw_lease) <= 3600):
            write("Lease duration must be a whole number from 5 to 3600 seconds.")
            return
        lease_seconds = int(raw_lease) if raw_lease else 60
        try:
            config = WorkerConfig(worker_id=worker_id, lease_seconds=lease_seconds)
        except ValueError as exc:
            write(f"Invalid Worker configuration: {exc}")
            return
        if engagement_filter_id is None:
            global_confirmation = read(
                "Type ALL ENGAGEMENTS to authorize processing across active Engagements: "
            ).strip()
            if global_confirmation != "ALL ENGAGEMENTS":
                write("Global Worker run cancelled.")
                return
        confirmation = read(
            f"Type RUN ONCE to let the Worker process one task for '{scope_label}': "
        ).strip()
        if confirmation != "RUN ONCE":
            write("Worker run cancelled.")
            return
        try:
            worker = TaskWorker(config)
            processed = asyncio.run(
                worker.run_once(engagement_id=engagement_filter_id)
            )
        except (ValueError, RuntimeError) as exc:
            write(f"Worker execution failed: {exc}")
            return
        if processed:
            write("Worker processed one task. Inspect its lifecycle and artifacts in Task Manager.")
        else:
            write(f"Worker found no eligible task in {scope_label}.")

    def run_worker_service() -> None:
        from vre.worker import TaskWorker, WorkerConfig

        default_worker_id = (
            os.environ.get("APTT_WORKER_ID")
            or f"{getpass.getuser()}-{socket.gethostname()}-{os.getpid()}"
        )
        worker_id = read(
            f"Worker ID (Enter for {default_worker_id}): "
        ).strip() or default_worker_id
        raw_poll = read("Poll interval in seconds (0.1–60, default 1): ").strip()
        raw_lease = read("Lease duration in seconds (5–3600, default 60): ").strip()
        raw_concurrency = read("Maximum concurrent tasks (1–16, default 1): ").strip()
        try:
            config = WorkerConfig(
                worker_id=worker_id,
                poll_interval_seconds=float(raw_poll) if raw_poll else 1.0,
                lease_seconds=int(raw_lease) if raw_lease else 60,
                max_concurrency=int(raw_concurrency) if raw_concurrency else 1,
            )
        except (TypeError, ValueError) as exc:
            write(f"Invalid Worker configuration: {exc}")
            return
        write(
            "Continuous Worker polls all Engagements and executes only tasks "
            "that pass the normal claim, lease, Scope and execution-impact checks."
        )
        if read("Type START WORKER to launch the service: ").strip() != "START WORKER":
            write("Worker service start cancelled.")
            return

        worker = TaskWorker(config)
        ready = threading.Event()
        state: dict[str, object] = {}
        errors: list[BaseException] = []

        def service_thread() -> None:
            async def run() -> None:
                loop = asyncio.get_running_loop()
                stop_event = asyncio.Event()
                state["loop"] = loop
                state["stop_event"] = stop_event
                ready.set()
                await worker.run_forever(stop_event)

            try:
                asyncio.run(run())
            except BaseException as exc:
                errors.append(exc)
                ready.set()

        thread = threading.Thread(
            target=service_thread,
            name=f"aptt-worker-{config.worker_id}",
            daemon=True,
        )
        thread.start()
        if not ready.wait(timeout=10):
            write("Worker service did not initialize within 10 seconds.")
            return
        if errors:
            write(f"Worker service failed during startup: {errors[0]}")
            return
        if not thread.is_alive():
            write("Worker service exited before entering its polling loop.")
            return
        write(
            f"Worker service running: id={config.worker_id}, "
            f"poll={config.poll_interval_seconds}s, lease={config.lease_seconds}s, "
            f"concurrency={config.max_concurrency}."
        )
        try:
            read("Type STOP (or press Enter) to request graceful shutdown: ")
        except KeyboardInterrupt:
            write("Interrupt received; requesting graceful Worker shutdown.")
        finally:
            loop = state["loop"]
            stop_event = state["stop_event"]
            loop.call_soon_threadsafe(stop_event.set)
            write("Stop requested; waiting for active task executions to drain...")
            thread.join()
        if errors:
            write(f"Worker service stopped with an error: {errors[0]}")
        else:
            write("Worker service stopped cleanly.")

    def manage_attack_graph() -> None:
        if active_engagement is None:
            write("Select an active Engagement before opening its Attack Graph.")
            return
        from vre.storage import get_engagement_attack_graph_projection

        try:
            graph = get_engagement_attack_graph_projection(
                active_engagement.engagement_id
            )
        except (ValueError, RuntimeError) as exc:
            write(f"Unable to load Attack Graph: {exc}")
            return

        write("\nAttack Graph — evidence-derived Engagement projection")
        write(
            "  "
            + " · ".join(
                f"{key}={value}" for key, value in graph.counts.items()
            )
        )
        write("\nAssets")
        if not graph.nodes:
            write("  No Engagement assets.")
        for node in graph.nodes:
            write(
                f"  [{node.asset_type}] {node.canonical_value} "
                f"(observations={node.observation_count}, id={node.asset_id})"
            )

        write("\nAsset relationships (these are graph edges)")
        if not graph.edges:
            write("  No asset-to-asset relationships.")
        for edge in graph.edges:
            write(
                f"  {edge.state.upper()} {edge.relationship_type}: "
                f"{edge.source_asset_id} -> {edge.target_asset_id} "
                f"(source={edge.source}, confidence={edge.confidence})"
            )
            for blocker in edge.blockers:
                write(f"    Blocker: {blocker}")

        write("\nFinding-to-service context (not attack-path edges)")
        if not graph.finding_links:
            write("  No persisted Finding-to-service links.")
        for link in graph.finding_links:
            severity = link.finding_severity or "unknown"
            write(
                f"  [{severity}] {link.finding_title} "
                f"(finding={link.finding_id}) -> asset={link.asset_id}; "
                f"confidence={link.confidence}; source={link.source}"
            )
            write(f"    Evidence: {link.evidence}")

        write("\nAttack-path claims")
        if not graph.paths:
            write("  No operator-authored path claims.")
        for path in graph.paths:
            evaluation = path.evaluation
            write(
                f"  {evaluation.state.upper()}: {path.claim.impact_objective} "
                f"(claim={path.claim.claim_id})"
            )
            for blocker in evaluation.blockers:
                write(f"    Blocker: {blocker}")
        write(
            "\nInterpretation: observed inventory and Finding associations do not "
            "prove reachability or exploitation. Only explicitly validated edge "
            "and terminal-impact evidence can confirm a claimed path."
        )

    def manage_planner() -> None:
        if active_engagement is None:
            write("Select an active Engagement before opening the Follow-up Planner.")
            return
        from urllib.parse import urlsplit

        from vre.core.planner import build_engagement_follow_up_plan
        from vre.storage import (
            get_engagement_attack_graph_projection,
            get_engagement_cwe_hypotheses,
            get_engagement_findings,
            get_engagement_recommendations,
            list_asset_relationships,
            list_assets,
            list_engagement_evidence_gaps,
        )

        try:
            graph = get_engagement_attack_graph_projection(
                active_engagement.engagement_id
            )
            finding_records = get_engagement_findings(
                active_engagement.engagement_id
            )
            recommendation_records = get_engagement_recommendations(
                active_engagement.engagement_id
            )
            recommendations = [
                record.recommendation.model_dump(mode="json")
                for record in recommendation_records
            ]
            hypotheses = [
                item.model_dump(mode="json")
                for item in get_engagement_cwe_hypotheses(
                    active_engagement.engagement_id
                )
            ]
            findings_by_id = {
                record.finding_id: record.finding for record in finding_records
            }
            correlation_index: dict[tuple[str, str], dict[str, set[str]]] = {}
            for hypothesis in hypotheses:
                finding = findings_by_id.get(str(hypothesis["finding_id"]))
                if finding is None:
                    continue
                target_key = finding.matched_at or finding.host or ""
                if target_key:
                    parsed = urlsplit(target_key)
                    if parsed.scheme and parsed.netloc:
                        target_key = parsed.netloc + parsed.path
                    elif parsed.netloc:
                        target_key = parsed.netloc + parsed.path
                if not target_key:
                    continue
                if finding.port and finding.host and not finding.matched_at:
                    host = finding.host
                    if ":" in host and not host.startswith("["):
                        host = f"[{host}]"
                    target_key = f"{host}:{finding.port}"
                key = (str(hypothesis["cwe_id"]), target_key)
                record = correlation_index.setdefault(
                    key, {"finding_ids": set(), "sources": set()}
                )
                record["finding_ids"].add(str(hypothesis["finding_id"]))
                record["sources"].add(finding.source.strip().lower())
            cwe_correlations = [
                {
                    "cwe_id": cwe_id,
                    "asset_key": asset_key,
                    "finding_ids": sorted(values["finding_ids"]),
                    "sources": sorted(values["sources"]),
                    "independent_source_count": len(values["sources"]),
                }
                for (cwe_id, asset_key), values in sorted(correlation_index.items())
            ]
            engagement_assets = [
                {
                    "asset": item["asset"].model_dump(mode="json"),
                    "observation_count": item["observation_count"],
                }
                for item in list_assets(active_engagement.engagement_id)
            ]
            engagement_relationships = [
                item.model_dump(mode="json")
                for item in list_asset_relationships(active_engagement.engagement_id)
            ]
            plan = build_engagement_follow_up_plan(
                engagement=active_engagement.model_dump(mode="json"),
                gaps=list_engagement_evidence_gaps(
                    active_engagement.engagement_id
                ),
                recommendations=recommendations,
                cwe_correlations=cwe_correlations,
                cwe_hypotheses=hypotheses,
                assets=engagement_assets,
                asset_relationships=engagement_relationships,
                attack_graph=graph.model_dump(mode="json"),
            )
        except (ValueError, RuntimeError) as exc:
            write(f"Unable to build Follow-up Plan: {exc}")
            return

        summary = plan["summary"]
        graph_context = plan["attack_graph_context"]
        write("\nFOLLOW-UP PLANNER — read-only Engagement assessment")
        write(
            f"Gaps: {summary['gap_count']} · actionable: "
            f"{summary['actionable_gap_count']} · CWE correlations: "
            f"{summary['cwe_correlation_count']}"
        )
        write(
            f"Attack Graph: {graph_context['node_count']} assets · "
            f"{graph_context['edge_count']} relationships · "
            f"{graph_context['finding_service_link_count']} Finding/service links"
        )
        if graph_context["edge_state_counts"]:
            write(f"Relationship states: {graph_context['edge_state_counts']}")
        if graph_context["path_state_counts"]:
            write(f"Path states: {graph_context['path_state_counts']}")

        write("\nEvidence-gap actions")
        if not plan["actions"]:
            write("  No persisted evidence gaps require follow-up.")
        for action in plan["actions"]:
            write(
                f"  [{str(action['priority']).upper()}] {action['domain']} · "
                f"{action['gap_type']} · {action['status']} · gap={action['gap_id']}"
            )
            write(f"    Next: {action['next_action']}")
            if action["required_evidence"]:
                write(
                    "    Missing evidence: "
                    + "; ".join(str(item) for item in action["required_evidence"])
                )
            if action["task_handoff"]["available"]:
                write(
                    "    Task handoff: operator selection required; no task is "
                    "created or executed by the Planner."
                )

        write("\nCWE follow-up actions")
        if not plan["cwe_follow_up_actions"]:
            write("  No CWE-linked Finding follow-up actions are available.")
        for action in plan["cwe_follow_up_actions"]:
            write(
                f"  [{str(action['priority']).upper()}] {action['cwe_id']} · "
                f"{action['corroboration_state']} · "
                f"asset={action['asset_key']}"
            )
            write(f"    Next: {action['next_action']}")
            if action["missing_evidence"]:
                write(
                    "    Missing evidence: "
                    + "; ".join(action["missing_evidence"])
                )
            resolution = action["asset_resolution"]
            write(f"    Inventory match: {resolution['status']}")
            if resolution.get("status") == "ambiguous":
                write("    Operator must resolve the asset identity before handoff.")
            for link in action.get("finding_service_context", []):
                write(
                    f"    Linked service context: {link['service']} "
                    f"(not a confirmed attack path)"
                )

        write("\nFinding-to-service context (not attack-path edges)")
        if not graph_context["finding_service_context"]:
            write("  No Finding-to-service associations are available.")
        for item in graph_context["finding_service_context"]:
            write(
                f"  [{item['finding_severity'] or 'unknown'}] "
                f"{item['finding_title']} -> {item['service'] or item['asset_id']} "
                f"(confidence={item['confidence']}, source={item['source']})"
            )
            write("    Confirmation: not confirmed; association is not a path edge.")

        if plan["cwe_follow_up_actions"]:
            write("\nPrepare an operator-reviewed Core operation plan")
            action_choice = read(
                "CWE action number to prepare (0 to skip): "
            ).strip()
            if action_choice != "0":
                if (
                    not action_choice.isdigit()
                    or not 1 <= int(action_choice) <= len(plan["cwe_follow_up_actions"])
                ):
                    write("Invalid CWE action selection; no plan was created.")
                else:
                    selected_action = plan["cwe_follow_up_actions"][
                        int(action_choice) - 1
                    ]
                    candidates = selected_action["operation_candidates"]
                    write("Compatible Core operations:")
                    for index, candidate in enumerate(candidates, start=1):
                        write(
                            f"  {index}. {candidate['title']} "
                            f"[{candidate['status']}] · {candidate['operation_id']}"
                        )
                        for prerequisite in candidate["missing_prerequisites"]:
                            write(
                                f"      Missing {prerequisite['kind']}: "
                                f"{prerequisite['description']}"
                            )
                    operation_choice = read(
                        "Operation number (0 to cancel): "
                    ).strip()
                    if operation_choice != "0":
                        if (
                            not operation_choice.isdigit()
                            or not 1 <= int(operation_choice) <= len(candidates)
                        ):
                            write("Invalid operation selection; no plan was created.")
                        else:
                            selected_candidate = candidates[int(operation_choice) - 1]
                            operation_inputs: dict[str, str] = {}
                            for request in selected_candidate["operator_input_requests"]:
                                value = _prompt_nonempty(
                                    f"{request['description']} ",
                                    input_fn=read,
                                    output_fn=write,
                                )
                                operation_inputs[str(request["key"])] = value
                            from vre.core.operations import build_operation_plan
                            from vre.storage import (
                                save_core_operation_plan,
                            )

                            selected_plan = build_operation_plan(
                                engagement=active_engagement.model_dump(mode="json"),
                                operation_id=str(selected_candidate["operation_id"]),
                                entry_point=str(selected_candidate["entry_point"]),
                                inputs=operation_inputs,
                                evidence=(),
                                verified_evidence={},
                            )
                            selected_plan["source_cwe"] = {
                                "action_id": selected_action["action_id"],
                                "cwe_id": selected_action["cwe_id"],
                                "asset_key": selected_action["asset_key"],
                                "finding_ids": list(selected_action["finding_ids"]),
                                "operation_id": selected_candidate["operation_id"],
                                "entry_point": selected_candidate["entry_point"],
                                "source_context": selected_candidate["source_context"],
                                "target_binding": False,
                                "scope_recheck_required": True,
                            }
                            actor = _prompt_nonempty(
                                "Plan author/operator: ",
                                input_fn=read,
                                output_fn=write,
                            )
                            write(
                                f"Selected operation: {selected_plan['selected_operation']} "
                                f"· status={selected_plan['status']}"
                            )
                            write(
                                "This saves an immutable planning snapshot only. "
                                "It does not create a Task or authorize execution."
                            )
                            confirmation = read(
                                "Type SAVE to persist this Core operation plan: "
                            ).strip()
                            if confirmation == "SAVE":
                                try:
                                    saved_plan = save_core_operation_plan(
                                        active_engagement.engagement_id,
                                        request={
                                            "origin": "follow_up_planner",
                                            "planner_action_id": selected_action["action_id"],
                                            "cwe_id": selected_action["cwe_id"],
                                            "finding_ids": selected_action["finding_ids"],
                                            "asset_key": selected_action["asset_key"],
                                            "operator_inputs": operation_inputs,
                                        },
                                        plan=selected_plan,
                                        created_by=actor,
                                    )
                                except (ValueError, RuntimeError) as exc:
                                    write(f"Could not persist Core operation plan: {exc}")
                                else:
                                    write(
                                        f"Immutable Core plan saved: {saved_plan['plan_id']} "
                                        f"(SHA-256 {saved_plan['plan_sha256']})"
                                    )
                                    write(
                                        f"Plan status: {selected_plan['status']}; "
                                        f"missing prerequisites: "
                                        f"{len(selected_plan['missing_prerequisites'])}"
                                    )
                            else:
                                write("Core operation plan was not saved.")

        from vre.storage import list_core_operation_plans

        try:
            stored_plans = list_core_operation_plans(
                active_engagement.engagement_id, limit=10
            )
        except (ValueError, RuntimeError) as exc:
            write(f"Unable to load saved Core operation plans: {exc}")
        else:
            write("\nSaved Core operation plans (latest 10)")
            if not stored_plans:
                write("  No operator-saved Core operation plans.")
            for saved in stored_plans:
                saved_plan = saved["plan"]
                write(
                    f"  {saved['created_at']} · {saved['operation_id']} · "
                    f"{saved_plan['status']} · plan={saved['plan_id']}"
                )
                write(
                    f"    Author: {saved['created_by']} · "
                    f"SHA-256: {saved['plan_sha256']}"
                )
                missing = saved_plan.get("missing_prerequisites", [])
                if missing:
                    write(
                        "    Outstanding prerequisites: "
                        + "; ".join(
                            str(item.get("key") or item.get("description") or item)
                            for item in missing
                        )
                    )

        write(
            "\nPlanner safety: recommendations are read-only. They do not create "
            "tasks, authorize targets, validate findings, or confirm attack paths. "
            "Every selected task must pass the normal Scope and approval lifecycle."
        )

    def run_api_server() -> None:
        import ipaddress
        import time

        import uvicorn

        from vre.config import settings

        default_host = settings.host
        host = read(f"API bind host (Enter for {default_host}): ").strip() or default_host
        normalized_host = host.strip().strip("[]").casefold()
        is_loopback = normalized_host == "localhost"
        if not is_loopback:
            try:
                is_loopback = ipaddress.ip_address(normalized_host).is_loopback
            except ValueError:
                is_loopback = False
        if not is_loopback and not (
            settings.api_token and settings.allow_non_loopback_api
        ):
            write(
                "Refusing non-loopback API binding: configure APTT_API_TOKEN and "
                "APTT_ALLOW_NON_LOOPBACK_API=true first; use TLS for remote access."
            )
            return
        if not is_loopback:
            write("Remote API binding enabled; ensure TLS termination and protect the API token.")
        raw_port = read(f"API port (1–65535, Enter for {settings.port}): ").strip()
        try:
            port = int(raw_port) if raw_port else settings.port
        except ValueError:
            write("API port must be an integer from 1 to 65535.")
            return
        if not 1 <= port <= 65535:
            write("API port must be an integer from 1 to 65535.")
            return
        log_levels = ("critical", "error", "warning", "info", "debug", "trace")
        log_level = (
            read(f"Uvicorn log level (Enter for {settings.log_level}): ").strip()
            or settings.log_level
        ).casefold()
        if log_level not in log_levels:
            write("Unsupported Uvicorn log level.")
            return
        if read("Type START API to launch the HTTP API: ").strip() != "START API":
            write("API server start cancelled.")
            return

        server = uvicorn.Server(
            uvicorn.Config(
                "vre.api.app:app",
                host=normalized_host,
                port=port,
                log_level=log_level,
            )
        )
        errors: list[BaseException] = []

        def serve_thread() -> None:
            try:
                server.run()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(
            target=serve_thread,
            name="aptt-api-server",
            daemon=True,
        )
        thread.start()
        deadline = time.monotonic() + 10
        while thread.is_alive() and not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        if not server.started:
            if thread.is_alive():
                server.should_exit = True
                thread.join(timeout=5)
                if thread.is_alive():
                    server.force_exit = True
                    thread.join()
            if errors:
                write(f"API server failed to start: {errors[0]}")
            else:
                write("API server did not become ready within 10 seconds.")
            return
        display_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
        write(f"APTT API is running at http://{display_host}:{port}")
        try:
            read("Type STOP (or press Enter) to stop the API server: ")
        except KeyboardInterrupt:
            write("Interrupt received; requesting API server shutdown.")
        finally:
            server.should_exit = True
            thread.join(timeout=15)
            if thread.is_alive():
                server.force_exit = True
                thread.join()
        if errors:
            write(f"API server stopped with an error: {errors[0]}")
        else:
            write("APTT API server stopped cleanly.")

    write("\nAPTT — Operator Workspace")
    write("Interactive terminal workspace · shared APTT Core")
    while True:
        write("\n" + "=" * 58)
        show_context()
        write("  1. Projects")
        write("  2. Engagements")
        write("  3. Tool catalog")
        write("  4. Scope")
        write("  5. Assets")
        write("  6. Tasks")
        write("  7. Clear active context")
        write("  8. Findings")
        write("  9. Recommendations")
        write("  10. Timeline")
        write("  11. Operations")
        write("  12. Knowledge Base")
        write("  13. Analyze scanner output")
        write("  14. Report history")
        write("  15. Run Worker once")
        write("  16. Switch active context (search)")
        write("  17. Run Worker service (continuous)")
        write("  18. Run local HTTP API")
        write("  19. Attack Graph")
        write("  20. Follow-up Planner")
        write("  21. Access Context")
        write("  0. Exit")
        choice = read("APTT › ").strip()
        if choice == "0":
            write("Workspace closed.")
            return
        if choice == "1":
            manage_projects()
        elif choice == "2":
            manage_engagements()
        elif choice == "3":
            browse_tools()
        elif choice == "4":
            manage_scope()
        elif choice == "5":
            manage_assets()
        elif choice == "6":
            manage_tasks()
        elif choice == "8":
            manage_findings()
        elif choice == "9":
            manage_recommendations()
        elif choice == "10":
            browse_timeline()
        elif choice == "11":
            manage_operations()
        elif choice == "12":
            manage_knowledge_base()
        elif choice == "13":
            manage_analysis()
        elif choice == "14":
            manage_history()
        elif choice == "15":
            run_worker_once()
        elif choice == "16":
            switch_context()
        elif choice == "17":
            run_worker_service()
        elif choice == "18":
            run_api_server()
        elif choice == "19":
            manage_attack_graph()
        elif choice == "20":
            manage_planner()
        elif choice == "21":
            manage_access_contexts()
        elif choice == "7":
            active_project = None
            active_engagement = None
            context_service.clear()
            write("Active context cleared.")
        else:
            write("Choose one of the displayed actions.")
