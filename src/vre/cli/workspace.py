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
    from vre.cli.context import WorkspaceContext, WorkspaceContextStore
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement,
        get_project,
        list_engagements,
        list_projects,
    )
    from vre.tools.registry import create_default_tool_registry

    read = input_fn or input
    write = output_fn or print
    active_project: Any | None = None
    active_engagement: Any | None = None
    context_store = WorkspaceContextStore()
    registry = create_default_tool_registry()

    def persist_context() -> None:
        context_store.save(
            WorkspaceContext(
                project_id=active_project.project_id if active_project else None,
                engagement_id=(
                    active_engagement.engagement_id if active_engagement else None
                ),
            )
        )

    try:
        saved_context = context_store.load()
        if saved_context.project_id:
            active_project = get_project(saved_context.project_id)
            if active_project is None:
                write("Saved Project no longer exists; clearing stale workspace context.")
                context_store.clear()
            elif saved_context.engagement_id:
                active_engagement = get_engagement(saved_context.engagement_id)
                if (
                    active_engagement is None
                    or active_engagement.project_id != active_project.project_id
                ):
                    write(
                        "Saved Engagement is unavailable or belongs to another Project; "
                        "restoring Project only."
                    )
                    active_engagement = None
                    persist_context()
    except ValueError as exc:
        write(f"Workspace context could not be restored: {exc}")
        context_store.clear()

    def show_context() -> None:
        project_name = getattr(active_project, "name", None) or "Not selected"
        engagement_name = getattr(active_engagement, "name", None) or "Not selected"
        write(f"Project: {project_name}  |  Engagement: {engagement_name}")

    def manage_projects() -> None:
        nonlocal active_project, active_engagement
        while True:
            write("\nPROJECTS")
            projects = list_projects()
            for index, project in enumerate(projects, start=1):
                write(f"  {index}. {project.name} [{project.status}]")
            write("  N. New project")
            write("  0. Back")
            choice = read("Action: ").strip().casefold()
            if choice == "0":
                return
            if choice == "n":
                name = _prompt_nonempty("Project name: ", input_fn=read, output_fn=write)
                active_project = create_project(name)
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
            write("  0. Back")
            choice = read("Action: ").strip().casefold()
            if choice == "0":
                return
            if choice == "n":
                name = _prompt_nonempty("Engagement name: ", input_fn=read, output_fn=write)
                profile = _choose_value(
                    "Assessment profile:",
                    ("black_box", "gray_box", "white_box", "mixed"),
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
                active_engagement = create_engagement(
                    active_project.project_id,
                    name,
                    assessment_profile=profile,
                    operating_mode=operating_mode,
                    scope_mode=scope_mode,
                    execution_impact_profile=impact,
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

    def browse_tools() -> None:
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
                read("Press Enter to return to the catalog: ")
            return

    write("\nAPTT — Operator Workspace")
    write("Interactive terminal workspace · shared APTT Core")
    while True:
        write("\n" + "=" * 58)
        show_context()
        write("  1. Projects")
        write("  2. Engagements")
        write("  3. Tool catalog")
        write("  4. Clear active context")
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
            active_project = None
            active_engagement = None
            context_store.clear()
            write("Active context cleared.")
        else:
            write("Choose one of the displayed actions.")
