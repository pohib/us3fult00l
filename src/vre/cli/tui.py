"""Textual-based interactive Operator Workspace.

The legacy prompt workspace remains available during the staged migration, but
bare `aptt` launches this native terminal application.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, Static

from vre.application.context import WorkspaceContextService
from vre.storage import create_project, list_projects


class OperatorWorkspaceApp(App[None]):
    """Native terminal workspace; workflows are migrated screen by screen."""

    TITLE = "APTT Operator Workspace"
    SUB_TITLE = "Assessment operations"
    CSS = """
    Screen { background: $surface; }
    #workspace { height: 1fr; }
    #sidebar {
        width: 27;
        min-width: 22;
        border: round $primary;
        padding: 1;
        overflow-y: auto;
    }
    #sidebar Button { width: 100%; margin-bottom: 1; }
    #main { width: 1fr; height: 1fr; padding: 1 2; }
    #dashboard-view, #projects-view { height: 1fr; }
    .section-title { text-style: bold; color: $accent; margin-bottom: 1; }
    #context { color: $text-muted; margin-bottom: 1; }
    #project-table { height: 1fr; min-height: 5; }
    #project-form {
        border: round $accent;
        padding: 1;
        height: auto;
        margin-top: 1;
    }
    #project-form Input { margin-bottom: 1; }
    #project-form Button { width: 1fr; }
    .hidden { display: none; }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("d", "show_dashboard", "Dashboard"),
        ("p", "show_projects", "Projects"),
    ]

    def __init__(
        self,
        *,
        context_service: Any | None = None,
        project_loader: Callable[[], Sequence[Any]] | None = None,
        project_creator: Callable[[str, str | None], Any] | None = None,
    ) -> None:
        super().__init__()
        self.context_service = context_service or WorkspaceContextService()
        self.project_loader = project_loader or list_projects
        self.project_creator = project_creator or create_project
        self.active_project: Any | None = None
        self.active_engagement: Any | None = None
        self.notice = ""

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="workspace"):
            with Vertical(id="sidebar"):
                yield Label("APTT", classes="section-title")
                yield Button("Dashboard", id="nav-dashboard", variant="primary")
                yield Button("Projects", id="nav-projects")
                yield Button("Engagements", id="nav-engagements")
                yield Button("Scope", id="nav-scope")
                yield Button("Assets & Evidence", id="nav-assets")
                yield Button("Findings", id="nav-findings")
                yield Button("Core Planner", id="nav-planner")
                yield Button("Tasks", id="nav-tasks")
                yield Button("Tools", id="nav-tools")
                yield Button("Reports & History", id="nav-reports")
                yield Button("Settings", id="nav-settings")
            with Vertical(id="main"):
                yield Static("Loading workspace…", id="context")
                with Vertical(id="dashboard-view"):
                    yield Label("Operator Dashboard", classes="section-title")
                    yield Static(
                        "Welcome to APTT. Select a workspace section from the sidebar.",
                        id="dashboard-summary",
                    )
                with Vertical(id="projects-view", classes="hidden"):
                    yield Label("Projects", classes="section-title")
                    yield Static(
                        "Select a project row to make it the active workspace.",
                        id="project-details",
                    )
                    yield DataTable(id="project-table")
                    yield Button("＋ New project", id="project-new", variant="primary")
                    with Vertical(id="project-form", classes="hidden"):
                        yield Input(placeholder="Project name", id="project-name")
                        yield Input(placeholder="Description (optional)", id="project-description")
                        with Horizontal():
                            yield Button("Create project", id="project-save", variant="success")
                            yield Button("Cancel", id="project-cancel")
                yield Static("", id="workspace-notice")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#project-table", DataTable)
        table.add_columns("Project", "Status", "Description")
        self._restore_context()
        self._refresh_dashboard()
        self._refresh_projects()

    def _restore_context(self) -> None:
        try:
            restored = self.context_service.restore()
        except (OSError, ValueError) as exc:
            self._set_notice(f"Could not restore workspace context: {exc}")
            return
        self.active_project = restored.project
        self.active_engagement = restored.engagement
        if restored.notice:
            self._set_notice(restored.notice)
        self._update_context_label()

    def _set_notice(self, message: str) -> None:
        """Keep a testable, stable notice value and render it in the workspace."""
        self.notice = message
        self.query_one("#workspace-notice", Static).update(message)

    def _update_context_label(self) -> None:
        project = getattr(self.active_project, "name", None) or "No project selected"
        engagement = getattr(self.active_engagement, "name", None) or "No engagement selected"
        self.query_one("#context", Static).update(
            f"Active workspace  /  {project}  /  {engagement}"
        )

    def _refresh_dashboard(self) -> None:
        projects = self.project_loader()
        self.query_one("#dashboard-summary", Static).update(
            f"Projects: {len(projects)}\n"
            f"Active project: {getattr(self.active_project, 'name', 'None')}\n"
            f"Active engagement: {getattr(self.active_engagement, 'name', 'None')}\n\n"
            "Choose a section to continue your assessment."
        )

    def _refresh_projects(self) -> None:
        table = self.query_one("#project-table", DataTable)
        table.clear()
        for project in self.project_loader():
            table.add_row(
                project.name,
                str(project.status),
                project.description or "—",
                key=str(project.project_id),
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Selecting a Project row switches the shared active workspace context."""
        if event.data_table.id == "project-table":
            self._select_project(str(event.row_key.value))

    def _select_project(self, project_id: str) -> None:
        try:
            selected = self.context_service.select(project_id, None)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Project could not be selected: {exc}")
            return
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self._update_context_label()
        self.query_one("#project-details", Static).update(
            f"{selected.project.name}  ·  {selected.project.status}\n"
            f"{selected.project.description or 'No description'}"
        )
        self._refresh_dashboard()
        self._set_notice(f"Selected project: {selected.project.name}")

    def _show_view(self, view: str) -> None:
        self.query_one("#dashboard-view").display = view == "dashboard"
        self.query_one("#projects-view").display = view == "projects"
        for button in self.query("#sidebar Button"):
            button.variant = "primary" if button.id == f"nav-{view}" else "default"

    def action_show_dashboard(self) -> None:
        self._show_view("dashboard")

    def action_show_projects(self) -> None:
        self._show_view("projects")
        self._refresh_projects()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "nav-dashboard":
            self.action_show_dashboard()
        elif button_id == "nav-projects":
            self.action_show_projects()
        elif button_id == "project-new":
            self.query_one("#project-form").remove_class("hidden")
            self.query_one("#project-name", Input).focus()
        elif button_id == "project-cancel":
            self.query_one("#project-form").add_class("hidden")
        elif button_id == "project-save":
            self._create_project()
        elif button_id and button_id.startswith("nav-"):
            section = button_id.removeprefix("nav-").replace("-", " ").title()
            self._set_notice(
                f"{section} is being migrated to the native Textual workspace."
            )

    def _create_project(self) -> None:
        name = self.query_one("#project-name", Input).value.strip()
        description = self.query_one("#project-description", Input).value.strip()
        if not name:
            self._set_notice("Project name is required.")
            self.query_one("#project-name", Input).focus()
            return
        try:
            project = self.project_creator(name, description or None)
            selected = self.context_service.select(project.project_id, None)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Project could not be created or selected: {exc}")
            return
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self._update_context_label()
        self.query_one("#project-name", Input).value = ""
        self.query_one("#project-description", Input).value = ""
        self.query_one("#project-form").add_class("hidden")
        self._set_notice(f"Created and selected project: {project.name}")
        self._refresh_projects()
        self._refresh_dashboard()


def run_textual_workspace() -> None:
    """Launch the native Textual Operator Workspace."""
    OperatorWorkspaceApp().run()
