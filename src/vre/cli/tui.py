"""Textual-based interactive Operator Workspace.

The legacy prompt workspace remains available during the staged migration, but
bare `aptt` launches this native terminal application.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
)

from vre.application.context import WorkspaceContextService
from vre.storage import (
    create_engagement,
    create_project,
    list_engagements,
    list_projects,
    set_engagement_status,
    set_project_status,
)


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
    #main { width: 1fr; height: 1fr; padding: 1 2; overflow-y: auto; }
    .section-title { text-style: bold; color: $accent; margin-bottom: 1; }
    #context { color: $text-muted; margin-bottom: 1; }
    #dashboard-view, #projects-view, #engagements-view { height: 1fr; }
    #project-table, #engagement-table { height: 1fr; min-height: 5; }
    .editor {
        border: round $accent;
        padding: 1;
        height: auto;
        margin-top: 1;
    }
    .editor Input { margin-bottom: 1; }
    .editor Button { width: 1fr; }
    .hidden { display: none; }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("d", "show_dashboard", "Dashboard"),
        ("p", "show_projects", "Projects"),
        ("e", "show_engagements", "Engagements"),
    ]

    def __init__(
        self,
        *,
        context_service: Any | None = None,
        project_loader: Callable[[], Sequence[Any]] | None = None,
        project_creator: Callable[[str, str | None], Any] | None = None,
        project_status_setter: Callable[[str, str], None] | None = None,
        engagement_loader: Callable[[str], Sequence[Any]] | None = None,
        engagement_creator: Callable[..., Any] | None = None,
        engagement_status_setter: Callable[[str, str], None] | None = None,
    ) -> None:
        super().__init__()
        self.context_service = context_service or WorkspaceContextService()
        self.project_loader = project_loader or list_projects
        self.project_creator = project_creator or create_project
        self.project_status_setter = project_status_setter or set_project_status
        self.engagement_loader = engagement_loader or (
            lambda project_id: list_engagements(project_id=project_id)
        )
        self.engagement_creator = engagement_creator or (
            lambda project_id, name, objective, **configuration: create_engagement(
                project_id,
                name,
                objective=objective,
                **configuration,
            )
        )
        self.engagement_status_setter = (
            engagement_status_setter or set_engagement_status
        )
        self.active_project: Any | None = None
        self.active_engagement: Any | None = None
        self.selected_engagement_id: str | None = None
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
                    yield DataTable(id="project-table", cursor_type="row")
                    with Horizontal():
                        yield Button(
                            "＋ New project", id="project-new", variant="primary"
                        )
                        yield Button(
                            "Archive active project",
                            id="project-archive",
                            variant="warning",
                        )
                    with Vertical(id="project-form", classes="editor hidden"):
                        yield Input(placeholder="Project name", id="project-name")
                        yield Input(
                            placeholder="Description (optional)",
                            id="project-description",
                        )
                        with Horizontal():
                            yield Button(
                                "Create project", id="project-save", variant="success"
                            )
                            yield Button("Cancel", id="project-cancel")
                with Vertical(id="engagements-view", classes="hidden"):
                    yield Label("Engagements", classes="section-title")
                    yield Static(
                        "Select an engagement to activate it. "
                        "A Project must be active.",
                        id="engagement-details",
                    )
                    yield DataTable(id="engagement-table", cursor_type="row")
                    with Horizontal():
                        yield Button(
                            "＋ New engagement",
                            id="engagement-new",
                            variant="primary",
                        )
                        yield Button(
                            "Close active engagement",
                            id="engagement-close",
                            variant="warning",
                        )
                    with Vertical(
                        id="engagement-form", classes="editor hidden"
                    ):
                        yield Input(
                            placeholder="Engagement name", id="engagement-name"
                        )
                        yield Input(
                            placeholder="Objective (optional)",
                            id="engagement-objective",
                        )
                        yield Label("Assessment profile")
                        yield Select(
                            [
                                ("Black box", "black_box"),
                                ("Gray box", "gray_box"),
                                ("White box", "white_box"),
                                ("Hybrid", "hybrid"),
                            ],
                            value="black_box",
                            allow_blank=False,
                            id="engagement-profile",
                        )
                        yield Label("Operating mode")
                        yield Select(
                            [
                                ("Manual", "manual"),
                                ("Assisted", "assisted"),
                                ("Automated", "automated"),
                            ],
                            value="manual",
                            allow_blank=False,
                            id="engagement-mode",
                        )
                        yield Label("Scope mode")
                        yield Select(
                            [("Scoped", "scoped"), ("Unscoped", "unscoped")],
                            value="scoped",
                            allow_blank=False,
                            id="engagement-scope-mode",
                        )
                        yield Label("Execution impact")
                        yield Select(
                            [
                                ("Passive", "passive"),
                                ("Low impact", "low_impact"),
                                ("Active", "active"),
                                ("Intrusive", "intrusive"),
                            ],
                            value="passive",
                            allow_blank=False,
                            id="engagement-impact",
                        )
                        with Horizontal():
                            yield Button(
                                "Create engagement",
                                id="engagement-save",
                                variant="success",
                            )
                            yield Button(
                                "Cancel", id="engagement-cancel"
                            )
                yield Static("", id="workspace-notice")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#project-table", DataTable).add_columns(
            "Project", "Status", "Description"
        )
        self.query_one("#engagement-table", DataTable).add_columns(
            "Engagement", "Status", "Objective"
        )
        self._restore_context()
        self._refresh_dashboard()
        self._refresh_projects()
        self._refresh_engagements()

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
        engagement = (
            getattr(self.active_engagement, "name", None)
            or "No engagement selected"
        )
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

    def _refresh_engagements(self) -> None:
        table = self.query_one("#engagement-table", DataTable)
        table.clear()
        if self.active_project is None:
            self.query_one("#engagement-details", Static).update(
                "Select a Project before managing its Engagements."
            )
            return
        for engagement in self.engagement_loader(
            str(self.active_project.project_id)
        ):
            table.add_row(
                engagement.name,
                str(engagement.status),
                engagement.objective or "—",
                key=str(engagement.engagement_id),
            )
        self.query_one("#engagement-details", Static).update(
            f"Project: {self.active_project.name}\n"
            "Select an engagement row to view its configuration."
        )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Selecting a row changes the shared Project or Engagement context."""
        if event.data_table.id == "project-table":
            self._select_project(str(event.row_key.value))
        elif event.data_table.id == "engagement-table":
            self._select_engagement(str(event.row_key.value))

    def _select_project(self, project_id: str) -> None:
        try:
            selected = self.context_service.select(project_id, None)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Project could not be selected: {exc}")
            return
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = None
        self._update_context_label()
        self.query_one("#project-details", Static).update(
            f"{selected.project.name}  ·  {selected.project.status}\n"
            f"{selected.project.description or 'No description'}"
        )
        self._refresh_dashboard()
        self._refresh_engagements()
        self._set_notice(f"Selected project: {selected.project.name}")

    def _select_engagement(self, engagement_id: str) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before selecting an Engagement.")
            return
        try:
            selected = self.context_service.select(
                str(self.active_project.project_id), engagement_id
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"Engagement could not be selected: {exc}")
            return
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = str(selected.engagement.engagement_id)
        self._update_context_label()
        self._refresh_dashboard()
        self.query_one("#engagement-details", Static).update(
            f"Project: {selected.project.name}\n"
            f"Engagement: {selected.engagement.name}\n"
            f"Status: {selected.engagement.status}\n"
            f"Objective: {selected.engagement.objective or '—'}\n"
            f"Assessment: {selected.engagement.assessment_profile}\n"
            f"Operating mode: {selected.engagement.operating_mode}\n"
            f"Scope mode: {selected.engagement.scope_mode}\n"
            f"Execution impact: {selected.engagement.execution_impact_profile}"
        )
        self._set_notice(f"Selected engagement: {selected.engagement.name}")

    def _show_view(self, view: str) -> None:
        self.query_one("#dashboard-view").display = view == "dashboard"
        self.query_one("#projects-view").display = view == "projects"
        self.query_one("#engagements-view").display = view == "engagements"
        for button in self.query("#sidebar Button"):
            button.variant = (
                "primary" if button.id == f"nav-{view}" else "default"
            )

    def action_show_dashboard(self) -> None:
        self._show_view("dashboard")

    def action_show_projects(self) -> None:
        self._show_view("projects")
        self._refresh_projects()

    def action_show_engagements(self) -> None:
        self._show_view("engagements")
        self._refresh_engagements()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "nav-dashboard":
            self.action_show_dashboard()
        elif button_id == "nav-projects":
            self.action_show_projects()
        elif button_id == "nav-engagements":
            self.action_show_engagements()
        elif button_id == "project-new":
            self.query_one("#project-form").remove_class("hidden")
            self.query_one("#project-name", Input).focus()
        elif button_id == "project-cancel":
            self.query_one("#project-form").add_class("hidden")
        elif button_id == "project-save":
            self._create_project()
        elif button_id == "project-archive":
            self._archive_active_project()
        elif button_id == "engagement-new":
            self._show_engagement_form()
        elif button_id == "engagement-cancel":
            self.query_one("#engagement-form").add_class("hidden")
        elif button_id == "engagement-save":
            self._create_engagement()
        elif button_id == "engagement-close":
            self._close_active_engagement()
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
        self.selected_engagement_id = None
        self._update_context_label()
        self.query_one("#project-name", Input).value = ""
        self.query_one("#project-description", Input).value = ""
        self.query_one("#project-form").add_class("hidden")
        self._set_notice(f"Created and selected project: {project.name}")
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()

    def _archive_active_project(self) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before archiving it.")
            return
        project_id = str(self.active_project.project_id)
        try:
            self.project_status_setter(project_id, "archived")
        except (OSError, ValueError) as exc:
            self._set_notice(f"Project could not be archived: {exc}")
            return
        try:
            self.context_service.clear()
        except (OSError, ValueError) as exc:
            self._set_notice(
                f"Project archived, but the saved workspace context could not "
                f"be cleared: {exc}"
            )
            return
        project_name = self.active_project.name
        self.active_project = None
        self.active_engagement = None
        self.selected_engagement_id = None
        self._update_context_label()
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._set_notice(f"Archived project: {project_name}")

    def _show_engagement_form(self) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before creating an Engagement.")
            return
        if str(self.active_project.status) != "active":
            self._set_notice("An Engagement can only be created in an active Project.")
            return
        self.query_one("#engagement-form").remove_class("hidden")
        self.query_one("#engagement-name", Input).focus()

    def _create_engagement(self) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before creating an Engagement.")
            return
        name = self.query_one("#engagement-name", Input).value.strip()
        objective = self.query_one("#engagement-objective", Input).value.strip()
        if not name:
            self._set_notice("Engagement name is required.")
            self.query_one("#engagement-name", Input).focus()
            return
        try:
            engagement = self.engagement_creator(
                str(self.active_project.project_id),
                name,
                objective,
                assessment_profile=str(
                    self.query_one("#engagement-profile", Select).value
                ),
                operating_mode=str(
                    self.query_one("#engagement-mode", Select).value
                ),
                scope_mode=str(
                    self.query_one("#engagement-scope-mode", Select).value
                ),
                execution_impact_profile=str(
                    self.query_one("#engagement-impact", Select).value
                ),
            )
            selected = self.context_service.select(
                str(self.active_project.project_id),
                str(engagement.engagement_id),
            )
        except (OSError, ValueError) as exc:
            self._set_notice(
                f"Engagement could not be created or selected: {exc}"
            )
            return
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = str(selected.engagement.engagement_id)
        self.query_one("#engagement-name", Input).value = ""
        self.query_one("#engagement-objective", Input).value = ""
        self.query_one("#engagement-form").add_class("hidden")
        self._update_context_label()
        self._refresh_engagements()
        self._refresh_dashboard()
        self.query_one("#engagement-details", Static).update(
            f"Project: {selected.project.name}\n"
            f"Engagement: {selected.engagement.name}\n"
            f"Status: {selected.engagement.status}\n"
            f"Objective: {selected.engagement.objective or '—'}\n"
            f"Assessment: {selected.engagement.assessment_profile}\n"
            f"Operating mode: {selected.engagement.operating_mode}\n"
            f"Scope mode: {selected.engagement.scope_mode}\n"
            f"Execution impact: {selected.engagement.execution_impact_profile}"
        )
        self._set_notice(f"Created and selected engagement: {engagement.name}")

    def _close_active_engagement(self) -> None:
        if self.active_project is None or self.active_engagement is None:
            self._set_notice("Select an active Engagement before closing it.")
            return
        engagement_id = str(self.active_engagement.engagement_id)
        project_id = str(self.active_project.project_id)
        engagement_name = self.active_engagement.name
        try:
            self.engagement_status_setter(engagement_id, "closed")
            selected = self.context_service.select(project_id, None)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Engagement could not be closed: {exc}")
            return
        self.active_project = selected.project
        self.active_engagement = None
        self.selected_engagement_id = None
        self._update_context_label()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._set_notice(f"Closed engagement: {engagement_name}")


def run_textual_workspace() -> None:
    """Launch the native Textual Operator Workspace."""
    OperatorWorkspaceApp().run()
