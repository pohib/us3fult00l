"""Textual-based interactive Operator Workspace.

The legacy prompt workspace remains available during the staged migration, but
bare `aptt` launches this native terminal application.
"""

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

_RU = {
    "Scope": "Область тестирования", "Assets & Evidence": "Активы и доказательства",
    "Findings": "Уязвимости", "Core Planner": "Планировщик", "Tasks": "Задачи",
    "Tools": "Инструменты", "Reports & History": "Отчёты и история",
    "Settings": "Настройки", "Operator Dashboard": "Панель оператора",
    "Dashboard": "Обзор", "Projects": "Проекты", "Project": "Проект",
    "Engagements": "Кампании", "Status": "Статус", "active": "Активен",
    "archived": "В архиве", "closed": "Закрыта", "black_box": "Чёрный ящик",
    "gray_box": "Серый ящик", "white_box": "Белый ящик", "hybrid": "Комбинированный",
    "manual": "Ручной", "assisted": "С поддержкой", "automated": "Автоматический",
    "scoped": "В рамках Scope", "unscoped": "Без Scope", "passive": "Пассивный",
    "low_impact": "Низкое воздействие", "intrusive": "Интенсивный",
    "Project could not be selected: ": "Не удалось выбрать проект: ",
    "Engagement could not be selected: ": "Не удалось выбрать кампанию: ",
    "Project could not be created or selected: ": "Не удалось создать или выбрать проект: ",
    "Engagement could not be created or selected: ": "Не удалось создать или выбрать кампанию: ",
    "Project could not be archived: ": "Не удалось архивировать проект: ",
    "Engagement could not be closed: ": "Не удалось закрыть кампанию: ",
    "Could not restore workspace context: ": "Не удалось восстановить контекст: ",
    "Language preference could not be saved: ": "Не удалось сохранить язык интерфейса: ",
    "Select a Project before selecting an Engagement.": "Сначала выберите проект.",
    "Archived project: ": "Проект архивирован: ",
    "Project archived, but the saved workspace context could not be cleared: ":
        "Проект архивирован, но не удалось очистить сохранённый контекст: ",
    "APTT Operator Workspace": "Рабочее пространство APTT",
    "Assessment operations": "Операции тестирования безопасности",
    "Active project": "Активный проект", "Active engagement": "Активная кампания",
    "Selected project": "Выбран проект", "Selected engagement": "Выбрана кампания",
    "Created and selected project": "Проект создан и выбран",
    "Created and selected engagement": "Кампания создана и выбрана",
    "Closed engagement": "Кампания закрыта",
    "Description": "Описание", "Engagement": "Кампания", "Objective": "Цель",
    "＋ New project": "＋ Новый проект", "Archive active project": "Архивировать проект",
    "Create project": "Создать проект", "Cancel": "Отмена",
    "＋ New engagement": "＋ Новая кампания",
    "Close active engagement": "Закрыть кампанию", "Create engagement": "Создать кампанию",
    "Project name": "Название проекта", "Description (optional)": "Описание (необязательно)",
    "Engagement name": "Название кампании", "Objective (optional)": "Цель (необязательно)",
    "Assessment profile": "Профиль тестирования", "Operating mode": "Режим работы",
    "Scope mode": "Режим Scope", "Execution impact": "Уровень воздействия",
    "Black box": "Чёрный ящик", "Gray box": "Серый ящик",
    "White box": "Белый ящик", "Hybrid": "Комбинированный",
    "Manual": "Ручной", "Assisted": "С поддержкой", "Automated": "Автоматический",
    "Scoped": "В рамках Scope", "Unscoped": "Без Scope",
    "Passive": "Пассивный", "Low impact": "Низкое воздействие",
    "Active": "Активный", "Intrusive": "Интенсивный",
    "Loading workspace…": "Загрузка рабочего пространства…",
    "Welcome to APTT. Select a workspace section from the sidebar.": (
        "Добро пожаловать в APTT. Выберите раздел в боковом меню."
    ),
    "Select a project row to make it the active workspace.": (
        "Выберите проект в таблице, чтобы открыть его рабочее пространство."
    ),
    "Select an engagement to activate it. A Project must be active.": (
        "Выберите кампанию. Для этого сначала должен быть активен проект."
    ),
    "Select a Project before managing its Engagements.": (
        "Сначала выберите проект для управления кампаниями."
    ),
    "Select an engagement row to view its configuration.": (
        "Выберите кампанию в таблице, чтобы увидеть её параметры."
    ),
    "Choose a section to continue your assessment.": (
        "Выберите раздел, чтобы продолжить тестирование."
    ),
    "Workspace language": "Язык интерфейса",
    "Choose the language used by the interactive workspace.": (
        "Выберите язык интерактивного рабочего пространства."
    ),
    "English": "Английский", "Russian": "Русский",
    "No description": "Описание отсутствует", "No project selected": "Проект не выбран",
    "No engagement selected": "Кампания не выбрана", "None": "Нет",
    "Project name is required.": "Укажите название проекта.",
    "Select an active Project before editing it.": "Выберите активный проект для редактирования.",
    "Select an active Engagement before editing it.": (
        "Выберите активную кампанию для редактирования."
    ),
    "Only active engagements can be edited.": "Редактировать можно только активные кампании.",
    "Project could not be updated: ": "Не удалось обновить проект: ",
    "Engagement could not be updated: ": "Не удалось обновить кампанию: ",
    "Edit active project": "Редактировать проект",
    "Save project": "Сохранить проект",
    "Project updated": "Проект обновлён",
    "Edit active engagement": "Редактировать кампанию",
    "Save engagement": "Сохранить кампанию",
    "Engagement updated": "Кампания обновлена",
    "Engagement name is required.": "Укажите название кампании.",
    "Select a Project before creating an Engagement.": "Сначала выберите проект.",
    "An Engagement can only be created in an active Project.": (
        "Кампанию можно создать только в активном проекте."
    ),
    "Select a Project before archiving it.": "Сначала выберите проект для архивации.",
    "Select an active Engagement before closing it.": "Сначала выберите активную кампанию.",
    "Active workspace": "Рабочее пространство",
}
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
        ("s", "show_settings", "Settings"),
    ]

    def __init__(
        self,
        *,
        context_service: Any | None = None,
        project_loader: Callable[[], Sequence[Any]] | None = None,
        project_creator: Callable[[str, str | None], Any] | None = None,
        project_status_setter: Callable[[str, str], None] | None = None,
        project_updater: Callable[[str, str, str | None], Any] | None = None,
        engagement_loader: Callable[[str], Sequence[Any]] | None = None,
        engagement_creator: Callable[..., Any] | None = None,
        engagement_updater: Callable[..., Any] | None = None,
        engagement_status_setter: Callable[[str, str], None] | None = None,
        preferences_store: Any | None = None,
    ) -> None:
        super().__init__()
        from vre.application.context import WorkspaceContextService
        from vre.application.preferences import WorkspacePreferencesStore
        from vre.storage import (
            create_engagement,
            create_project,
            list_engagements,
            list_projects,
            set_engagement_status,
            set_project_status,
            update_engagement,
            update_project,
        )

        self.context_service = context_service or WorkspaceContextService()
        if preferences_store is None:
            preferences_store = WorkspacePreferencesStore()
        self.preferences_store = preferences_store
        try:
            self.language = self.preferences_store.load_language()
        except (OSError, ValueError):
            self.language = "en"
        self.project_loader = project_loader or list_projects
        self.project_creator = project_creator or create_project
        self.project_updater = project_updater or update_project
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
        self.engagement_updater = engagement_updater or update_engagement
        self.engagement_status_setter = (
            engagement_status_setter or set_engagement_status
        )
        self.active_project: Any | None = None
        self.active_engagement: Any | None = None
        self.selected_engagement_id: str | None = None
        self.editing_project_id: str | None = None
        self.editing_engagement_id: str | None = None
        self.notice = ""

    def _tr(self, value: str) -> str:
        return _RU.get(value, value) if self.language == "ru" else value

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="workspace"):
            with Vertical(id="sidebar"):
                yield Label("APTT", classes="section-title")
                yield Button(self._tr("Dashboard"), id="nav-dashboard", variant="primary")
                yield Button(self._tr("Projects"), id="nav-projects")
                yield Button(self._tr("Engagements"), id="nav-engagements")
                yield Button(self._tr("Scope"), id="nav-scope")
                yield Button(self._tr("Assets & Evidence"), id="nav-assets")
                yield Button(self._tr("Findings"), id="nav-findings")
                yield Button(self._tr("Core Planner"), id="nav-planner")
                yield Button(self._tr("Tasks"), id="nav-tasks")
                yield Button(self._tr("Tools"), id="nav-tools")
                yield Button(self._tr("Reports & History"), id="nav-reports")
                yield Button(self._tr("Settings"), id="nav-settings")
            with Vertical(id="main"):
                yield Static("Loading workspace…", id="context")
                with Vertical(id="dashboard-view"):
                    yield Label(
                        self._tr("Operator Dashboard"),
                        id="dashboard-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr("Welcome to APTT. Select a workspace section from the sidebar."),
                        id="dashboard-summary",
                    )
                with Vertical(id="projects-view", classes="hidden"):
                    yield Label(self._tr("Projects"), id="projects-title", classes="section-title")
                    yield Static(
                        self._tr("Select a project row to make it the active workspace."),
                        id="project-details",
                    )
                    yield DataTable(id="project-table", cursor_type="row")
                    with Horizontal():
                        yield Button(
                            "＋ New project", id="project-new", variant="primary"
                        )
                        yield Button(
                            "Edit active project",
                            id="project-edit",
                            disabled=True,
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
                    yield Label(
                        self._tr("Engagements"),
                        id="engagements-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr("Select an engagement to activate it. A Project must be active."),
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
                            "Edit active engagement",
                            id="engagement-edit",
                            disabled=True,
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
                        yield Label(self._tr("Assessment profile"), id="engagement-profile-label")
                        yield Select(
                            [
                                (self._tr("Black box"), "black_box"),
                                (self._tr("Gray box"), "gray_box"),
                                (self._tr("White box"), "white_box"),
                                (self._tr("Hybrid"), "hybrid"),
                            ],
                            value="black_box",
                            allow_blank=False,
                            id="engagement-profile",
                        )
                        yield Label(self._tr("Operating mode"), id="engagement-mode-label")
                        yield Select(
                            [
                                (self._tr("Manual"), "manual"),
                                (self._tr("Assisted"), "assisted"),
                                (self._tr("Automated"), "automated"),
                            ],
                            value="manual",
                            allow_blank=False,
                            id="engagement-mode",
                        )
                        yield Label(self._tr("Scope mode"), id="engagement-scope-mode-label")
                        yield Select(
                            [(self._tr("Scoped"), "scoped"), (self._tr("Unscoped"), "unscoped")],
                            value="scoped",
                            allow_blank=False,
                            id="engagement-scope-mode",
                        )
                        yield Label(self._tr("Execution impact"), id="engagement-impact-label")
                        yield Select(
                            [
                                (self._tr("Passive"), "passive"),
                                (self._tr("Low impact"), "low_impact"),
                                (self._tr("Active"), "active"),
                                (self._tr("Intrusive"), "intrusive"),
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
                with Vertical(id="settings-view", classes="hidden"):
                    yield Label(self._tr("Settings"), id="settings-title", classes="section-title")
                    yield Label(self._tr("Workspace language"), id="language-label")
                    yield Static(
                        self._tr("Choose the language used by the interactive workspace."),
                        id="language-description",
                    )
                    yield Select(
                        [(self._tr("English"), "en"), (self._tr("Russian"), "ru")],
                        value=self.language,
                        allow_blank=False,
                        id="language-select",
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
        # _apply_language performs the initial localized render as well as
        # subsequent locale updates; avoid rebuilding the same tables twice.
        self._apply_language()

    def _restore_context(self) -> None:
        try:
            restored = self.context_service.restore()
        except (OSError, ValueError) as exc:
            self._set_notice(f"Could not restore workspace context: {exc}")
            return
        self.active_project = restored.project
        self.active_engagement = restored.engagement
        self.selected_engagement_id = (
            str(restored.engagement.engagement_id)
            if restored.engagement is not None
            else None
        )
        if restored.notice:
            self._set_notice(restored.notice)
        self._update_context_label()

    def _set_notice(self, message: str) -> None:
        """Keep a testable, stable notice value and render it in the workspace."""
        translated = self._tr(message)
        if self.language == "ru" and translated == message:
            for english, russian in _RU.items():
                if english.endswith(": ") and message.startswith(english):
                    translated = russian + message[len(english):]
                    break
        self.notice = translated
        self.query_one("#workspace-notice", Static).update(translated)

    def _update_context_label(self) -> None:
        project = (
            getattr(self.active_project, "name", None)
            or self._tr("No project selected")
        )
        engagement = (
            getattr(self.active_engagement, "name", None)
            or self._tr("No engagement selected")
        )
        self.query_one("#context", Static).update(
            f"{self._tr('Active workspace')}  /  {project}  /  {engagement}"
        )

    def _refresh_dashboard(self) -> None:
        projects = self.project_loader()
        project_name = getattr(self.active_project, "name", self._tr("None"))
        engagement_name = getattr(self.active_engagement, "name", self._tr("None"))
        self.query_one("#dashboard-summary", Static).update(
            f"{self._tr('Projects')}: {len(projects)}\n"
            f"{self._tr('Active project')}: {project_name}\n"
            f"{self._tr('Active engagement')}: {engagement_name}\n\n"
            f"{self._tr('Choose a section to continue your assessment.')}"
        )

    def _refresh_projects(self) -> None:
        self.query_one("#project-edit", Button).disabled = (
            self.active_project is None or self.active_project.status != "active"
        )
        table = self.query_one("#project-table", DataTable)
        table.clear()
        if self.active_project is None:
            self.query_one("#project-details", Static).update(
                self._tr("Select a project row to make it the active workspace.")
            )
        active_row = None
        for row_index, project in enumerate(self.project_loader()):
            table.add_row(
                project.name,
                self._tr(str(project.status)),
                project.description or "—",
                key=str(project.project_id),
            )
            if (
                self.active_project is not None
                and str(project.project_id) == str(self.active_project.project_id)
            ):
                active_row = row_index
        if active_row is not None:
            table.move_cursor(row=active_row)

    def _refresh_engagements(self) -> None:
        table = self.query_one("#engagement-table", DataTable)
        table.clear()
        self.query_one("#engagement-edit", Button).disabled = (
            self.active_engagement is None
            or self.active_engagement.status != "active"
        )
        if self.active_project is None:
            self.query_one("#engagement-details", Static).update(
                self._tr("Select a Project before managing its Engagements.")
            )
            return
        active_row = None
        for row_index, engagement in enumerate(
            self.engagement_loader(str(self.active_project.project_id))
        ):
            table.add_row(
                engagement.name,
                self._tr(str(engagement.status)),
                engagement.objective or "—",
                key=str(engagement.engagement_id),
            )
            if (
                self.active_engagement is not None
                and str(engagement.engagement_id)
                == str(self.active_engagement.engagement_id)
            ):
                active_row = row_index
        if active_row is not None:
            table.move_cursor(row=active_row)
        if self.active_engagement is not None:
            self._render_engagement_details(
                self.active_project,
                self.active_engagement,
            )
        else:
            self.query_one("#engagement-details", Static).update(
                f"{self._tr('Project')}: {self.active_project.name}\n"
                f"{self._tr('Select an engagement row to view its configuration.')}"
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
        self._render_project_details(selected.project)
        self._refresh_dashboard()
        self._refresh_engagements()
        self._set_notice(f"{self._tr('Selected project')}: {selected.project.name}")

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
        self._render_engagement_details(selected.project, selected.engagement)
        self._set_notice(f"{self._tr('Selected engagement')}: {selected.engagement.name}")

    def _show_view(self, view: str) -> None:
        self.query_one("#dashboard-view").display = view == "dashboard"
        self.query_one("#projects-view").display = view == "projects"
        self.query_one("#engagements-view").display = view == "engagements"
        self.query_one("#settings-view").display = view == "settings"
        for button in self.query("#sidebar Button"):
            button.variant = (
                "primary" if button.id == f"nav-{view}" else "default"
            )

    def action_show_dashboard(self) -> None:
        self._show_view("dashboard")
        self._refresh_dashboard()

    def action_show_projects(self) -> None:
        self._show_view("projects")
        self._refresh_projects()

    def action_show_engagements(self) -> None:
        self._show_view("engagements")
        self._refresh_engagements()

    def action_show_settings(self) -> None:
        self._show_view("settings")

    def on_select_changed(self, event: Select.Changed) -> None:
        # Textual may deliver a queued Select.Changed while the test runner or
        # terminal is tearing down the active Screen. Do not touch the DOM then.
        if not self.is_mounted or not self.is_running:
            return
        if event.select.id != "language-select":
            return
        language = str(event.value)
        if language == self.language:
            return
        try:
            self.preferences_store.save_language(language)
        except (OSError, ValueError) as exc:
            # Select updates its value before emitting Changed. If persistence
            # fails, restore the committed preference so the visible control
            # cannot disagree with the language actually used by the workspace.
            event.select.value = self.language
            self._set_notice(f"Language preference could not be saved: {exc}")
            return
        self.language = language
        self._apply_language()
        message = "Язык интерфейса изменён." if language == "ru" else "Workspace language updated."
        self._set_notice(message)

    def _apply_language(self) -> None:
        # Ignore late preference notifications after the active Textual Screen
        # has been unmounted; all widget updates below require a live DOM.
        if not self.is_mounted or not self.is_running:
            return
        self.title = self._tr("APTT Operator Workspace")
        self.sub_title = self._tr("Assessment operations")
        labels = {
            "nav-dashboard": "Dashboard", "nav-projects": "Projects",
            "nav-engagements": "Engagements", "nav-scope": "Scope",
            "nav-assets": "Assets & Evidence", "nav-findings": "Findings",
            "nav-planner": "Core Planner", "nav-tasks": "Tasks",
            "nav-tools": "Tools", "nav-reports": "Reports & History",
            "nav-settings": "Settings", "project-new": "＋ New project",
            "project-archive": "Archive active project",
            "project-edit": "Edit active project",
            "project-save": "Save project" if self.editing_project_id else "Create project",
            "project-cancel": "Cancel", "engagement-new": "＋ New engagement",
            "engagement-edit": "Edit active engagement",
            "engagement-close": "Close active engagement",
            "engagement-save": (
                "Save engagement" if self.editing_engagement_id else "Create engagement"
            ),
            "engagement-cancel": "Cancel",
        }
        for widget_id, label in labels.items():
            self.query_one(f"#{widget_id}", Button).label = self._tr(label)
        self.query_one("#dashboard-title", Label).update(self._tr("Operator Dashboard"))
        self.query_one("#projects-title", Label).update(self._tr("Projects"))
        self.query_one("#engagements-title", Label).update(self._tr("Engagements"))
        self.query_one("#settings-title", Label).update(self._tr("Settings"))
        for widget_id, label in {
            "engagement-profile-label": "Assessment profile",
            "engagement-mode-label": "Operating mode",
            "engagement-scope-mode-label": "Scope mode",
            "engagement-impact-label": "Execution impact",
        }.items():
            self.query_one(f"#{widget_id}", Label).update(self._tr(label))
        self.query_one("#language-label", Label).update(self._tr("Workspace language"))
        self.query_one("#language-description", Static).update(
            self._tr("Choose the language used by the interactive workspace.")
        )
        self.query_one("#project-name", Input).placeholder = self._tr("Project name")
        self.query_one("#project-description", Input).placeholder = self._tr(
            "Description (optional)"
        )
        self.query_one("#engagement-name", Input).placeholder = self._tr("Engagement name")
        self.query_one("#engagement-objective", Input).placeholder = self._tr(
            "Objective (optional)"
        )
        # Keep the language selector's option model stable while handling its
        # own Changed event. Replacing its options here emits another Changed
        # notification and can re-enter language persistence with a stale value.
        # Language names are intentionally self-identifying in both locales.
        self.query_one("#engagement-profile", Select).set_options(
            [(self._tr(label), value) for label, value in (
                ("Black box", "black_box"), ("Gray box", "gray_box"),
                ("White box", "white_box"), ("Hybrid", "hybrid"),
            )]
        )
        self.query_one("#engagement-mode", Select).set_options(
            [(self._tr(label), value) for label, value in (
                ("Manual", "manual"), ("Assisted", "assisted"),
                ("Automated", "automated"),
            )]
        )
        self.query_one("#engagement-scope-mode", Select).set_options(
            [(self._tr(label), value) for label, value in (
                ("Scoped", "scoped"), ("Unscoped", "unscoped"),
            )]
        )
        self.query_one("#engagement-impact", Select).set_options(
            [(self._tr(label), value) for label, value in (
                ("Passive", "passive"), ("Low impact", "low_impact"),
                ("Active", "active"), ("Intrusive", "intrusive"),
            )]
        )
        projects = self.query_one("#project-table", DataTable)
        engagements = self.query_one("#engagement-table", DataTable)
        projects.clear(columns=True)
        engagements.clear(columns=True)
        projects.add_columns(*(self._tr(x) for x in ("Project", "Status", "Description")))
        engagements.add_columns(*(self._tr(x) for x in ("Engagement", "Status", "Objective")))
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._update_context_label()
        if self.active_project is not None:
            self._render_project_details(self.active_project)
        if self.active_engagement is not None and self.active_project is not None:
            self._render_engagement_details(self.active_project, self.active_engagement)

    def _render_project_details(self, project: Any) -> None:
        self.query_one("#project-details", Static).update(
            f"{project.name}  ·  {self._tr(str(project.status))}\n"
            f"{project.description or self._tr('No description')}"
        )
        self.query_one("#project-edit", Button).disabled = project.status != "active"

    def _render_engagement_details(self, project: Any, engagement: Any) -> None:
        self.query_one("#engagement-edit", Button).disabled = (
            engagement.status != "active"
        )
        self.query_one("#engagement-details", Static).update(
            f"{self._tr('Project')}: {project.name}\n"
            f"{self._tr('Engagement')}: {engagement.name}\n"
            f"{self._tr('Status')}: {self._tr(str(engagement.status))}\n"
            f"{self._tr('Objective')}: {engagement.objective or '—'}\n"
            f"{self._tr('Assessment profile')}: "
            f"{self._tr(str(engagement.assessment_profile))}\n"
            f"{self._tr('Operating mode')}: "
            f"{self._tr(str(engagement.operating_mode))}\n"
            f"{self._tr('Scope mode')}: {self._tr(str(engagement.scope_mode))}\n"
            f"{self._tr('Execution impact')}: "
            f"{self._tr(str(engagement.execution_impact_profile))}"
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "nav-dashboard":
            self.action_show_dashboard()
        elif button_id == "nav-projects":
            self.action_show_projects()
        elif button_id == "nav-engagements":
            self.action_show_engagements()
        elif button_id == "nav-settings":
            self.action_show_settings()
        elif button_id == "project-new":
            self._start_project_creation()
        elif button_id == "project-edit":
            self._start_project_edit()
        elif button_id == "project-cancel":
            self.editing_project_id = None
            self.query_one("#project-form").add_class("hidden")
            self.query_one("#project-save", Button).label = self._tr("Create project")
        elif button_id == "project-save":
            self._create_project()
        elif button_id == "project-archive":
            self._archive_active_project()
        elif button_id == "engagement-new":
            self._show_engagement_form()
        elif button_id == "engagement-edit":
            self._start_engagement_edit()
        elif button_id == "engagement-cancel":
            self.editing_engagement_id = None
            self.query_one("#engagement-form").add_class("hidden")
            self.query_one("#engagement-save", Button).label = self._tr("Create engagement")
        elif button_id == "engagement-save":
            self._create_engagement()
        elif button_id == "engagement-close":
            self._close_active_engagement()
        elif button_id and button_id.startswith("nav-"):
            sections = {
                "nav-scope": "Scope",
                "nav-assets": "Assets & Evidence",
                "nav-findings": "Findings",
                "nav-planner": "Core Planner",
                "nav-tasks": "Tasks",
                "nav-tools": "Tools",
                "nav-reports": "Reports & History",
            }
            section = self._tr(sections.get(button_id, "Workspace"))
            if self.language == "ru":
                self._set_notice(
                    f"Раздел «{section}» переносится в рабочее пространство Textual."
                )
            else:
                self._set_notice(
                    f"{section} is being migrated to the native Textual workspace."
                )

    def _start_project_creation(self) -> None:
        self.editing_project_id = None
        self.query_one("#project-name", Input).value = ""
        self.query_one("#project-description", Input).value = ""
        self.query_one("#project-save", Button).label = self._tr("Create project")
        self.query_one("#project-form").remove_class("hidden")
        self.query_one("#project-name", Input).focus()

    def _start_project_edit(self) -> None:
        if self.active_project is None or self.active_project.status != "active":
            self._set_notice("Select an active Project before editing it.")
            return
        self.editing_project_id = str(self.active_project.project_id)
        self.query_one("#project-name", Input).value = self.active_project.name
        self.query_one("#project-description", Input).value = (
            self.active_project.description or ""
        )
        self.query_one("#project-save", Button).label = self._tr("Save project")
        self.query_one("#project-form").remove_class("hidden")
        self.query_one("#project-name", Input).focus()

    def _create_project(self) -> None:
        name = self.query_one("#project-name", Input).value.strip()
        description = self.query_one("#project-description", Input).value.strip()
        if not name:
            self._set_notice(self._tr("Project name is required."))
            self.query_one("#project-name", Input).focus()
            return
        editing_id = self.editing_project_id
        try:
            if editing_id:
                project = self.project_updater(editing_id, name, description or None)
                selected_project = project
                selected_engagement = self.active_engagement
            else:
                project = self.project_creator(name, description or None)
                selected = self.context_service.select(project.project_id, None)
                selected_project = selected.project
                selected_engagement = selected.engagement
        except (OSError, ValueError) as exc:
            action = "updated" if editing_id else "created or selected"
            self._set_notice(f"Project could not be {action}: {exc}")
            return
        self.active_project = selected_project
        self.active_engagement = selected_engagement
        self.selected_engagement_id = (
            str(selected_engagement.engagement_id)
            if selected_engagement is not None
            else None
        )
        self.editing_project_id = None
        self._update_context_label()
        self.query_one("#project-name", Input).value = ""
        self.query_one("#project-description", Input).value = ""
        self.query_one("#project-form").add_class("hidden")
        self.query_one("#project-save", Button).label = self._tr("Create project")
        notice = "Project updated" if editing_id else "Created and selected project"
        self._set_notice(f"{self._tr(notice)}: {project.name}")
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._render_project_details(selected_project)
        if selected_engagement is not None:
            self._render_engagement_details(selected_project, selected_engagement)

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
        self.editing_engagement_id = None
        self.query_one("#engagement-name", Input).value = ""
        self.query_one("#engagement-objective", Input).value = ""
        self.query_one("#engagement-save", Button).label = self._tr("Create engagement")
        if self.active_project is None:
            self._set_notice("Select a Project before creating an Engagement.")
            return
        if str(self.active_project.status) != "active":
            self._set_notice("An Engagement can only be created in an active Project.")
            return
        self.query_one("#engagement-form").remove_class("hidden")
        self.query_one("#engagement-name", Input).focus()

    def _start_engagement_edit(self) -> None:
        if self.active_project is None or self.active_engagement is None:
            self._set_notice("Select an active Engagement before editing it.")
            return
        if self.active_engagement.status != "active":
            self._set_notice("Only active engagements can be edited.")
            return
        engagement = self.active_engagement
        self.editing_engagement_id = str(engagement.engagement_id)
        self.query_one("#engagement-name", Input).value = engagement.name
        self.query_one("#engagement-objective", Input).value = engagement.objective
        for widget_id, value in (
            ("engagement-profile", engagement.assessment_profile),
            ("engagement-mode", engagement.operating_mode),
            ("engagement-scope-mode", engagement.scope_mode),
            ("engagement-impact", engagement.execution_impact_profile),
        ):
            self.query_one(f"#{widget_id}", Select).value = value
        self.query_one("#engagement-save", Button).label = self._tr("Save engagement")
        self.query_one("#engagement-form").remove_class("hidden")
        self.query_one("#engagement-name", Input).focus()

    def _create_engagement(self) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before creating an Engagement.")
            return
        name = self.query_one("#engagement-name", Input).value.strip()
        objective = self.query_one("#engagement-objective", Input).value.strip()
        if not name:
            self._set_notice(self._tr("Engagement name is required."))
            self.query_one("#engagement-name", Input).focus()
            return
        editing_id = self.editing_engagement_id
        configuration = {
            "assessment_profile": str(
                self.query_one("#engagement-profile", Select).value
            ),
            "operating_mode": str(self.query_one("#engagement-mode", Select).value),
            "scope_mode": str(self.query_one("#engagement-scope-mode", Select).value),
            "execution_impact_profile": str(
                self.query_one("#engagement-impact", Select).value
            ),
        }
        try:
            if editing_id:
                engagement = self.engagement_updater(
                    editing_id, name, objective, **configuration
                )
                selected_project = self.active_project
                selected_engagement = engagement
            else:
                engagement = self.engagement_creator(
                    str(self.active_project.project_id),
                    name,
                    objective,
                    **configuration,
                )
                selected = self.context_service.select(
                    str(self.active_project.project_id),
                    str(engagement.engagement_id),
                )
                selected_project = selected.project
                selected_engagement = selected.engagement
        except (OSError, ValueError) as exc:
            action = "updated" if editing_id else "created or selected"
            self._set_notice(f"Engagement could not be {action}: {exc}")
            return
        self.active_project = selected_project
        self.active_engagement = selected_engagement
        self.selected_engagement_id = str(selected_engagement.engagement_id)
        self.editing_engagement_id = None
        self.query_one("#engagement-name", Input).value = ""
        self.query_one("#engagement-objective", Input).value = ""
        self.query_one("#engagement-form").add_class("hidden")
        self.query_one("#engagement-save", Button).label = self._tr("Create engagement")
        self._update_context_label()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._render_engagement_details(selected_project, selected_engagement)
        notice = "Engagement updated" if editing_id else "Created and selected engagement"
        self._set_notice(f"{self._tr(notice)}: {engagement.name}")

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
        self._set_notice(f"{self._tr('Closed engagement')}: {engagement_name}")


def run_textual_workspace() -> None:
    """Launch the native Textual Operator Workspace."""
    OperatorWorkspaceApp().run()
