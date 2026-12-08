from __future__ import annotations

import asyncio
from types import SimpleNamespace

from textual.widgets import (
    Button,
    DataTable,
    Input,
    Label,
    Select,
    Static,
)

from vre.application.preferences import WorkspacePreferencesStore
from vre.cli.tui import OperatorWorkspaceApp


class _ContextService:
    def __init__(self, projects=None) -> None:
        self.projects = projects or {}
        self.engagements = {}
        self.project = None
        self.engagement = None
        self.clear_calls = 0

    def restore(self):
        return SimpleNamespace(
            project=self.project,
            engagement=self.engagement,
            notice=None,
        )

    def select(self, project_id, engagement_id):
        self.project = self.projects.get(project_id) or SimpleNamespace(
            project_id=project_id,
            name="Pilot project",
            status="active",
            description="",
        )
        self.engagement = (
            self.engagements.get(engagement_id)
            or SimpleNamespace(
                engagement_id=engagement_id,
                project_id=project_id,
                name="Pilot engagement",
                status="active",
                objective="Validate the environment",
                assessment_profile="black_box",
                operating_mode="manual",
                scope_mode="scoped",
                execution_impact_profile="passive",
            )
            if engagement_id
            else None
        )
        return SimpleNamespace(
            project=self.project,
            engagement=self.engagement,
        )

    def clear(self):
        self.clear_calls += 1
        self.project = None
        self.engagement = None


def test_textual_workspace_navigation_and_project_creation() -> None:
    async def scenario() -> None:
        context = _ContextService()
        projects = []

        def create(name, description):
            project = SimpleNamespace(
                project_id="project-1",
                name=name,
                status="active",
                description=description,
            )
            projects.append(project)
            return project

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: projects,
            project_creator=create,
        )
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.click("#nav-projects")
            await pilot.click("#project-new")
            await pilot.click("#project-name")
            await pilot.press(
                "P", "i", "l", "o", "t", "space",
                "p", "r", "o", "j", "e", "c", "t",
            )
            assert app.query_one("#project-name", Input).value == "Pilot project"
            await pilot.click("#project-save")
            await pilot.pause()
            assert app.notice == "Created and selected project: Pilot project"
            assert app.active_project is not None
            assert app.active_project.name == "Pilot project"
            assert app.query_one("#project-table", DataTable).row_count == 1
            await pilot.click("#nav-dashboard")
            assert app.query_one("#dashboard-view").display is True
            dashboard = app.query_one("#dashboard-summary", Static)
            assert "Projects: 1" in str(dashboard.render())
            assert "Active project: Pilot project" in str(dashboard.render())

    asyncio.run(scenario())


def test_textual_project_form_requires_a_name() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            project_creator=lambda _name, _description: None,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-projects")
            await pilot.click("#project-new")
            await pilot.click("#project-save")
            await pilot.pause()
            assert app.notice == "Project name is required."
            assert app.query_one("#project-name", Input).has_focus

    asyncio.run(scenario())


def test_textual_project_row_selection_persists_active_context() -> None:
    async def scenario() -> None:
        project = SimpleNamespace(
            project_id="existing-project",
            name="Existing project",
            status="active",
            description="Imported workspace",
        )
        context = _ContextService(projects={"existing-project": project})
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [project],
            project_creator=lambda _name, _description: None,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-projects")
            table = app.query_one("#project-table", DataTable)
            table.cursor_type = "row"
            table.focus()
            table.move_cursor(row=0)
            table.action_select_cursor()
            await pilot.pause()
            assert app.active_project is not None
            assert app.active_project.project_id == "existing-project"
            assert context.project.project_id == "existing-project"
            assert app.notice == "Selected project: Existing project"

    asyncio.run(scenario())


def test_textual_project_archive_clears_active_context() -> None:
    async def scenario() -> None:
        context = _ContextService()
        archived = []
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            project_status_setter=lambda project_id, status: archived.append(
                (project_id, status)
            ),
        )
        async with app.run_test(size=(120, 50)) as pilot:
            app._select_project("project-1")
            await pilot.pause()
            await pilot.click("#nav-projects")
            await pilot.click("#project-archive")
            await pilot.pause()
            assert archived == [("project-1", "archived")]
            assert context.clear_calls == 1
            assert app.active_project is None
            assert app.active_engagement is None
            assert app.notice == "Archived project: Pilot project"

    asyncio.run(scenario())


def test_textual_project_archive_preserves_context_when_engagements_block_it() -> None:
    async def scenario() -> None:
        context = _ContextService()

        def reject_archive(_project_id, _status):
            raise ValueError("Project has active Engagements.")

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            project_status_setter=reject_archive,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            app._select_project("project-1")
            await pilot.pause()
            await pilot.click("#nav-projects")
            await pilot.click("#project-archive")
            await pilot.pause()
            assert context.clear_calls == 0
            assert app.active_project is not None
            assert app.notice == (
                "Project could not be archived: Project has active Engagements."
            )

    asyncio.run(scenario())


def test_textual_engagement_creation_requires_active_project_and_selects_new_record(
) -> None:
    async def scenario() -> None:
        context = _ContextService()
        created = []

        def create(project_id, name, objective, **configuration):
            engagement = SimpleNamespace(
                engagement_id="engagement-1",
                name=name,
                status="active",
                objective=objective,
                assessment_profile=configuration["assessment_profile"],
                operating_mode=configuration["operating_mode"],
                scope_mode=configuration["scope_mode"],
                execution_impact_profile=configuration["execution_impact_profile"],
            )
            created.append((project_id, name, objective, configuration))
            return engagement

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            engagement_creator=create,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-engagements")
            await pilot.click("#engagement-new")
            await pilot.pause()
            assert app.notice == (
                "Select a Project before creating an Engagement."
            )
            app._select_project("project-1")
            await pilot.pause()
            await pilot.click("#engagement-new")
            name_input = app.query_one("#engagement-name", Input)
            name_input.focus()
            await pilot.press("P", "i", "l", "o", "t", "space", "e", "n", "g")
            objective_input = app.query_one("#engagement-objective", Input)
            objective_input.focus()
            await pilot.press("V", "a", "l", "i", "d", "a", "t", "e")
            save_button = app.query_one("#engagement-save", Button)
            save_button.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert created == [
                (
                    "project-1",
                    "Pilot eng",
                    "Validate",
                    {
                        "assessment_profile": "black_box",
                        "operating_mode": "manual",
                        "scope_mode": "scoped",
                        "execution_impact_profile": "passive",
                    },
                )
            ]
            assert app.active_engagement is not None
            assert app.active_engagement.engagement_id == "engagement-1"
            assert context.engagement.engagement_id == "engagement-1"
            details = app.query_one("#engagement-details", Static).render()
            assert "Assessment profile: black_box" in str(details)
            assert "Execution impact: passive" in str(details)
            assert app.notice == "Created and selected engagement: Pilot eng"

    asyncio.run(scenario())


def test_textual_engagement_close_clears_only_engagement_context() -> None:
    async def scenario() -> None:
        context = _ContextService()
        closed = []
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            engagement_status_setter=lambda engagement_id, status: closed.append(
                (engagement_id, status)
            ),
        )
        async with app.run_test(size=(120, 50)) as pilot:
            app._select_project("project-1")
            app._select_engagement("engagement-1")
            await pilot.pause()
            await pilot.click("#nav-engagements")
            await pilot.click("#engagement-close")
            await pilot.pause()
            assert closed == [("engagement-1", "closed")]
            assert app.active_project is not None
            assert app.active_engagement is None
            assert context.project.project_id == "project-1"
            assert context.engagement is None
            assert app.notice == "Closed engagement: Pilot engagement"

    asyncio.run(scenario())


def test_workspace_restore_focuses_active_project_and_engagement_rows() -> None:
    async def scenario() -> None:
        project = SimpleNamespace(
            project_id="active-project",
            name="Active project",
            status="active",
            description="Current workspace",
        )
        other_project = SimpleNamespace(
            project_id="other-project",
            name="Other project",
            status="active",
            description="",
        )
        engagement = SimpleNamespace(
            engagement_id="active-engagement",
            project_id="active-project",
            name="Active engagement",
            status="active",
            objective="Continue this assessment",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="scoped",
            execution_impact_profile="passive",
        )
        other_engagement = SimpleNamespace(
            engagement_id="other-engagement",
            project_id="active-project",
            name="Other engagement",
            status="active",
            objective="",
            assessment_profile="gray_box",
            operating_mode="assisted",
            scope_mode="scoped",
            execution_impact_profile="low_impact",
        )
        context = _ContextService({"active-project": project})
        context.project = project
        context.engagement = engagement
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [other_project, project],
            engagement_loader=lambda _project_id: [other_engagement, engagement],
        )
        async with app.run_test(size=(120, 50)):
            project_table = app.query_one("#project-table", DataTable)
            engagement_table = app.query_one("#engagement-table", DataTable)
            assert project_table.cursor_type == "row"
            assert project_table.cursor_row == 1
            assert engagement_table.cursor_type == "row"
            assert engagement_table.cursor_row == 1

    asyncio.run(scenario())


def test_workspace_language_setting_persists_and_localizes_navigation(tmp_path) -> None:
    async def scenario() -> None:
        store = WorkspacePreferencesStore(tmp_path / "settings.json")
        project = SimpleNamespace(
            project_id="project-1",
            name="Pilot project",
            status="active",
            description="Test environment",
        )
        engagement = SimpleNamespace(
            engagement_id="engagement-1",
            project_id="project-1",
            name="Pilot engagement",
            status="active",
            objective="Validate the environment",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="scoped",
            execution_impact_profile="passive",
        )
        context = _ContextService({"project-1": project})
        context.project = project
        context.engagement = engagement
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [project],
            engagement_loader=lambda _project_id: [engagement],
            preferences_store=store,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            assert app.selected_engagement_id == "engagement-1"
            await pilot.click("#nav-settings")
            settings_screen = app.screen
            await pilot.click("#language-select")
            await pilot.press("down", "enter")
            await pilot.pause()
            assert app.screen is settings_screen
            assert app.query_one("#settings-view").display
            assert app.language == "ru"
            assert store.load_language() == "ru"
            assert not app.query_one("#language-select", Select).expanded
            assert str(app.query_one("#nav-projects", Button).label) == "Проекты"
            assert str(app.query_one("#project-edit", Button).label) == "Редактировать проект"
            assert str(app.query_one("#engagement-edit", Button).label) == (
                "Редактировать кампанию"
            )
            assert app.query_one("#projects-title", Label).render().plain == "Проекты"
            assert app.query_one("#engagement-profile-label", Label).render().plain == (
                "Профиль тестирования"
            )
            assert app.query_one("#engagement-profile", Select).value == "black_box"
            assert app.query_one("#engagement-mode-label", Label).render().plain == (
                "Режим работы"
            )
            project_details = app.query_one("#project-details", Static).render().plain
            engagement_details = app.query_one("#engagement-details", Static).render().plain
            assert "Активен" in project_details
            assert "Статус: Активен" in engagement_details
            assert "Чёрный ящик" in engagement_details

            app.on_button_pressed(
                Button.Pressed(app.query_one("#nav-scope", Button))
            )
            assert "Раздел «Область тестирования»" in app.notice
            await pilot.click("#nav-settings")

            await pilot.click("#language-select")
            await pilot.press("home", "enter")
            await pilot.pause()
            assert app.language == "en"
            assert store.load_language() == "en"
            assert app.query_one("#projects-title", Label).render().plain == "Projects"
            assert app.query_one("#engagement-profile-label", Label).render().plain == (
                "Assessment profile"
            )
            assert "Status: active" in (
                app.query_one("#engagement-details", Static).render().plain
            )
            assert "black_box" in (
                app.query_one("#engagement-details", Static).render().plain
            )

            await pilot.click("#language-select")
            await pilot.press("down", "enter")
            await pilot.pause()
            assert store.load_language() == "ru"

        # A queued language-change notification can arrive during shutdown.
        # Applying the current preference after unmount must be a harmless no-op.
        app._apply_language()

        restarted = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            preferences_store=store,
        )
        async with restarted.run_test(size=(120, 50)):
            assert restarted.language == "ru"
            assert restarted.query_one("#projects-title", Label).render().plain == "Проекты"
            assert restarted.query_one("#project-details", Static).render().plain == (
                "Выберите проект в таблице, чтобы открыть его рабочее пространство."
            )
            assert restarted.query_one("#engagement-details", Static).render().plain == (
                "Сначала выберите проект для управления кампаниями."
            )
            assert restarted.query_one("#context", Static).render().plain == (
                "Рабочее пространство  /  Проект не выбран  /  Кампания не выбрана"
            )

    asyncio.run(scenario())


def test_engagement_selects_remain_interactive_after_language_change(tmp_path) -> None:
    async def scenario() -> None:
        store = WorkspacePreferencesStore(tmp_path / "settings.json")
        project = SimpleNamespace(
            project_id="select-project",
            name="Select project",
            status="active",
            description="",
        )
        context = _ContextService({"select-project": project})
        context.project = project
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [project],
            engagement_loader=lambda _project_id: [],
            preferences_store=store,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-settings")
            language_select = app.query_one("#language-select", Select)
            await pilot.click("#language-select")
            await pilot.press("down", "enter")
            await pilot.pause()
            assert app.language == "ru"
            assert store.load_language() == "ru"
            assert language_select.value == "ru"
            assert not language_select.expanded

            app._select_project("select-project")
            await pilot.click("#nav-engagements")
            await pilot.click("#engagement-new")
            for widget_id, expected in (
                ("engagement-profile", "gray_box"),
                ("engagement-mode", "assisted"),
                ("engagement-scope-mode", "unscoped"),
                ("engagement-impact", "low_impact"),
            ):
                selector = app.query_one(f"#{widget_id}", Select)
                await pilot.click(f"#{widget_id}")
                assert selector.expanded
                await pilot.press("down", "enter")
                await pilot.pause()
                assert selector.value == expected
                assert not selector.expanded

            await pilot.click("#nav-settings")
            await pilot.click("#language-select")
            await pilot.press("home", "enter")
            await pilot.pause()
            assert app.language == "en"
            assert store.load_language() == "en"
            assert app.query_one("#language-select", Select).value == "en"

    asyncio.run(scenario())


def test_workspace_language_defaults_to_english_and_rejects_unknown_values(tmp_path) -> None:
    store = WorkspacePreferencesStore(tmp_path / "settings.json")
    assert store.load_language() == "en"
    try:
        store.save_language("de")
    except ValueError as exc:
        assert "Unsupported workspace language" in str(exc)
    else:
        raise AssertionError("Unsupported language was accepted")

    try:
        store.save_language([])
    except ValueError as exc:
        assert "Unsupported workspace language" in str(exc)
    else:
        raise AssertionError("Non-string language was accepted")

    store.path.write_text(
        '{"schema_version": 1, "language": []}',
        encoding="utf-8",
    )
    try:
        store.load_language()
    except ValueError as exc:
        assert "Unsupported workspace language" in str(exc)
    else:
        raise AssertionError("Malformed language preference was accepted")



def test_textual_project_metadata_edit_uses_shared_updater_and_refreshes_context() -> None:
    async def scenario() -> None:
        project = SimpleNamespace(
            project_id="project-edit-1",
            name="Before edit",
            description="Before description",
            status="active",
        )
        context = _ContextService({project.project_id: project})
        context.project = project
        engagement = SimpleNamespace(
            engagement_id="engagement-active-during-project-edit",
            project_id=project.project_id,
            name="Active engagement",
            status="active",
            objective="Keep this context active",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="scoped",
            execution_impact_profile="passive",
        )
        context.engagement = engagement
        updates = []

        def update_project(project_id, name, description):
            updates.append((project_id, name, description))
            updated = SimpleNamespace(
                project_id=project_id,
                name=name,
                description=description,
                status="active",
            )
            context.projects[project_id] = updated
            return updated

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: list(context.projects.values()),
            project_updater=update_project,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-projects")
            await pilot.click("#project-edit")
            assert app.query_one("#project-name", Input).value == "Before edit"
            app.query_one("#project-name", Input).value = "After edit"
            app.query_one("#project-description", Input).value = "Updated description"
            await pilot.click("#project-save")
            await pilot.pause()
            assert updates == [
                ("project-edit-1", "After edit", "Updated description")
            ]
            assert app.active_project.name == "After edit"
            assert app.active_engagement is engagement
            assert (
                app.selected_engagement_id
                == "engagement-active-during-project-edit"
            )
            assert app.query_one("#project-details", Static).render().plain.startswith(
                "After edit"
            )
            assert app.query_one("#project-form").has_class("hidden")
            assert app.notice == "Project updated: After edit"

    asyncio.run(scenario())


def test_textual_engagement_metadata_edit_preserves_scope_and_updates_configuration() -> None:
    async def scenario() -> None:
        project = SimpleNamespace(
            project_id="project-edit-2",
            name="Campaign project",
            description="",
            status="active",
        )
        engagement = SimpleNamespace(
            engagement_id="engagement-edit-2",
            project_id=project.project_id,
            name="Before campaign edit",
            objective="Before objective",
            status="active",
            assessment_profile="gray_box",
            operating_mode="assisted",
            scope_mode="unscoped",
            execution_impact_profile="low_impact",
            scope={"include": ["192.0.2.20"]},
            stealth_strategy={"profile": "low_observability"},
            stealth_strategy_version=3,
            lifecycle_entry_point="external_reconnaissance",
        )
        context = _ContextService({project.project_id: project})
        context.project = project
        context.engagement = engagement
        context.engagements[engagement.engagement_id] = engagement
        updates = []

        def update_engagement(engagement_id, name, objective, **configuration):
            updates.append((engagement_id, name, objective, configuration))
            updated = SimpleNamespace(
                **{
                    **vars(engagement),
                    "name": name,
                    "objective": objective,
                    **configuration,
                }
            )
            context.engagements[engagement_id] = updated
            return updated

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [project],
            engagement_loader=lambda _project_id: [context.engagements[
                engagement.engagement_id
            ]],
            engagement_updater=update_engagement,
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-engagements")
            await pilot.click("#engagement-edit")
            app.query_one("#engagement-name", Input).value = "After campaign edit"
            app.query_one("#engagement-objective", Input).value = "Updated objective"
            app.query_one("#engagement-profile", Select).value = "hybrid"
            app.query_one("#engagement-mode", Select).value = "automated"
            app.query_one("#engagement-scope-mode", Select).value = "scoped"
            app.query_one("#engagement-impact", Select).value = "active"
            save_button = app.query_one("#engagement-save", Button)
            save_button.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert updates[0][:3] == (
                "engagement-edit-2",
                "After campaign edit",
                "Updated objective",
            )
            assert updates[0][3] == {
                "assessment_profile": "hybrid",
                "operating_mode": "automated",
                "scope_mode": "scoped",
                "execution_impact_profile": "active",
            }
            assert app.active_engagement.name == "After campaign edit"
            assert app.active_engagement.scope == {"include": ["192.0.2.20"]}
            assert app.active_engagement.stealth_strategy_version == 3
            details = app.query_one("#engagement-details", Static).render().plain
            assert "After campaign edit" in details
            assert "hybrid" in details
            assert app.query_one("#engagement-form").has_class("hidden")
            assert app.notice == "Engagement updated: After campaign edit"

    asyncio.run(scenario())



def test_language_preference_save_failure_rolls_back_selector(tmp_path) -> None:
    class _FailingPreferencesStore:
        def load_language(self) -> str:
            return "en"

        def save_language(self, _language: str) -> None:
            raise OSError("settings directory is read-only")

    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            preferences_store=_FailingPreferencesStore(),
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-settings")
            selector = app.query_one("#language-select", Select)
            await pilot.click("#language-select")
            await pilot.press("down", "enter")
            await pilot.pause()
            assert app.language == "en"
            assert selector.value == "en"
            assert not selector.expanded
            assert app.notice == (
                "Language preference could not be saved: "
                "settings directory is read-only"
            )

    asyncio.run(scenario())


def test_workspace_keyboard_navigation_includes_settings() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.press("s")
            assert app.query_one("#settings-view").display
            await pilot.press("p")
            assert app.query_one("#projects-view").display
            await pilot.press("e")
            assert app.query_one("#engagements-view").display
            await pilot.press("d")
            assert app.query_one("#dashboard-view").display

    asyncio.run(scenario())
