from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime
from types import SimpleNamespace
from typing import Any

from textual.widgets import (
    Button,
    Checkbox,
    DataTable,
    Input,
    Label,
    Select,
    Static,
    TextArea,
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
            context=SimpleNamespace(stage_id=getattr(self, "stage_id", None)),
            notice=None,
        )

    def select(self, project_id, engagement_id):
        self.project = self.projects.get(project_id) or SimpleNamespace(
            project_id=project_id,
            name="Pilot project",
            status="active",
            description="",
        )
        previous_engagement_id = getattr(self.engagement, "engagement_id", None)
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
        if previous_engagement_id != engagement_id:
            self.stage_id = None
        return SimpleNamespace(
            project=self.project,
            engagement=self.engagement,
            context=SimpleNamespace(stage_id=getattr(self, "stage_id", None)),
        )

    def clear(self):
        self.clear_calls += 1
        self.project = None
        self.engagement = None
        self.stage_id = None

    def select_stage(self, stage_id):
        if self.engagement is None:
            raise ValueError("No active Engagement.")
        self.stage_id = stage_id
        return SimpleNamespace(
            project=self.project,
            engagement=self.engagement,
            context=SimpleNamespace(stage_id=self.stage_id),
        )


def test_planner_campaign_refresh_shows_operation_candidates(tmp_path) -> None:
    project = SimpleNamespace(
        project_id="campaign-project",
        name="Campaign project",
        status="active",
        description="",
    )
    engagement = SimpleNamespace(
        engagement_id="campaign-engagement",
        project_id="campaign-project",
        name="Campaign",
        status="active",
        objective="",
        assessment_profile="gray_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        execution_impact_profile="passive",
        model_dump=lambda mode="json": {
            "engagement_id": "campaign-engagement",
            "assessment_profile": "gray_box",
            "operating_mode": "assisted",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
            "stealth_strategy": {},
        },
    )
    context = _ContextService({"campaign-project": project})
    context.project = project
    context.engagement = engagement
    resolver_arguments = {}
    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        operation_evidence_resolver=lambda engagement_id, sources, **loaders: (
            resolver_arguments.update(
                engagement_id=engagement_id, sources=sources, loaders=loaders
            ) or {}
        ),
        operation_reviewed_evidence_loader=lambda _engagement_id: {},
        report_loader=lambda **_kwargs: [{"id": 42, "parser": "nmap"}],
    )

    async def scenario() -> None:
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-planner")
            await pilot.pause()
            app.query_one("#planner-operation", Select).value = (
                "network.service_inventory"
            )
            app._configure_planner_operation()
            app.query_one("#planner-input-0", Input).value = "192.0.2.10"
            app.query_one("#planner-evidence-source", Select).value = (
                "network_report_artifact:42"
            )
            await pilot.click("#planner-campaign-refresh")
            await pilot.pause()
            rendered = str(
                app.query_one("#planner-preview-details", Static).render()
            )
            assert "Campaign operation refresh" in rendered
            assert "network.service_inventory" in rendered
            assert "does not save plans" in rendered
            assert resolver_arguments["engagement_id"] == "campaign-engagement"
            assert resolver_arguments["sources"][0]["target"] == "192.0.2.10"
            assert callable(resolver_arguments["loaders"]["load_network_report"])
    asyncio.run(scenario())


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
            table.focus()
            await pilot.press("enter")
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
            stealth_history_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-engagements")
            await pilot.pause()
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
                        "lifecycle_entry_point": "external_reconnaissance",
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
            stealth_history_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(120, 50)) as pilot:
            app._select_project("project-1")
            app._select_engagement("engagement-1")
            await pilot.pause()
            await pilot.click("#nav-engagements")
            await pilot.pause()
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
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.pause()
            await pilot.click("#nav-projects")
            await pilot.pause()
            project_table = app.query_one("#project-table", DataTable)
            assert project_table.cursor_type == "row"
            assert project_table.cursor_row == 1

            # Engagement focus is restored when its own view becomes visible;
            # checking the hidden table while Projects is active is not meaningful.
            await pilot.click("#nav-engagements")
            await pilot.pause()
            engagement_table = app.query_one("#engagement-table", DataTable)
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
            app.query_one("#nav-settings", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#nav-settings")
            settings_screen = app.screen
            app.query_one("#main").scroll_end(animate=False)
            app.query_one("#language-ru", Button).scroll_visible(animate=False)
            await pilot.pause()
            app.on_button_pressed(Button.Pressed(app.query_one("#language-ru", Button)))
            await pilot.pause()
            assert app.screen is settings_screen
            assert app.query_one("#settings-view").display
            assert app.language == "ru"
            assert store.load_language() == "ru"
            assert app.query_one("#language-ru", Button).variant == "primary"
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
            assert app.query_one("#scope-view").display
            assert not app.query_one("#dashboard-view").display
            app.query_one("#nav-settings", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#nav-settings")

            app.query_one("#main").scroll_end(animate=False)
            app.query_one("#language-en", Button).scroll_visible(animate=False)
            await pilot.pause()
            app.on_button_pressed(Button.Pressed(app.query_one("#language-en", Button)))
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

            app.query_one("#main").scroll_end(animate=False)
            app.query_one("#language-ru", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#language-ru")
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
                "Выберите кампанию. Для этого сначала должен быть активен проект."
            )
            assert restarted.query_one("#context", Static).render().plain == (
                "Рабочее пространство  /  Проект не выбран  /  Кампания не выбрана"
            )

    asyncio.run(scenario())


def test_engagement_selects_remain_interactive_after_language_change(tmp_path) -> None:
    async def scenario() -> None:
        import time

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
        stage = "app-created"
        timeline: list[str] = []

        def snapshot(label: str) -> None:
            """Capture enough UI geometry and focus state to locate flaky input."""
            elapsed = time.monotonic()
            try:
                focused = app.focused
                focus_state = (
                    f"{type(focused).__name__}(id={getattr(focused, 'id', None)!r}, "
                    f"region={getattr(focused, 'region', None)!r})"
                    if focused is not None else "None"
                )
            except Exception as exc:  # diagnostics must never hide the original failure
                focus_state = f"<unavailable: {type(exc).__name__}: {exc}>"
            try:
                screens = [
                    f"{type(screen).__name__}(id={getattr(screen, 'id', None)!r}, "
                    f"mounted={getattr(screen, 'is_mounted', None)!r})"
                    for screen in app.screen_stack
                ]
            except Exception as exc:
                screens = [f"<unavailable: {type(exc).__name__}: {exc}>"]

            rows = [
                f"[TUI-DIAG +{elapsed:.6f}s] {label}",
                f"  app: mounted={app.is_mounted!r}, language={getattr(app, 'language', None)!r}",
                f"  screen_stack={screens}",
                f"  focused={focus_state}",
            ]
            for widget_id in (
                "main", "engagements-view", "engagement-form",
                "engagement-name", "engagement-profile", "engagement-mode",
                "engagement-scope-mode", "engagement-impact",
            ):
                try:
                    widget = app.query_one(f"#{widget_id}")
                    attrs = [
                        f"type={type(widget).__name__}",
                        f"region={getattr(widget, 'region', None)!r}",
                        f"size={getattr(widget, 'size', None)!r}",
                        f"display={getattr(widget, 'display', None)!r}",
                        f"visible={getattr(widget, 'visible', None)!r}",
                        f"has_focus={getattr(widget, 'has_focus', None)!r}",
                    ]
                    for attr in ("expanded", "value", "disabled"):
                        if hasattr(widget, attr):
                            attrs.append(f"{attr}={getattr(widget, attr)!r}")
                    parent = widget.parent
                    ancestors = []
                    for _ in range(4):
                        if parent is None:
                            break
                        ancestors.append(
                            f"{type(parent).__name__}(id={parent.id!r}, "
                            f"region={parent.region!r}, "
                            f"scroll_offset={getattr(parent, 'scroll_offset', None)!r})"
                        )
                        parent = parent.parent
                    rows.append(f"  #{widget_id}: " + ", ".join(attrs))
                    if ancestors:
                        rows.append("    ancestors: " + " -> ".join(ancestors))
                except Exception as exc:
                    rows.append(f"  #{widget_id}: <unavailable: {type(exc).__name__}: {exc}>")
            timeline.extend(rows)
            print("\n".join(rows), flush=True)

        try:
            async with app.run_test(size=(120, 50)) as pilot:
                stage = "settings-nav-scroll"
                app.query_one("#nav-settings", Button).scroll_visible(animate=False)
                await pilot.pause()
                snapshot(stage)

                stage = "settings-nav-click"
                await pilot.click("#nav-settings")
                snapshot(stage)

                stage = "settings-scroll-end"
                app.query_one("#main").scroll_end(animate=False)
                app.query_one("#language-ru", Button).scroll_visible(animate=False)
                await pilot.pause()
                snapshot(stage)

                stage = "switch-language-to-ru"
                app.on_button_pressed(Button.Pressed(app.query_one("#language-ru", Button)))
                await pilot.pause()
                snapshot(stage)
                assert app.language == "ru"
                assert store.load_language() == "ru"
                assert app.query_one("#language-ru", Button).variant == "primary"

                stage = "select-project"
                app._select_project("select-project")
                await pilot.pause()
                snapshot(stage)
                assert app.screen.id == "_default"

                stage = "engagements-nav-scroll"
                nav_engagements = app.query_one("#nav-engagements", Button)
                nav_engagements.scroll_visible(animate=False)
                await pilot.pause()
                snapshot(stage)

                stage = "engagements-nav-click"
                await pilot.click(nav_engagements)
                await pilot.pause()
                snapshot(stage)
                assert app.screen.id == "_default"
                assert app.query_one("#engagements-view").display

                stage = "engagement-new-scroll"
                engagement_new = app.query_one("#engagement-new", Button)
                engagement_new.scroll_visible(animate=False)
                await pilot.pause()
                snapshot(stage)

                stage = "engagement-new-click"
                await pilot.click(engagement_new)
                await pilot.pause()
                snapshot(stage)
                assert app.screen.id == "_default"
                assert app.focused.id == "engagement-name"

                for widget_id, expected in (
                    ("engagement-profile", "gray_box"),
                    ("engagement-mode", "assisted"),
                    ("engagement-scope-mode", "unscoped"),
                    ("engagement-impact", "low_impact"),
                ):
                    selector = app.query_one(f"#{widget_id}", Select)
                    stage = f"{widget_id}:scroll"
                    selector.scroll_visible(animate=False)
                    await pilot.pause()
                    snapshot(stage)

                    stage = f"{widget_id}:click-focus"
                    await pilot.click(selector)
                    await pilot.pause()
                    snapshot(stage)
                    assert selector.has_focus, f"{widget_id} did not receive focus after click"

                    stage = f"{widget_id}:keyboard-open"
                    await pilot.press("enter")
                    await pilot.pause()
                    snapshot(stage)
                    assert selector.expanded, f"{widget_id} did not expand after Enter"

                    stage = f"{widget_id}:keyboard-select"
                    await pilot.press("down", "enter")
                    await pilot.pause()
                    snapshot(stage)
                    assert selector.value == expected
                    assert not selector.expanded
                    assert app.screen.id == "_default"

                # Open a selector, switch language, then verify the same widget
                # can be opened again after localization has completed.
                profile = app.query_one("#engagement-profile", Select)
                stage = "profile:pre-language-click-focus"
                await pilot.click("#engagement-profile")
                await pilot.pause()
                snapshot(stage)
                assert profile.has_focus

                stage = "profile:pre-language-keyboard-open"
                await pilot.press("enter")
                await pilot.pause()
                snapshot(stage)
                assert profile.expanded

                stage = "change-language-to-en"
                app._change_language("en")
                await pilot.pause()
                snapshot(stage)
                assert app.screen.id == "_default"
                assert not profile.expanded
                assert app.language == "en"
                assert store.load_language() == "en"
                assert app.query_one("#language-en", Button).variant == "primary"
                assert profile.value == "gray_box"

                stage = "profile:post-language-scroll"
                profile.scroll_visible(animate=False)
                await pilot.pause()
                snapshot(stage)

                stage = "profile:post-language-click-focus"
                await pilot.click(profile)
                await pilot.pause()
                snapshot(stage)
                assert profile.has_focus

                stage = "profile:post-language-keyboard-open"
                await pilot.press("enter")
                await pilot.pause()
                snapshot(stage)
                assert profile.expanded
                stage = "profile:escape"
                await pilot.press("escape")
                await pilot.pause()
                snapshot(stage)
        except BaseException as exc:
            print(
                "\n========== ENGAGEMENT SELECT TUI FAILURE =========="
                f"\nfailed_stage={stage}"
                f"\nexception={type(exc).__name__}: {exc}"
                "\n--- diagnostic timeline (chronological) ---",
                flush=True,
            )
            print("\n".join(timeline), flush=True)
            try:
                snapshot(f"FAILURE FINAL STATE: {stage}")
            except Exception as diagnostic_exc:
                print(f"[TUI-DIAG] final snapshot failed: {diagnostic_exc!r}", flush=True)
            print("========== END ENGAGEMENT SELECT TUI FAILURE ==========", flush=True)
            raise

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
            stealth_history_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#nav-engagements")
            await pilot.pause()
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
            app.query_one("#nav-settings", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#nav-settings")
            app.query_one("#main").scroll_end(animate=False)
            app.query_one("#language-ru", Button).scroll_visible(animate=False)
            await pilot.pause()
            app.on_button_pressed(Button.Pressed(app.query_one("#language-ru", Button)))
            await pilot.pause()
            assert app.language == "en"
            assert app.query_one("#language-en", Button).variant == "primary"
            assert app.query_one("#language-ru", Button).variant == "default"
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


def test_textual_scope_policy_editor_saves_version_and_records_decision() -> None:
    async def scenario() -> None:
        from datetime import UTC, datetime, timedelta
        from uuid import uuid4

        engagement_id = str(uuid4())
        context = _ContextService()
        history = []
        decisions = []
        saved = []

        def save(policy, *, created_by, change_reason):
            saved.append((policy, created_by, change_reason))
            history.append({
                "version": policy.version, "created_at": datetime.now(UTC),
                "created_by": created_by, "change_reason": change_reason,
                "policy": policy,
            })

        def record(request, *, created_by):
            decision = SimpleNamespace(
                decision_id=str(uuid4()), target=request.target,
                action=request.action,
                allowed=True,
                reason="Target, action, and time window are permitted.",
            )
            decisions.append((request, created_by, decision))
            return decision

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            scope_policy_saver=save,
            scope_history_loader=lambda _engagement_id: history,
            scope_policy_loader=lambda _engagement_id: history[-1]["policy"] if history else None,
            scope_decision_recorder=record,
            scope_decision_loader=lambda _engagement_id, **_kwargs: [
                {"decision": item[2], "policy_version": 1} for item in decisions
            ],
        )
        async with app.run_test(size=(140, 60)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-scope")
            await pilot.pause()
            now = datetime.now(UTC)
            app.query_one("#scope-inclusion", Input).value = "example.org"
            app.query_one("#scope-reason", Input).value = "Approved campaign boundary"
            app.query_one("#scope-valid-from", Input).value = (
                now - timedelta(minutes=1)
            ).isoformat()
            app.query_one("#scope-valid-until", Input).value = (now + timedelta(days=2)).isoformat()
            app.query_one("#main").scroll_end(animate=False)
            await pilot.pause()
            await pilot.click("#scope-save")
            await pilot.pause()
            assert len(saved) == 1
            assert saved[0][0].version == 1
            assert saved[0][0].inclusions[0].value == "example.org"
            assert app.query_one("#scope-history-table", DataTable).row_count == 1
            app.query_one("#scope-target", Input).value = "api.example.org"
            app.query_one("#main").scroll_end(animate=False)
            await pilot.pause()
            await pilot.click("#scope-evaluate")
            await pilot.pause()
            assert len(decisions) == 1
            assert decisions[0][0].target == "api.example.org"
            assert app.query_one("#scope-decisions-table", DataTable).row_count == 1
            assert "Scope decision recorded" in app.notice

    asyncio.run(scenario())


def test_textual_assets_screen_adds_asset_and_shows_engagement_evidence() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        engagement_id = str(uuid4())
        assets = []
        observations = []

        def add_asset(_engagement_id, asset_type, value, **kwargs):
            asset = SimpleNamespace(
                asset_id="asset-1", asset_type=asset_type,
                canonical_value=value.lower(), display_name=kwargs.get("display_name"),
            )
            observation = SimpleNamespace(
                observation_id="observation-1", source=kwargs["source"],
                source_ref=kwargs.get("source_ref"), confidence=kwargs["confidence"],
                details=kwargs["details"], observed_at=kwargs["observed_at"],
                created_by=kwargs["created_by"],
            )
            assets.append({
                "asset": asset,
                "observation_count": 1,
                "latest_observed_at": observation.observed_at,
            })
            observations.append(observation)
            return asset, observation

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_adder=add_asset,
            asset_loader=lambda _engagement_id: assets,
            observation_loader=lambda _asset_id, _engagement_id: observations,
            report_loader=lambda **_kwargs: [],
        )
        async with app.run_test(size=(140, 60)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-assets")
            await pilot.pause()
            new_button = app.query_one("#asset-new", Button)
            new_button.scroll_visible(animate=False)
            new_button.focus()
            await pilot.pause()
            assert not new_button.disabled
            await pilot.press("enter")
            await pilot.pause()
            assert not app.query_one("#asset-form").has_class("hidden")
            app.query_one("#asset-value", Input).value = "WWW.Example.Test."
            app.query_one("#asset-source", Input).value = "manual"
            app.query_one("#asset-details-json", Input).value = '{"owner":"blue-team"}'
            app.query_one("#asset-observed-at", Input).value = "2026-12-08T10:00:00Z"
            app.query_one("#asset-created-by", Input).value = "analyst"
            save_button = app.query_one("#asset-save", Button)
            app.query_one("#main").scroll_end(animate=False)
            save_button.scroll_visible(animate=False)
            await pilot.pause()
            assert save_button.visible
            assert not save_button.disabled
            save_button.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert app.query_one("#asset-table", DataTable).row_count == 1
            assert app.query_one("#asset-evidence-table", DataTable).row_count == 1
            assert observations and observations[0].created_by == "analyst"
            assert observations[0].details == {"owner": "blue-team"}
            assert observations[0].observed_at.isoformat() == "2026-12-08T10:00:00+00:00"
            assert app.selected_asset_id == "asset-1"
            assert "Asset observation saved" in app.notice

    asyncio.run(scenario())



def test_textual_asset_relationship_workflow_uses_engagement_scoped_service() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        engagement_id = str(uuid4())
        source_asset = SimpleNamespace(
            asset_id="asset-source", asset_type="host", canonical_value="host-a",
            display_name="Host A",
        )
        target_asset = SimpleNamespace(
            asset_id="asset-target", asset_type="application", canonical_value="app-a",
            display_name="Application A",
        )
        assets = [
            {"asset": source_asset, "observation_count": 1, "latest_observed_at": "2026-12-08"},
            {"asset": target_asset, "observation_count": 1, "latest_observed_at": "2026-12-08"},
        ]
        relationships = []
        calls = []

        def add_relationship(engagement, source_id, target_id, relation_type, **kwargs):
            calls.append((engagement, source_id, target_id, relation_type, kwargs))
            relationship = SimpleNamespace(
                relationship_id="relationship-1",
                source_asset_id=source_id,
                target_asset_id=target_id,
                relationship_type=relation_type,
                source=kwargs["source"],
                confidence=kwargs["confidence"],
            )
            relationships.append(relationship)
            return relationship

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_loader=lambda _engagement_id: assets,
            observation_loader=lambda _asset_id, _engagement_id: [],
            asset_relationship_adder=add_relationship,
            relationship_loader=lambda _engagement_id, asset_id=None: relationships,
            finding_loader=lambda _engagement_id: [],
            recommendation_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(150, 65)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-assets")
            await pilot.pause()
            app._select_asset("asset-source")
            await pilot.click("#asset-relationship-new")
            await pilot.pause()
            target = app.query_one("#asset-relationship-target", Select)
            assert target.value == "asset-target"
            app.query_one("#asset-relationship-source", Input).value = "nmap"
            app.query_one("#asset-relationship-ref", Input).value = "scan:host-a"
            app.query_one("#asset-relationship-evidence", Input).value = (
                '{"scanner":"nmap","finding":"host-discovery"}'
            )
            app.query_one("#asset-relationship-observed-at", Input).value = (
                "2026-12-08T11:00:00Z"
            )
            app.query_one("#asset-relationship-created-by", Input).value = "analyst"
            app.query_one("#main").scroll_end(animate=False)
            app.query_one("#asset-relationship-save", Button).scroll_visible(animate=False)
            await pilot.pause()
            app.on_button_pressed(
                Button.Pressed(app.query_one("#asset-relationship-save", Button))
            )
            await pilot.pause()

            assert calls == [(
                engagement_id,
                "asset-source",
                "asset-target",
                "depends_on",
                {
                    "source": "nmap",
                    "source_ref": "scan:host-a",
                    "confidence": "medium",
                    "evidence": {"scanner": "nmap", "finding": "host-discovery"},
                    "observed_at": datetime.fromisoformat("2026-12-08T11:00:00+00:00"),
                    "created_by": "analyst",
                },
            )]
            table = app.query_one("#asset-relationship-table", DataTable)
            assert table.row_count == 1
            assert "Asset relationship saved" in app.notice

            app.query_one("#asset-relationship-new", Button).scroll_visible(
                animate=False
            )
            await pilot.pause()
            await pilot.click("#asset-relationship-new")
            await pilot.pause()
            app.query_one("#asset-relationship-ref", Input).value = ""
            app.on_button_pressed(
                Button.Pressed(app.query_one("#asset-relationship-save", Button))
            )
            await pilot.pause()
            assert len(calls) == 1
            assert "Relationship evidence reference is required" in app.notice

            def reject_relationship(*_args, **_kwargs):
                raise ValueError("Both relationship assets must be linked to this engagement.")

            app.asset_relationship_adder = reject_relationship
            app.query_one("#asset-relationship-ref", Input).value = "external:asset-link"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#asset-relationship-save", Button))
            )
            await pilot.pause()
            assert "Asset relationship could not be saved" in app.notice
            assert "Both relationship assets" in app.notice

    asyncio.run(scenario())


def test_textual_attack_paths_workspace_builds_evaluates_and_shows_evidence() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        engagement_id = str(uuid4())
        source_id, terminal_id, unrelated_id = (str(uuid4()) for _ in range(3))
        relationship_id, unrelated_relationship_id = str(uuid4()), str(uuid4())
        source_asset = SimpleNamespace(
            asset_id=source_id, asset_type="host", canonical_value="host-a",
            display_name="Host A",
        )
        terminal_asset = SimpleNamespace(
            asset_id=terminal_id, asset_type="application", canonical_value="app-a",
            display_name="Application A",
        )
        unrelated_asset = SimpleNamespace(
            asset_id=unrelated_id, asset_type="host", canonical_value="host-b",
            display_name="Host B",
        )
        assets = [
            {"asset": source_asset, "observation_count": 1, "latest_observed_at": "2026-12-11"},
            {"asset": terminal_asset, "observation_count": 1, "latest_observed_at": "2026-12-11"},
            {"asset": unrelated_asset, "observation_count": 1, "latest_observed_at": "2026-12-11"},
        ]
        relationships = [
            SimpleNamespace(
                relationship_id=relationship_id, engagement_id=engagement_id,
                source_asset_id=source_id, target_asset_id=terminal_id,
                relationship_type="depends_on", source="manual", confidence="unverified",
            ),
            SimpleNamespace(
                relationship_id=unrelated_relationship_id, engagement_id=engagement_id,
                source_asset_id=unrelated_id, target_asset_id=source_id,
                relationship_type="runs_on_host", source="manual", confidence="unverified",
            ),
        ]
        claims = []
        create_calls = []
        evidence = SimpleNamespace(
            record_id=str(uuid4()), evidence_kind="validation", outcome="observed",
            source="test", task_id=None, artifact_id=None, artifact_sha256=None,
            recorded_at=datetime.fromisoformat("2026-12-11T12:00:00+00:00"),
            actor="analyst",
        )
        evidence_records = [evidence]
        impact_evidence_records = []
        evidence_calls = []

        def create_claim(engagement, **kwargs):
            create_calls.append((engagement, kwargs))
            claim = SimpleNamespace(
                claim_id=str(uuid4()), engagement_id=engagement,
                source_asset_id=kwargs["source_asset_id"],
                terminal_asset_id=kwargs["terminal_asset_id"],
                relationship_ids=tuple(kwargs["relationship_ids"]),
                impact_objective=kwargs["impact_objective"],
            )
            claims.append(claim)
            return claim

        def add_evidence(engagement, **kwargs):
            evidence_calls.append((engagement, kwargs))
            record = SimpleNamespace(
                record_id=str(uuid4()),
                evidence_kind=kwargs["evidence_kind"],
                outcome=kwargs["outcome"],
                source=kwargs["source"],
                task_id=kwargs["task_id"],
                artifact_id=kwargs["artifact_id"],
                artifact_sha256=kwargs["artifact_sha256"],
                recorded_at=datetime.fromisoformat("2026-12-11T12:30:00+00:00"),
                actor=kwargs["actor"],
            )
            if kwargs["subject_kind"] == "relationship":
                evidence_records.append(record)
            else:
                impact_evidence_records.append(record)
            return record

        def evaluate_path(_engagement, claim_id):
            return SimpleNamespace(
                claim_id=claim_id, state="hypothesized", impact_state="missing",
                edges=[SimpleNamespace(
                    state="observed", evidence_ids=[evidence.record_id], blockers=[]
                )],
                blockers=["Edge 1: transition is observed."],
            )

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_loader=lambda _engagement_id: assets,
            observation_loader=lambda _asset_id, _engagement_id: [],
            relationship_loader=lambda _engagement_id, asset_id=None: relationships,
            report_loader=lambda engagement_id: [],
            attack_path_claim_creator=create_claim,
            attack_path_claim_loader=lambda _engagement_id: claims,
            attack_path_evaluator=evaluate_path,
            evidence_record_loader=lambda _engagement_id, **filters: (
                evidence_records
                if filters.get("subject_kind") == "relationship"
                else impact_evidence_records
            ),
            evidence_record_adder=add_evidence,
            finding_loader=lambda _engagement_id: [],
            recommendation_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(160, 70)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-assets")
            await pilot.pause()

            selector = app.query_one("#attack-path-relationship", Select)
            selector.value = relationship_id
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-add-edge", Button))
            )
            await pilot.pause()
            assert app.query_one("#attack-path-draft-table", DataTable).row_count == 1
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-undo-edge", Button))
            )
            await pilot.pause()
            assert app.query_one("#attack-path-draft-table", DataTable).row_count == 0
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-add-edge", Button))
            )
            await pilot.pause()
            assert app.query_one("#attack-path-draft-table", DataTable).row_count == 1

            selector.value = unrelated_relationship_id
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-add-edge", Button))
            )
            await pilot.pause()
            assert app.query_one("#attack-path-draft-table", DataTable).row_count == 1
            assert "previous relationship target" in app.notice

            app.query_one("#attack-path-impact", Input).value = (
                "Unauthorized access to the application data"
            )
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-create", Button))
            )
            await pilot.pause()

            assert len(create_calls) == 1
            assert create_calls[0][0] == engagement_id
            assert create_calls[0][1] == {
                "source_asset_id": source_id,
                "terminal_asset_id": terminal_id,
                "relationship_ids": [relationship_id],
                "impact_objective": "Unauthorized access to the application data",
                "created_by": "operator",
            }
            assert app.query_one("#attack-path-table", DataTable).row_count == 1
            assert app.query_one("#attack-path-evaluate", Button).disabled is False

            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evaluate", Button))
            )
            await pilot.pause()
            assert "Hypothesized" in str(
                app.query_one("#attack-path-details", Static).render()
            )
            assert app.query_one("#attack-path-evidence-table", DataTable).row_count == 1

            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evidence-new", Button))
            )
            await pilot.pause()
            subject = app.query_one("#attack-path-evidence-subject", Select)
            subject.value = f"relationship:{relationship_id}"
            app.query_one("#attack-path-evidence-kind", Select).value = "validation"
            app.query_one("#attack-path-evidence-outcome", Select).value = "validated"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evidence-save", Button))
            )
            await pilot.pause()
            assert not evidence_calls
            assert "succeeded in-scope Task" in app.notice
            app.query_one("#attack-path-evidence-task", Input).value = "task-1"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evidence-save", Button))
            )
            await pilot.pause()
            assert not evidence_calls
            assert "immutable Task Artifact and SHA-256" in app.notice

            app.query_one("#attack-path-evidence-kind", Select).value = "observation"
            app.query_one("#attack-path-evidence-outcome", Select).value = "observed"
            app.query_one("#attack-path-evidence-source", Input).value = "manual"
            app.query_one("#attack-path-evidence-actor", Input).value = "analyst"
            app.query_one("#attack-path-evidence-context", Input).value = "{}"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evidence-save", Button))
            )
            await pilot.pause()
            assert len(evidence_calls) == 1
            assert evidence_calls[0][0] == engagement_id
            assert evidence_calls[0][1]["subject_kind"] == "relationship"
            assert evidence_calls[0][1]["subject_id"] == relationship_id
            assert evidence_calls[0][1]["context"] == {
                "relationship_id": relationship_id,
                "source_asset_id": source_id,
                "target_asset_id": terminal_id,
            }
            assert app.query_one("#attack-path-evidence-table", DataTable).row_count == 2

            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evidence-new", Button))
            )
            await pilot.pause()
            subject.value = f"path_claim:{claims[0].claim_id}"
            app.query_one("#attack-path-evidence-context", Input).value = (
                '{"operator_note":"impact observed"}'
            )
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-path-evidence-save", Button))
            )
            await pilot.pause()
            assert len(evidence_calls) == 2
            assert evidence_calls[1][1]["subject_kind"] == "path_claim"
            assert evidence_calls[1][1]["subject_id"] == claims[0].claim_id
            assert evidence_calls[1][1]["context"] == {
                "operator_note": "impact observed",
                "impact_objective": "Unauthorized access to the application data",
            }
            assert app.query_one("#attack-path-evidence-table", DataTable).row_count == 3

    asyncio.run(scenario())


def test_textual_findings_screen_updates_status_and_refreshes_events() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        engagement_id = str(uuid4())
        finding = SimpleNamespace(
            title="Exposed admin panel", severity="high", host="192.0.2.10",
            description="Administrative interface is exposed.", port=443,
            source="nuclei_json", cve_ids=[], cwe_ids=[],
        )
        record = SimpleNamespace(
            finding_id="finding-1", finding=finding, status="new", occurrence_count=2,
        )
        updates = []
        events = []

        def update(_engagement_id, finding_id, status, **kwargs):
            updates.append((finding_id, status, kwargs))
            record.status = status

        def load_events(_engagement_id, _finding_id):
            return events

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            finding_loader=lambda _engagement_id: [record],
            finding_status_updater=update,
            finding_events_loader=load_events,
        )
        async with app.run_test(size=(140, 60)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-findings")
            await pilot.pause()
            table = app.query_one("#finding-table", DataTable)
            table.move_cursor(row=0)
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert app.selected_finding_id == "finding-1"
            app.query_one("#finding-status", Select).value = "confirmed"
            app.query_one("#finding-note", Input).value = "Verified manually"
            app.query_one("#main").scroll_end(animate=False)
            await pilot.pause()
            await pilot.click("#finding-update")
            await pilot.pause()
            assert updates[0][0:2] == ("finding-1", "confirmed")
            assert updates[0][2]["note"] == "Verified manually"
            assert record.status == "confirmed"

    asyncio.run(scenario())


def test_textual_recommendations_screen_updates_engagement_status() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        engagement_id = str(uuid4())
        recommendation = SimpleNamespace(
            priority="high", objective="Enumerate exposed services",
            target="192.0.2.10", tool="nmap", status="suggested",
            reason="Service inventory is incomplete", missing_data=["service versions"],
            expected_evidence="Service and version fingerprints",
            tool_integration_level="command_guidance",
            tool_selection_reason="Best fit for the missing service inventory",
            tool_constraints=["requires explicit target scope"],
            next_action="Review the proposed scan before queuing it",
        )
        record = SimpleNamespace(
            recommendation_id="recommendation-1", recommendation=recommendation,
            last_seen="2026-12-08T00:00:00Z",
        )
        updates = []

        def update(recommendation_id, status, selected_engagement_id):
            updates.append((recommendation_id, status, selected_engagement_id))
            recommendation.status = status

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            recommendation_loader=lambda _engagement_id: [record],
            recommendation_status_updater=update,
        )
        async with app.run_test(size=(140, 60)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-recommendations")
            await pilot.pause()
            table = app.query_one("#recommendation-table", DataTable)
            table.move_cursor(row=0)
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert app.selected_recommendation_id == "recommendation-1"
            app.query_one("#recommendation-status", Select).value = "executed"
            app.query_one("#main").scroll_end(animate=False)
            await pilot.pause()
            await pilot.click("#recommendation-update")
            await pilot.pause()
            assert updates == [("recommendation-1", "executed", engagement_id)]
            assert recommendation.status == "executed"

    asyncio.run(scenario())


def test_textual_evidence_workspace_imports_scanner_artifact_and_reviews_provenance() -> None:
    async def scenario() -> None:
        from types import SimpleNamespace
        from uuid import uuid4

        engagement_id = str(uuid4())
        imported = []
        reports = [{
            "id": 41, "created_at": "2026-12-08T01:00:00Z", "parser": "nmap_xml",
            "finding_count": 1, "service_count": 2, "vulnerability_count": 0,
        }]
        report = SimpleNamespace(
            engagement_id=engagement_id, parser="nmap_xml",
            source_name="scan.xml", source_sha256="a" * 64,
            hosts=[1], services=[1, 2], findings=[1], components=[],
            vulnerabilities=[], warnings=[],
        )

        def import_report(path, **kwargs):
            imported.append((path, kwargs))
            return 41, report

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_loader=lambda _engagement_id: [],
            observation_loader=lambda _asset_id, _engagement_id: [],
            report_importer=import_report,
            report_loader=lambda **_kwargs: reports,
            report_detail_loader=lambda report_id: report if report_id == 41 else None,
            report_source_loader=lambda _engagement_id, report_id: (
                {
                    "size_bytes": 128,
                    "media_type": "application/xml",
                    "sha256": "a" * 64,
                } if report_id == 41 else None
            ),
            finding_loader=lambda _engagement_id: [],
            recommendation_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(150, 65)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-assets")
            await pilot.pause()
            app.query_one("#evidence-file", Input).value = "C:/scans/scan.xml"
            app.query_one("#main").scroll_end(animate=False)
            await pilot.pause()
            app.on_button_pressed(Button.Pressed(app.query_one("#evidence-import", Button)))
            await pilot.pause()
            assert imported == [(
                "C:/scans/scan.xml",
                {"input_format": "auto", "engagement_id": engagement_id, "enrich": False},
            )]
            table = app.query_one("#evidence-report-table", DataTable)
            assert table.row_count == 1
            table.move_cursor(row=0)
            table.focus()
            await pilot.press("enter")
            await pilot.pause()
            details = app.query_one("#evidence-report-details", Static).render().plain
            assert "Report #41" in details
            assert "scan.xml" in details
            assert "a" * 64 in details
            assert "Scanner evidence imported as report #41" in app.notice
            retention_note = app.query_one("#evidence-import-note", Static).render().plain
            assert "Original scanner bytes are retained" in retention_note
            assert "Original source: 128 bytes" in details
            assert "application/xml" in details
            assert "SHA-256 verified" in details
            app._select_evidence_report(41)
            refreshed_details = app.query_one(
                "#evidence-report-details", Static
            ).render().plain
            assert refreshed_details.count("Report #41") == 1
            app.report_source_loader = lambda _engagement_id, _report_id: (
                (_ for _ in ()).throw(RuntimeError("source digest mismatch"))
            )
            app._select_evidence_report(41)
            integrity_details = app.query_one(
                "#evidence-report-details", Static
            ).render().plain
            assert "integrity verification failed" in integrity_details
            assert "source digest mismatch" in integrity_details

    asyncio.run(scenario())


def test_campaign_management_screens_localize_after_runtime_language_switch(tmp_path) -> None:
    async def scenario() -> None:
        store = WorkspacePreferencesStore(tmp_path / "settings.json")
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            preferences_store=store,
            report_loader=lambda **_kwargs: [],
        )
        async with app.run_test(size=(150, 65)) as pilot:
            app.query_one("#nav-settings", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#nav-settings")
            app.query_one("#main").scroll_end(animate=False)
            app.query_one("#language-ru", Button).scroll_visible(animate=False)
            await pilot.pause()
            app.on_button_pressed(Button.Pressed(app.query_one("#language-ru", Button)))
            await pilot.pause()
            await pilot.click("#nav-scope")
            await pilot.pause()
            assert app.query_one("#scope-title", Label).render().plain == "Область тестирования"
            assert app.query_one("#scope-kind-label", Label).render().plain == "Тип включения"
            assert (
                app.query_one("#scope-inclusion", Input).placeholder
                == "Правила включения через ;"
            )
            assert app.query_one("#scope-ports", Input).placeholder.startswith(
                "Порты для всех правил"
            )
            await pilot.click("#nav-assets")
            await pilot.pause()
            assert (
                app.query_one("#evidence-artifacts-title", Label).render().plain
                == "Артефакты сканирования"
            )
            assert (
                app.query_one("#evidence-file", Input).placeholder
                == "Путь к файлу результатов сканирования"
            )
            assert (
                app.query_one("#asset-relationship-target-label", Label).render().plain
                == "Целевой актив"
            )
            assert (
                app.query_one("#asset-relationship-type-label", Label).render().plain
                == "Тип связи"
            )
            assert (
                app.query_one("#asset-relationship-ref-label", Label).render().plain
                == "Ссылка на доказательство связи"
            )
            assert app.query_one("#asset-type-label", Label).render().plain == "Тип актива"
            assert app.query_one("#asset-type", Select).value == "hostname"
            assert app.query_one("#asset-confidence", Select).value == "medium"
            assert app.query_one("#asset-relationship-type", Select).value == "depends_on"
            assert app.query_one("#scope-eval-action", Select).value == "passive_collection"
            await pilot.click("#nav-findings")
            await pilot.pause()
            assert app.query_one("#findings-title", Label).render().plain == "Уязвимости"
            await pilot.click("#nav-recommendations")
            await pilot.pause()
            assert app.query_one("#recommendations-title", Label).render().plain == "Рекомендации"
            await pilot.click("#nav-engagements")
            await pilot.pause()
            assert (
                app.query_one("#strategy-profile-label", Label).render().plain
                == "Профиль стратегии скрытности"
            )
            assert (
                app.query_one("#strategy-history-title", Label).render().plain
                == "История стратегии скрытности"
            )

    asyncio.run(scenario())


def test_campaign_management_layout_mounts_in_narrow_terminal() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            scope_policy_loader=lambda _engagement_id: None,
            scope_history_loader=lambda _engagement_id: [],
            scope_decision_loader=lambda _engagement_id, **_kwargs: [],
            asset_loader=lambda _engagement_id: [],
            observation_loader=lambda _asset_id, _engagement_id: [],
            report_loader=lambda **_kwargs: [],
            finding_loader=lambda _engagement_id: [],
            recommendation_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(80, 24)) as pilot:
            app._select_project("project-1")
            app._select_engagement(str(uuid4()))
            await pilot.pause()
            app.action_show_scope()
            await pilot.pause()
            assert app.query_one("#scope-view").display
            assert app.query_one("#scope-summary", Static).region.width > 0
            app.action_show_assets()
            await pilot.pause()
            assert app.query_one("#assets-view").display
            assert app.query_one("#evidence-report-table", DataTable).region.width > 0

    asyncio.run(scenario())


def test_tui_compact_terminal_keeps_navigation_and_main_pane_usable() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(context_service=_ContextService())
        async with app.run_test(size=(60, 24)) as pilot:
            await pilot.pause()
            sidebar = app.query_one("#sidebar")
            main = app.query_one("#main")
            assert 0 < sidebar.region.width <= 18
            assert main.region.width > 0
            app.action_show_stages()
            await pilot.pause()
            assert app.query_one("#stages-view").display
            assert app.query_one("#assessment-stages-table", DataTable).region.width > 0

    asyncio.run(scenario())


def test_textual_engagement_stealth_strategy_editor_versions_and_audits_changes() -> None:
    async def scenario() -> None:
        from datetime import UTC, datetime
        from uuid import uuid4

        from vre.core.operating import StealthStrategy

        engagement_id = str(uuid4())
        initial = SimpleNamespace(
            engagement_id=engagement_id, project_id="project-1",
            name="Pilot engagement", status="active",
            objective="Validate the environment", assessment_profile="black_box",
            operating_mode="manual", scope_mode="scoped",
            execution_impact_profile="passive",
            stealth_strategy=StealthStrategy(),
            stealth_strategy_version=1,
        )
        context = _ContextService()
        context.engagements[engagement_id] = initial
        updates = []
        history = []

        def update(selected_id, strategy, **kwargs):
            updates.append((selected_id, strategy, kwargs))
            updated = SimpleNamespace(
                **{
                    **initial.__dict__,
                    "stealth_strategy": strategy,
                    "stealth_strategy_version": 2,
                }
            )
            history.append(SimpleNamespace(
                event_id=1, version=2, actor=kwargs["actor"],
                change_reason=kwargs["change_reason"], created_at=datetime.now(UTC),
            ))
            return updated

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [initial],
            stealth_strategy_updater=update,
            stealth_history_loader=lambda _engagement_id: history,
        )
        async with app.run_test(size=(150, 65)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-engagements")
            await pilot.pause()
            await pilot.click("#engagement-strategy-edit")
            await pilot.pause()
            assert not app.query_one("#engagement-strategy-form").has_class("hidden")
            app.query_one("#strategy-rate", Input).value = "10"
            app.query_one("#strategy-concurrency", Input).value = "3"
            app.query_one("#strategy-telemetry", Input).value = "EDR alert, SIEM event"
            app.query_one("#strategy-reason", Input).value = "Tune collection posture"
            app.query_one("#main").scroll_end(animate=False)
            await pilot.pause()
            await pilot.click("#strategy-save")
            await pilot.pause()
            assert len(updates) == 1
            assert updates[0][0] == engagement_id
            assert updates[0][1].request_rate_per_second == 10
            assert updates[0][1].max_concurrency == 3
            assert updates[0][1].expected_telemetry == ["EDR alert", "SIEM event"]
            assert updates[0][2]["expected_version"] == 1
            assert app.active_engagement.stealth_strategy_version == 2
            assert app.query_one("#strategy-history-table", DataTable).row_count == 1
            assert app.query_one("#engagement-strategy-form").has_class("hidden")
            assert "Stealth Strategy updated to version 2" in app.notice

    asyncio.run(scenario())


def test_native_inventory_workspace_imports_docker_container_inventory() -> None:
    async def scenario() -> None:
        inventory = SimpleNamespace(containers=[object()], source_sha256="a" * 64, warnings=[])
        calls = []
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            asset_loader=lambda _engagement_id: [],
            report_loader=lambda **_kwargs: [],
            kubernetes_history_loader=lambda *_args, **_kwargs: [],
            docker_container_importer=lambda engagement_id, parsed, **kwargs: (
                calls.append((engagement_id, parsed, kwargs))
                or {"container_count": 1, "asset_observations": 1,
                    "relationships_created": 0, "source_sha256": "a" * 64}
            ),
        )
        app.parse_docker_inspect_json = lambda raw: inventory if raw == "[]" else None
        async with app.run_test(size=(150, 65)):
            app._select_project("project-1")
            app._select_engagement("engagement-1")
            app.action_show_inventory()
            app.query_one("#inventory-paste", TextArea).text = "[]"
            app.query_one("#docker-container-source-name", Input).value = "nightly daemon snapshot"
            app.query_one("#docker-container-created-by", Input).value = "red-team"
            app._import_docker_inventory(image=False)
            assert calls == [(
                "engagement-1", inventory,
                {"source_name": "nightly daemon snapshot", "created_by": "red-team"},
            )]
            assert "Docker containers imported: 1 records" in app.notice
            assert app.query_one("#docker-container-file", Input).value == ""
            assert app.query_one("#inventory-paste", TextArea).text == ""

    asyncio.run(scenario())


def test_native_inventory_workspace_reviews_and_imports_kubernetes_rbac() -> None:
    async def scenario() -> None:
        inventory = SimpleNamespace(
            cluster_id="cluster-prod", objects=[object(), object()], warnings=["unsupported kind"]
        )
        calls = []
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            asset_loader=lambda _engagement_id: [],
            report_loader=lambda **_kwargs: [],
            kubernetes_history_loader=lambda *_args, **_kwargs: [],
            kubernetes_importer=lambda engagement_id, parsed, **kwargs: (
                calls.append((engagement_id, parsed, kwargs))
                or {"cluster_id": "cluster-prod", "object_count": 2,
                    "source_sha256": "b" * 64, "asset_observations": 2,
                    "relationships_created": 1, "warnings": ["unsupported kind"]}
            ),
        )
        app.parse_kubernetes_inventory_json = lambda raw, **kwargs: inventory
        app.summarize_kubernetes_privilege_analysis = lambda _inventory: {
            "grant_count": 3, "privilege_path_count": 2
        }
        async with app.run_test(size=(150, 65)):
            app._select_project("project-1")
            app._select_engagement("engagement-1")
            app.action_show_inventory()
            app.query_one("#k8s-cluster-id", Input).value = "cluster-prod"
            app.query_one("#k8s-source-name", Input).value = "cluster-prod snapshot"
            app.query_one("#k8s-created-by", Input).value = "assessment-bot"
            app.query_one("#inventory-paste", TextArea).text = "{}"
            app._review_kubernetes_rbac()
            assert "grants: 3" in app.query_one("#k8s-rbac-summary", Static).render().plain
            app._import_kubernetes_inventory()
            assert calls == [(
                "engagement-1", inventory,
                {"source_name": "cluster-prod snapshot", "created_by": "assessment-bot"},
            )]
            summary = app.query_one("#k8s-rbac-summary", Static).render().plain
            assert "candidate privilege paths: 2" in summary
            assert "unsupported kind" in summary
            assert "Kubernetes inventory imported: 2 objects" in app.notice
            assert app.query_one("#inventory-paste", TextArea).text == ""

    asyncio.run(scenario())


def test_native_inventory_workspace_compares_kubernetes_snapshots_with_runtime_and_audit(
    tmp_path,
) -> None:
    async def scenario() -> None:
        previous_file = tmp_path / "previous.json"
        current_file = tmp_path / "current.json"
        audit_file = tmp_path / "audit.json"
        previous_file.write_text("{}", encoding="utf-8")
        current_file.write_text("{}", encoding="utf-8")
        audit_file.write_text("[]", encoding="utf-8")
        previous = SimpleNamespace(cluster_id="cluster-prod")
        current = SimpleNamespace(cluster_id="cluster-prod")
        change = SimpleNamespace(
            change_kind="updated",
            workload_kind="Deployment",
            namespace="payments",
            workload_name="api",
            changed_fields=("image",),
        )
        runtime = SimpleNamespace(workload_name="api")
        audit = SimpleNamespace(
            workload_kind="Deployment",
            namespace="payments",
            workload_name="api",
            verb="patch",
            event_outcome="successful",
            identity_match="uid",
            temporal_match=True,
        )
        calls = []
        parsed_snapshots = []
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            asset_loader=lambda _engagement_id: [],
            report_loader=lambda **_kwargs: [],
            kubernetes_history_loader=lambda *_args, **_kwargs: [],
        )

        def parse_inventory(raw, **_kwargs):
            parsed_snapshots.append(raw)
            return previous if len(parsed_snapshots) == 1 else current

        app.parse_kubernetes_inventory_json = parse_inventory
        app.diff_kubernetes_workload_templates = lambda *_args: [change]
        app.parse_kubernetes_audit_events_json = lambda raw: ["audit-event"]
        app.correlate_kubernetes_workload_changes = (
            lambda *args, **kwargs: calls.append(("runtime", kwargs)) or [runtime]
        )
        app.correlate_kubernetes_audit_events = (
            lambda *args, **kwargs: calls.append(("audit", kwargs)) or [audit]
        )
        async with app.run_test(size=(150, 65)):
            app.action_show_inventory()
            app.query_one("#k8s-cluster-id", Input).value = "cluster-prod"
            app.query_one("#k8s-previous-file", Input).value = str(previous_file)
            app.query_one("#k8s-current-file", Input).value = str(current_file)
            app.query_one("#k8s-audit-file", Input).value = str(audit_file)
            app.query_one("#k8s-previous-time", Input).value = "2026-12-01T10:00:00Z"
            app.query_one("#k8s-current-time", Input).value = "2026-12-01T11:00:00Z"
            app._compare_kubernetes_workloads()
            rendered = app.query_one("#k8s-assessment-summary", Static).render().plain
            assert "Runtime correlations: 1" in rendered
            assert "Audit Events: 1; matching correlations: 1" in rendered
            assert "identity: uid" in rendered
            assert [item[0] for item in calls] == ["runtime", "audit"]
            assert "1 audit correlations" in app.notice

    asyncio.run(scenario())


def test_native_inventory_workspace_previews_kubernetes_assessment_without_persisting(
    tmp_path,
) -> None:
    async def scenario() -> None:
        previous_file = tmp_path / "previous.json"
        current_file = tmp_path / "current.json"
        audit_file = tmp_path / "audit.json"
        previous_file.write_text("{}", encoding="utf-8")
        current_file.write_text("{}", encoding="utf-8")
        audit_file.write_text("[]", encoding="utf-8")
        analysis = {
            "workload_changes": {"count": 2},
            "audit_analysis": {"correlation_count": 1},
            "rbac_analysis": {"privilege_path_count": 3},
            "runtime_analysis": {"correlation_count": 2},
        }
        calls = []
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            kubernetes_analysis_saver=lambda *_args, **_kwargs: (
                calls.append("save") or {}
            ),
            kubernetes_history_loader=lambda *_args, **_kwargs: [],
        )
        app.parse_kubernetes_inventory_json = lambda *_args, **_kwargs: SimpleNamespace(
            cluster_id="cluster-prod"
        )
        app.parse_kubernetes_audit_events_json = lambda _raw: ["event"]
        app.analyze_kubernetes_assessment = lambda *_args, **_kwargs: (
            calls.append("analyze") or analysis
        )
        async with app.run_test(size=(150, 65)):
            app.action_show_inventory()
            app.query_one("#k8s-cluster-id", Input).value = "cluster-prod"
            app.query_one("#k8s-previous-file", Input).value = str(previous_file)
            app.query_one("#k8s-current-file", Input).value = str(current_file)
            app.query_one("#k8s-audit-file", Input).value = str(audit_file)
            app.query_one("#k8s-previous-time", Input).value = "2026-12-01T10:00:00Z"
            app.query_one("#k8s-current-time", Input).value = "2026-12-01T11:00:00Z"
            app._preview_kubernetes_assessment()
            summary = app.query_one("#k8s-assessment-summary", Static).render().plain
            assert "Assessment preview: not persisted" in summary
            assert "RBAC candidate paths: 3" in summary
            assert calls == ["analyze"]
            assert "preview complete" in app.notice

    asyncio.run(scenario())


def test_native_inventory_workspace_loads_integrity_checked_kubernetes_history() -> None:
    async def scenario() -> None:
        record = {
            "analysis_id": "analysis-1",
            "cluster_id": "cluster-prod",
            "created_at": "2026-12-08T10:00:00+00:00",
            "previous_captured_at": "2026-12-08T09:00:00+00:00",
            "current_captured_at": "2026-12-08T10:00:00+00:00",
            "analyzer_version": "1.0",
            "created_by": "operator",
        }
        full_record = {
            **record,
            "analysis_sha256": "c" * 64,
            "analysis": {
                "workload_changes": {"count": 2},
                "audit_analysis": {"event_count": 5, "correlation_count": 1},
                "rbac_analysis": {"grant_count": 3, "privilege_path_count": 2},
                "runtime_analysis": {"correlation_count": 1},
            },
        }
        history_calls = []
        detail_calls = []
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            kubernetes_history_loader=lambda engagement_id, **kwargs: (
                history_calls.append((engagement_id, kwargs)) or [record]
            ),
            kubernetes_analysis_loader=lambda engagement_id, analysis_id: (
                detail_calls.append((engagement_id, analysis_id)) or full_record
            ),
        )
        async with app.run_test(size=(150, 65)):
            app._select_project("project-1")
            app._select_engagement("engagement-1")
            app.action_show_inventory()
            table = app.query_one("#k8s-history-table", DataTable)
            assert table.row_count == 1
            app._select_kubernetes_analysis("analysis-1")
            details = app.query_one("#k8s-analysis-details", Static).render().plain
            assert "SHA-256: " + "c" * 64 in details
            assert "workload changes: 2" in details
            assert history_calls == [(
                "engagement-1", {"cluster_id": None, "limit": 100}
            )]
            assert detail_calls == [("engagement-1", "analysis-1")]

    asyncio.run(scenario())


def test_textual_core_planner_builds_and_saves_shared_core_plan(tmp_path) -> None:
    async def scenario() -> None:
        from vre.core.operations import build_operation_plan, list_core_operations

        engagement_data = {
            "engagement_id": "planner-engagement",
            "name": "Planner campaign",
            "status": "active",
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "scope_mode": "scoped",
            "execution_impact_profile": "passive",
            "lifecycle_entry_point": "external_reconnaissance",
            "stealth_strategy": {},
            "stealth_strategy_version": 1,
        }
        engagement = SimpleNamespace(
            engagement_id="planner-engagement",
            name="Planner campaign",
            objective="Validate Core Planner workflows",
            status="active",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="scoped",
            execution_impact_profile="passive",
            lifecycle_entry_point="external_reconnaissance",
            stealth_strategy={},
            model_dump=lambda **_kwargs: engagement_data,
        )
        project = SimpleNamespace(
            project_id="planner-project",
            name="Planner project",
            status="active",
            description="",
        )
        context = _ContextService(projects={"planner-project": project})
        context.engagements["planner-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        saved = {}
        stored_plan = {}
        resolved_sources = []

        def resolve_evidence(_engagement_id, sources, **_kwargs):
            resolved_sources.extend(sources)
            if not sources:
                return {}
            return {
                "network.hosts": {
                    "resolver": "persisted_network_report",
                    "sources": [{"target": "192.0.2.10"}],
                }
            }

        class _Registry:
            def list(self):
                return [
                    SimpleNamespace(
                        display_name="Nmap",
                        tool_id="nmap",
                        integration_level="command_guidance",
                        execution_adapter=True,
                        domains=("network",),
                        actions=("active_scanning",),
                        supported_platforms=("linux", "windows"),
                        import_formats=(),
                        output_formats=("xml",),
                        notes="Bounded quick_tcp profile.",
                    )
                ]

        app = OperatorWorkspaceApp(
            context_service=context,
            preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
            operation_loader=list_core_operations,
            operation_plan_builder=build_operation_plan,
            operation_evidence_resolver=resolve_evidence,
            operation_reviewed_evidence_loader=lambda _engagement_id: {},
            report_loader=lambda **_kwargs: [{"id": 42, "parser": "nmap_xml"}],
            operation_plan_saver=lambda _engagement_id, *, request, plan, created_by: (
                saved.update(request=request, plan=plan, created_by=created_by)
                or {"plan_id": "planner-plan-1", "plan_sha256": "a" * 64}
            ),
        )
        app.tool_registry = _Registry()
        app.operation_plan_history_loader = (
            lambda _engagement_id, *, limit: [stored_plan] if stored_plan else []
        )
        app.operation_plan_getter = (
            lambda _engagement_id, _plan_id: stored_plan or None
        )
        app.operation_task_results_loader = lambda *_args: [{
            "task_id": "planner-task-1",
            "status": "succeeded",
            "current_attempt": 1,
            "target": "192.0.2.10",
            "tool_id": "nmap",
            "result_provenance_status": "verified",
            "artifacts": [{
                "artifact_id": "artifact-1", "name": "nmap.xml",
                "attempt": 1, "current_attempt": True,
            }],
        }]
        app.operation_review_history_loader = lambda *_args: [{
            "decision": "accepted",
            "artifact_id": "artifact-1",
            "artifact_attempt": 1,
            "task_attempt": 1,
            "current_attempt": True,
            "actor": "reviewer",
            "rationale": "Checked output.",
        }]
        handoff_calls = []
        app.operation_handoff = lambda **kwargs: (
            handoff_calls.append(kwargs)
            or {"task": {"task_id": "planner-task-1", "status": "awaiting_operator"}}
        )
        reviews = []
        app.operation_artifact_reviewer = (
            lambda engagement_id, plan_id, artifact_id, **kwargs: (
                reviews.append((engagement_id, plan_id, artifact_id, kwargs))
                or {"review_id": "review-1"}
            )
        )
        discovery_refreshes = []
        app._refresh_campaign_discovery = lambda: discovery_refreshes.append("refreshed")

        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-planner")
            await pilot.pause()
            assert app.query_one("#planner-view").display
            operation = app.query_one("#planner-operation", Select)
            assert operation.value == "network.service_inventory"
            entry = app.query_one("#planner-entry-point", Select)
            assert entry.value == "network_target"
            target = app.query_one("#planner-input-0", Input)
            await pilot.click("#planner-preview")
            await pilot.pause()
            missing_preview = str(
                app.query_one("#planner-preview-details", Static).render()
            )
            assert "needs_prerequisites" in missing_preview
            assert "target" in missing_preview
            target.value = "192.0.2.10"
            evidence_source = app.query_one("#planner-evidence-source", Select)
            evidence_source.value = "network_report_artifact:42"
            await pilot.click("#planner-preview")
            await pilot.pause()
            assert resolved_sources[0]["source_type"] == "network_report_artifact"
            assert resolved_sources[0]["target"] == "192.0.2.10"
            assert app.pending_operation_plan["verified_evidence"][0]["key"] == "network.hosts"
            assert "ready_for_analysis" in str(
                app.query_one("#planner-preview-details", Static).render()
            )
            assert not app.query_one("#planner-save", Button).disabled

            plan = app.pending_operation_plan
            stored_plan.update({
                "plan_id": "planner-plan-1",
                "operation_id": "network.service_inventory",
                "entry_point": "network_target",
                "created_at": "2026-12-08T00:00:00Z",
                "plan_sha256": "a" * 64,
                "request": {"inputs": {"target": "192.0.2.10"}},
                "plan": plan,
            })
            await pilot.click("#planner-save")
            await pilot.pause()
            assert saved["created_by"] == "operator"
            assert saved["request"]["inputs"] == {"target": "192.0.2.10"}
            assert app.query_one("#planner-history-table", DataTable).row_count == 1

            app._change_language("ru")
            await pilot.pause()
            assert app.query_one("#planner-view").display
            assert app.language == "ru"
            app._change_language("en")
            await pilot.pause()
            assert app.query_one("#planner-view").display
            assert app.language == "en"

            app.query_one("#planner-plan-select", Select).value = "planner-plan-1"
            await pilot.pause()
            review_history = str(
                app.query_one("#planner-review-history", Static).render()
            )
            assert "Attempt 1" in review_history
            assert "accepted" in review_history
            assert app.query_one("#planner-target", Input).value == "192.0.2.10"
            assert app.query_one("#planner-tool-select", Select).value == "nmap"
            assert app.query_one("#planner-approval", Select).value == "false"
            app.query_one("#planner-priority", Select).value = "75"
            app.query_one("#main").scroll_to_widget(
                app.query_one("#planner-handoff"), animate=False
            )
            await pilot.pause()
            await pilot.click("#planner-handoff")
            await pilot.pause()
            assert "planner-task-1" in app.notice
            assert "execution was not started" in app.notice.lower()
            handoff_guide = str(
                app.query_one("#planner-handoff-guide", Static).render()
            )
            assert "WORKER HANDOFF GUIDE // external_reconnaissance" in handoff_guide
            assert "task start planner-task-1" in handoff_guide
            assert "task artifacts planner-task-1" in handoff_guide
            assert "TUI Task Manager" in handoff_guide
            assert handoff_calls[0]["priority"] == 75
            assert handoff_calls[0]["approval_required"] is False

            app.query_one("#planner-artifact-select", Select).value = "artifact-1"
            app.query_one("#planner-review-decision", Select).value = "accepted"
            app.query_one("#planner-evidence-category", Select).value = "network.hosts"
            app.query_one("#planner-review-actor", Input).value = "reviewer"
            app.query_one("#planner-review-rationale", Input).value = "Validated source and scope."
            app.query_one("#main").scroll_to_widget(
                app.query_one("#planner-review-save"), animate=False
            )
            await pilot.pause()
            await pilot.click("#planner-review-save")
            await pilot.pause()
            assert len(reviews) == 1
            assert reviews[0][2] == "artifact-1"
            assert reviews[0][3]["decision"] == "accepted"
            assert reviews[0][3]["evidence_category"] == "network.hosts"
            assert discovery_refreshes == ["refreshed"]
            assert "Campaign operation refresh" in str(
                app.query_one("#planner-preview-details", Static).render()
            )
            assert "Campaign operation candidates refreshed" in app.notice
            assert "review-1" in app.notice

    asyncio.run(scenario())


def test_textual_tools_catalog_filters_and_explains_execution_support() -> None:
    async def scenario() -> None:
        class _Registry:
            def list(self):
                return [
                    SimpleNamespace(
                        display_name="Nmap",
                        tool_id="nmap",
                        integration_level="command_guidance",
                        execution_adapter=True,
                        domains=("network",),
                        actions=("active_scanning",),
                        supported_platforms=("linux",),
                        import_formats=(),
                        output_formats=("xml",),
                        notes="quick_tcp only",
                    ),
                    SimpleNamespace(
                        display_name="OWASP ZAP",
                        tool_id="zap",
                        integration_level="import_only",
                        execution_adapter=False,
                        domains=("web",),
                        actions=("import",),
                        supported_platforms=("linux", "windows"),
                        import_formats=("zap_xml",),
                        output_formats=(),
                        notes="Imports existing reports only.",
                    ),
                ]

        app = OperatorWorkspaceApp(context_service=_ContextService())
        app.tool_registry = _Registry()

        class _AdapterRegistry:
            async def detect_all(self):
                return [
                    SimpleNamespace(
                        tool_id="nmap",
                        available=True,
                        executable_path="/usr/bin/nmap",
                        version="7.96",
                        version_supported=True,
                        reason="Executable and version detected.",
                    ),
                    SimpleNamespace(
                        tool_id="httpx",
                        available=True,
                        executable_path="/usr/local/bin/pd-httpx",
                        version="1.0.0",
                        version_supported=False,
                        reason="Detected version is below the supported minimum.",
                    )
                ]

        app.tool_adapter_registry = _AdapterRegistry()
        async with app.run_test(size=(120, 45)) as pilot:
            app.query_one("#nav-tools", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#nav-tools")
            await pilot.pause()
            table = app.query_one("#tools-table", DataTable)
            assert table.row_count == 2
            app.query_one("#tools-search", Input).value = "zap"
            app.query_one("#tools-search-button").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#tools-search-button")
            await pilot.pause()
            assert table.row_count == 1
            app._select_tool("zap")
            details = str(app.query_one("#tools-details", Static).render())
            assert "import_only" in details
            assert "not available" in details
            assert app.query_one("#tools-nmap-prepare", Button).disabled
            app.query_one("#tools-status-check", Button).scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#tools-status-check")
            await pilot.pause()
            await pilot.pause()
            status = str(app.query_one("#tools-status", Static).render())
            assert "nmap: available (7.96)" in status
            assert "version supported" in status
            assert "Executable: /usr/bin/nmap" in status
            assert "Details: Executable and version detected." in status
            assert "httpx: available (1.0.0)" in status
            assert "version unsupported" in status
            assert "Executable: /usr/local/bin/pd-httpx" in status

    asyncio.run(scenario())


def test_textual_subfinder_task_is_available_without_extra_confirmation(monkeypatch) -> None:
    async def scenario() -> None:
        import vre.storage
        from vre.core.scope import ScopeAction
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="subfinder-engagement",
            name="Subfinder campaign",
            status="active",
        )
        project = SimpleNamespace(
            project_id="subfinder-project",
            name="Subfinder project",
            status="active",
            description="",
        )
        context = _ContextService(projects={"subfinder-project": project})
        context.engagements["subfinder-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        created = []

        def create_task(**kwargs):
            created.append(kwargs)
            return SimpleNamespace(
                task_id="subfinder-task-1",
                status=TaskStatus.AWAITING_OPERATOR,
            )

        monkeypatch.setattr(vre.storage, "create_task", create_task)

        class _Registry:
            def list(self):
                return [
                    SimpleNamespace(
                        display_name="Subfinder",
                        tool_id="subfinder",
                        integration_level="command_guidance",
                        execution_adapter=True,
                        domains=("network",),
                        actions=("passive_collection",),
                        supported_platforms=("linux",),
                        import_formats=(),
                        output_formats=("subfinder_jsonl",),
                        notes="Passive domain enumeration",
                    )
                ]

        app = OperatorWorkspaceApp(context_service=context, tool_registry=_Registry())
        app.selected_tool_id = "subfinder"
        async with app.run_test(size=(120, 50)) as pilot:
            nav_tools = app.query_one("#nav-tools", Button)
            nav_tools.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(nav_tools)
            await pilot.pause()
            prepare_button = app.query_one("#tools-subfinder-prepare", Button)
            assert prepare_button.disabled is False
            app.query_one("#tools-subfinder-target", Input).value = "Example.COM."
            app.query_one("#tools-actor", Input).value = "operator"
            app.query_one("#main").scroll_to_widget(prepare_button, animate=False)
            await pilot.pause()
            await pilot.click(prepare_button)
            await pilot.pause()

        assert len(created) == 1
        assert created[0]["action"] is ScopeAction.PASSIVE_COLLECTION
        assert created[0]["target"] == "example.com"
        assert created[0]["tool_id"] == "subfinder"
        assert created[0]["input_data"] == {}

    asyncio.run(scenario())


def test_textual_httpx_task_uses_normalized_origin_and_low_impact_scope(monkeypatch) -> None:
    async def scenario() -> None:
        import vre.storage
        from vre.core.scope import ScopeAction
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="httpx-engagement", name="HTTPX", status="active"
        )
        project = SimpleNamespace(
            project_id="httpx-project", name="HTTPX project", status="active", description=""
        )
        context = _ContextService(projects={"httpx-project": project})
        context.project = project
        context.engagement = engagement
        created = []

        def create_task(**kwargs):
            created.append(kwargs)
            return SimpleNamespace(task_id="httpx-task-1", status=TaskStatus.QUEUED)

        monkeypatch.setattr(vre.storage, "create_task", create_task)

        class _Registry:
            def list(self):
                return [SimpleNamespace(
                    display_name="HTTPX", tool_id="httpx",
                    integration_level="command_guidance", execution_adapter=True,
                    domains=("network", "web", "api"),
                    actions=("low_impact_discovery",), supported_platforms=("linux",),
                    import_formats=(), output_formats=("httpx_jsonl",), notes="One origin",
                )]

        app = OperatorWorkspaceApp(context_service=context, tool_registry=_Registry())
        app.selected_tool_id = "httpx"
        async with app.run_test(size=(120, 55)) as pilot:
            await pilot.click("#nav-tools")
            await pilot.pause()
            button = app.query_one("#tools-httpx-prepare", Button)
            assert button.disabled is False
            app.query_one("#tools-httpx-target", Input).value = "HTTPS://Example.COM:443/"
            app.query_one("#tools-actor", Input).value = "operator"
            button.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(button)
            await pilot.pause()

        assert len(created) == 1
        assert created[0]["action"] is ScopeAction.LOW_IMPACT_DISCOVERY
        assert created[0]["target"] == "https://example.com/"
        assert created[0]["tool_id"] == "httpx"
        assert created[0]["input_data"] == {}
        assert created[0]["engagement_id"] == "httpx-engagement"

    asyncio.run(scenario())


def test_textual_dnsx_task_uses_normalized_domain_and_low_impact_scope(monkeypatch) -> None:
    async def scenario() -> None:
        import vre.storage
        from vre.core.scope import ScopeAction
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="dnsx-engagement", name="DNS", status="active"
        )
        project = SimpleNamespace(
            project_id="dnsx-project", name="DNS project", status="active", description=""
        )
        context = _ContextService(projects={"dnsx-project": project})
        context.project = project
        context.engagement = engagement
        created = []

        def create_task(**kwargs):
            created.append(kwargs)
            return SimpleNamespace(task_id="dnsx-task-1", status=TaskStatus.QUEUED)

        monkeypatch.setattr(vre.storage, "create_task", create_task)

        class _Registry:
            def list(self):
                return [SimpleNamespace(
                    display_name="dnsx", tool_id="dnsx",
                    integration_level="command_guidance", execution_adapter=True,
                    domains=("network",), actions=("low_impact_discovery",),
                    supported_platforms=("linux",), import_formats=(),
                    output_formats=("dnsx_jsonl",), notes="One DNS domain",
                )]

        app = OperatorWorkspaceApp(context_service=context, tool_registry=_Registry())
        app.selected_tool_id = "dnsx"
        async with app.run_test(size=(120, 55)) as pilot:
            await pilot.click("#nav-tools")
            await pilot.pause()
            button = app.query_one("#tools-dnsx-prepare", Button)
            assert button.disabled is False
            app.query_one("#tools-dnsx-target", Input).value = "Example.COM."
            app.query_one("#tools-actor", Input).value = "operator"
            button.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(button)
            await pilot.pause()

        assert len(created) == 1
        assert created[0]["action"] is ScopeAction.LOW_IMPACT_DISCOVERY
        assert created[0]["target"] == "example.com"
        assert created[0]["tool_id"] == "dnsx"
        assert created[0]["input_data"] == {}
        assert created[0]["engagement_id"] == "dnsx-engagement"

    asyncio.run(scenario())


def test_textual_nmap_task_is_created_without_extra_confirmation_and_uses_scope_preflight(
    monkeypatch,
) -> None:
    async def scenario() -> None:
        import vre.storage
        from vre.core.scope import ScopeAction
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="nmap-engagement",
            name="Nmap campaign",
            status="active",
        )
        project = SimpleNamespace(
            project_id="nmap-project",
            name="Nmap project",
            status="active",
            description="",
        )
        context = _ContextService(projects={"nmap-project": project})
        context.engagements["nmap-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        created = []

        def create_task(**kwargs):
            created.append(kwargs)
            return SimpleNamespace(
                task_id="nmap-task-1",
                status=TaskStatus.BLOCKED,
            )

        monkeypatch.setattr(vre.storage, "create_task", create_task)

        class _Registry:
            def list(self):
                return [
                    SimpleNamespace(
                        display_name="Nmap",
                        tool_id="nmap",
                        integration_level="command_guidance",
                        execution_adapter=True,
                        domains=("network",),
                        actions=("active_scanning",),
                        supported_platforms=("linux",),
                        import_formats=(),
                        output_formats=("xml",),
                        notes="quick_tcp only",
                    )
                ]

        app = OperatorWorkspaceApp(context_service=context, tool_registry=_Registry())
        app.selected_tool_id = "nmap"
        async with app.run_test(size=(120, 50)) as pilot:
            nav_tools = app.query_one("#nav-tools", Button)
            nav_tools.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(nav_tools)
            await pilot.pause()
            prepare_button = app.query_one("#tools-nmap-prepare", Button)
            assert prepare_button.disabled is False
            app.query_one("#tools-target", Input).value = "192.0.2.10"
            app.query_one("#tools-nmap-profile", Select).value = "nse"
            app.query_one("#tools-nmap-scripts", Input).value = "http-title,safe"
            app.query_one("#tools-nmap-ports", Input).value = "22,80,443"
            app.query_one("#tools-actor", Input).value = "operator"
            # The tools form can extend below the small CI viewport. Exercise
            # the same accessible keyboard activation used by the TUI rather
            # than asking Pilot to click an off-screen coordinate.
            prepare_button.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert len(created) == 1
            assert created[0]["action"] is ScopeAction.ACTIVE_SCANNING
            assert created[0]["target"] == "192.0.2.10"
            assert created[0]["input_data"] == {
                "profile": "nse",
                "scripts": "http-title,safe",
                "ports": "22,80,443",
            }
            assert created[0]["engagement_id"] == "nmap-engagement"
            assert "blocked" in app.notice.lower()

    asyncio.run(scenario())


def test_textual_planner_accepts_persisted_kubernetes_analysis_ids() -> None:
    async def scenario() -> None:
        from vre.core.operations import build_operation_plan, list_core_operations

        engagement_data = {
            "engagement_id": "k8s-planner-engagement",
            "name": "Kubernetes campaign",
            "status": "active",
            "assessment_profile": "gray_box",
            "operating_mode": "manual",
            "scope_mode": "scoped",
            "execution_impact_profile": "passive",
            "lifecycle_entry_point": "internal_reconnaissance",
            "stealth_strategy": {},
            "stealth_strategy_version": 1,
        }
        engagement = SimpleNamespace(
            engagement_id="k8s-planner-engagement",
            name="Kubernetes campaign",
            status="active",
            model_dump=lambda **_kwargs: engagement_data,
        )
        project = SimpleNamespace(
            project_id="k8s-planner-project",
            name="Kubernetes project",
            status="active",
            description="",
        )
        context = _ContextService(projects={"k8s-planner-project": project})
        context.engagements["k8s-planner-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        resolved_sources = []

        def resolve_evidence(_engagement_id, sources, **_kwargs):
            resolved_sources.extend(sources)
            return {
                key: {
                    "resolver": "persisted_kubernetes_analysis",
                    "sources": [{"cluster_id": "cluster-a"}],
                }
                for key in (
                    "kubernetes.inventory",
                    "kubernetes.rbac_bindings",
                    "kubernetes.audit_events",
                )
            }

        app = OperatorWorkspaceApp(
            context_service=context,
            operation_loader=list_core_operations,
            operation_plan_builder=build_operation_plan,
            operation_evidence_resolver=resolve_evidence,
            operation_reviewed_evidence_loader=lambda _engagement_id: {},
            kubernetes_history_loader=lambda _engagement_id, *, cluster_id=None, limit: [{
                "analysis_id": "analysis-uuid-1",
                "cluster_id": "cluster-a",
                "created_at": "2026-12-08T00:00:00Z",
            }],
        )
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-planner")
            await pilot.pause()
            app.query_one("#planner-operation", Select).value = (
                "kubernetes.rbac_path_review"
            )
            await pilot.pause()
            app.query_one("#planner-input-0", Input).value = "cluster-a"
            app.query_one("#planner-evidence-source", Select).value = (
                "kubernetes_assessment_analysis:analysis-uuid-1"
            )
            await pilot.click("#planner-preview")
            await pilot.pause()
            assert resolved_sources == [{
                "source_type": "kubernetes_assessment_analysis",
                "source_id": "analysis-uuid-1",
            }]
            assert app.pending_operation_plan["status"] == "ready_for_analysis"

    asyncio.run(scenario())


def test_textual_task_manager_is_engagement_scoped_and_shows_events_artifacts() -> None:
    async def scenario() -> None:
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="task-engagement", name="Task campaign", status="active"
        )
        project = SimpleNamespace(
            project_id="task-project", name="Task project", status="active",
            description="",
        )
        context = _ContextService(projects={"task-project": project})
        context.engagements["task-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        task = SimpleNamespace(
            task_id="task-1", engagement_id="task-engagement",
            task_type="network_discovery", target="192.0.2.10",
            status=TaskStatus.RUNNING,
            tool_id="nmap",
            action="active_scanning",
            attempt=0,
            created_by="operator",
            input={
                "profile": "quick_tcp",
                "aptt_core_operation": {
                    "plan_id": "plan-post-access-1",
                    "plan_sha256": "e" * 64,
                    "operation_id": "privilege_escalation.path_review",
                    "entry_point": "post_access_context",
                },
                "verified_evidence": [{
                    "key": "access.session_observations",
                    "sources": [{
                        "record_id": "evidence-session-1",
                        "artifact_id": "artifact-session-1",
                        "artifact_sha256": "d" * 64,
                        "session_ref": "session-1",
                    }],
                }],
                "expected_evidence": ["internal.host_inventory"],
            },
            worker_id="worker-1",
            lease_expires_at="2026-12-12T00:00:00Z",
            heartbeat_at="2026-12-11T23:59:00Z",
            error=None,
            started_at=None,
            finished_at=None,
            updated_at="2026-12-09T00:00:00Z",
            result={"hosts": 2},
        )
        app = OperatorWorkspaceApp(context_service=context)
        app.task_loader = lambda _engagement_id, *, limit: [task]
        app.task_queue_overview_loader = lambda _engagement_id: {
            "counts": {"running": 1}, "queue_depth": 2, "running": 1,
            "expired_leases": 1, "total_tasks": 3,
        }
        app.task_getter = lambda task_id: task if task_id == "task-1" else None
        app.task_events_loader = lambda _task_id, *, limit: [
            SimpleNamespace(
                event_id="task-event-1",
                created_at="2026-12-09T00:00:00Z",
                event_type="created",
                from_status=None,
                to_status="queued",
                actor="operator",
                payload={"source": "test"},
            )
        ]
        app.task_artifacts_loader = lambda _task_id: [
            {"artifact_id": "artifact-1", "artifact_type": "nmap_xml",
             "sha256": "abc123"}
        ]
        async with app.run_test(size=(160, 80)) as pilot:
            await pilot.click("#nav-tasks")
            await pilot.pause()
            assert app.selected_task_id == "task-1"
            task_detail = str(app.query_one("#tasks-detail", Static).render())
            assert "192.0.2.10" in task_detail
            assert "Core operation handoff" in task_detail
            assert "plan-post-access-1" in task_detail
            assert "privilege_escalation.path_review" in task_detail
            assert "post_access_context" in task_detail
            assert "evidence-session-1" in task_detail
            assert "artifact-session-1" in task_detail
            assert "d" * 64 in task_detail
            assert "session-1" in task_detail
            assert "internal.host_inventory" in task_detail
            assert "does not start the Worker" in task_detail
            assert "Worker lease expired; inspect events before recovery." in str(
                app.query_one("#tasks-detail", Static).render()
            )
            overview = str(app.query_one("#tasks-overview", Static).render())
            result = str(app.query_one("#tasks-result", Static).render())
            assert "Queue overview" in overview
            assert "Queue depth: 2" in overview
            assert "Expired Worker leases: 1" in overview
            assert "hosts" in result
            assert "created" in str(app.query_one("#tasks-events", Static).render())
            assert "Attempt history" in str(
                app.query_one("#tasks-events", Static).render()
            )
            assert app.query_one("#tasks-apply", Button).disabled is False
            assert "artifact-1" in str(app.query_one("#tasks-artifacts", Static).render())

    asyncio.run(scenario())




def test_textual_task_manager_inspects_and_attaches_task_prerequisites() -> None:
    async def scenario() -> None:
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="dependency-ui-engagement", name="Dependency campaign", status="active"
        )
        project = SimpleNamespace(
            project_id="dependency-ui-project", name="Dependency project", status="active",
            description="",
        )
        context = _ContextService(projects={"dependency-ui-project": project})
        context.engagements["dependency-ui-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        task = SimpleNamespace(
            task_id="dependent-task",
            engagement_id="dependency-ui-engagement",
            task_type="network_discovery",
            target="192.0.2.55",
            status=TaskStatus.QUEUED,
            tool_id="nmap",
            action="active_scanning",
            attempt=0,
            created_by="operator",
            input={},
            worker_id=None,
            lease_expires_at=None,
            heartbeat_at=None,
            error=None,
            started_at=None,
            finished_at=None,
            updated_at="2026-12-25T00:00:00Z",
            result=None,
        )
        attached = []
        app = OperatorWorkspaceApp(context_service=context)
        app.task_loader = lambda _engagement_id, *, limit: [task]
        app.task_getter = lambda task_id: task if task_id == task.task_id else None
        app.task_events_loader = lambda *_args, **_kwargs: []
        app.task_artifacts_loader = lambda *_args, **_kwargs: []
        app.task_dependencies_loader = lambda _task_id: [
            {"task_id": "prerequisite-task", "status": "queued",
             "satisfied": False, "terminal_failure": False}
        ]
        app.task_dependencies_adder = (
            lambda task_id, ids, *, actor: attached.append((task_id, ids, actor)) or []
        )
        app.task_dependency_graph_loader = lambda _engagement_id: {
            "nodes": [
                {"task_id": task.task_id, "task_type": "network_discovery",
                 "target": task.target, "status": "queued"},
                {"task_id": "prerequisite-task", "task_type": "network_discovery",
                 "target": "192.0.2.54", "status": "queued"},
            ],
            "edges": [{"task_id": task.task_id,
                       "depends_on_task_id": "prerequisite-task"}],
            "summary": {"task_count": 2, "dependency_count": 1,
                        "ready_queued": 0, "waiting_queued": 1,
                        "failed_prerequisite_queued": 0},
        }
        async with app.run_test(size=(160, 80)) as pilot:
            await pilot.click("#nav-tasks")
            await pilot.pause()
            assert "Waiting for prerequisites: 1" in str(
                app.query_one("#tasks-graph", Static).render()
            )
            assert "prerequisite-task" in str(
                app.query_one("#tasks-dependencies", Static).render()
            )
            app.query_one("#tasks-dependency-ids", Input).value = (
                "prerequisite-two, prerequisite-three"
            )
            await pilot.click("#tasks-dependencies-add")
            await pilot.pause()
            assert attached == [(
                "dependent-task",
                ["prerequisite-two", "prerequisite-three"],
                "operator",
            )]

    asyncio.run(scenario())


def test_textual_task_manager_can_run_one_worker_cycle_for_active_engagement() -> None:
    async def scenario() -> None:
        engagement = SimpleNamespace(
            engagement_id="worker-engagement", name="Worker campaign", status="active"
        )
        project = SimpleNamespace(
            project_id="worker-project", name="Worker project", status="active",
            description="",
        )
        context = _ContextService(projects={"worker-project": project})
        context.engagements["worker-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        calls = []

        async def run_worker(engagement_id: str) -> bool:
            calls.append(engagement_id)
            return True

        app = OperatorWorkspaceApp(
            context_service=context,
            worker_once_runner=run_worker,
        )
        app.task_loader = lambda _engagement_id, *, limit: []
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-tasks")
            await pilot.pause()
            button = app.query_one("#tasks-worker-run-once", Button)
            assert button.disabled is False
            await pilot.click("#tasks-worker-run-once")
            await pilot.pause()
            await pilot.pause()
            assert calls == ["worker-engagement"]
            assert "Worker processed one Task." in str(
                app.query_one("#tasks-worker-status", Static).render()
            )
            assert button.disabled is False

    asyncio.run(scenario())


def test_textual_task_manager_exports_artifacts_with_scope_and_digest_validation(
    tmp_path,
) -> None:
    async def scenario() -> None:
        import hashlib

        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="artifact-engagement", name="Artifact campaign", status="active"
        )
        project = SimpleNamespace(
            project_id="artifact-project", name="Artifact project", status="active",
            description="",
        )
        context = _ContextService(projects={"artifact-project": project})
        context.engagements["artifact-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        task = SimpleNamespace(
            task_id="artifact-task",
            engagement_id="artifact-engagement",
            task_type="network_discovery",
            target="192.0.2.20",
            status=TaskStatus.SUCCEEDED,
            tool_id="nmap",
            action="active_scanning",
            attempt=1,
            created_by="operator",
            input={"profile": "quick_tcp"},
            worker_id="worker-1",
            lease_expires_at=None,
            heartbeat_at=None,
            error=None,
            started_at="2026-12-12T00:00:00Z",
            finished_at="2026-12-12T00:00:01Z",
            updated_at="2026-12-12T00:00:01Z",
            result={"hosts": 1},
        )
        payload = b"<nmaprun><host/></nmaprun>"
        digest = hashlib.sha256(payload).hexdigest()
        metadata = {
            "artifact_id": "artifact-uuid",
            "name": "scan.xml",
            "media_type": "application/xml",
            "size_bytes": len(payload),
            "sha256": digest,
            "created_at": "2026-12-12T00:00:01Z",
            "created_by": "worker-1",
        }
        app = OperatorWorkspaceApp(context_service=context)
        app.task_loader = lambda _engagement_id, *, limit: [task]
        app.task_getter = lambda task_id: task if task_id == "artifact-task" else None
        app.task_events_loader = lambda _task_id, *, limit: []
        app.task_artifacts_loader = lambda _task_id: [metadata]
        app.task_artifact_getter = lambda task_id, artifact_id: (
            {
                **metadata,
                "task_id": task_id,
                "engagement_id": "artifact-engagement",
                "content": payload,
            }
            if task_id == "artifact-task" and artifact_id == "artifact-uuid"
            else None
        )
        destination = tmp_path / "exported-scan.xml"
        async with app.run_test(size=(150, 65)) as pilot:
            await pilot.click("#nav-tasks")
            await pilot.pause()
            artifact_select = app.query_one("#tasks-artifact-select", Select)
            assert artifact_select.value == "artifact-uuid"
            app.query_one("#tasks-artifact-path", Input).value = str(destination)
            export_button = app.query_one("#tasks-artifact-export-button", Button)
            export_button.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(export_button)
            await pilot.pause()
            assert destination.read_bytes() == payload
            assert digest in str(
                app.query_one("#tasks-artifact-export-status", Static).render()
            )

            tampered_destination = tmp_path / "tampered-scan.xml"
            app.task_artifact_getter = lambda task_id, artifact_id: {
                **metadata,
                "task_id": task_id,
                "engagement_id": "artifact-engagement",
                "content": b"tampered",
            }
            app.query_one("#tasks-artifact-path", Input).value = str(
                tampered_destination
            )
            export_button.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(export_button)
            await pilot.pause()
            assert not tampered_destination.exists()
            assert "integrity validation" in str(
                app.query_one("#tasks-artifact-export-status", Static).render()
            )

    asyncio.run(scenario())


def test_reports_history_compare_and_timeline_are_core_backed(tmp_path) -> None:
    async def scenario() -> None:
        engagement = SimpleNamespace(
            engagement_id="results-engagement", name="Results campaign", status="active"
        )
        context = _ContextService()
        context.engagement = engagement
        context.project = SimpleNamespace(
            project_id="results-project", name="Results project", status="active"
        )

        def make_report(report_id: int, parser: str):
            return SimpleNamespace(
                report_id=report_id,
                parser=parser,
                generated_at=f"2026-12-0{report_id}T00:00:00Z",
                hosts=[],
                services=[],
                findings=[],
                vulnerabilities=[],
                components=[],
                component_research=[],
                source_name=f"scan-{report_id}.xml",
                source_sha256=f"sha-{report_id}",
                model_dump=lambda **_kwargs: {"report_id": report_id, "parser": parser},
            )

        reports = {1: make_report(1, "nmap"), 2: make_report(2, "nuclei")}
        app = OperatorWorkspaceApp(
            context_service=context,
            report_loader=lambda *, limit=100, engagement_id=None: [
                {"id": 2, "created_at": "2026-12-02", "parser": "nuclei",
                 "service_count": 1, "finding_count": 2, "vulnerability_count": 1},
                {"id": 1, "created_at": "2026-12-01", "parser": "nmap",
                 "service_count": 3, "finding_count": 0, "vulnerability_count": 0},
            ],
            report_detail_loader=lambda report_id: reports.get(report_id),
            timeline_loader=lambda engagement_id, *, limit: [
                SimpleNamespace(
                    event_id="task:evt-1",
                    occurred_at="2026-12-02T00:00:00Z",
                    event_type="task_event",
                    entity_type="task",
                    entity_id="task-1",
                    actor="operator",
                    summary="Task completed",
                    details={"status": "succeeded"},
                ),
                SimpleNamespace(
                    event_id="evidence:evt-2",
                    occurred_at="2026-12-03T00:00:00Z",
                    event_type="evidence_recorded",
                    entity_type="finding",
                    entity_id="finding-2",
                    actor="reviewer",
                    summary="Validation evidence recorded",
                    details={"outcome": "validated"},
                ),
            ],
        )
        async with app.run_test(size=(150, 65)) as pilot:
            app.query_one("#nav-reports", Button).scroll_visible(animate=False)
            await pilot.click("#nav-reports")
            await pilot.pause()
            assert app.query_one("#reports-table", DataTable).row_count == 2
            assert "Report #2" in str(app.query_one("#report-detail", Static).render())
            export_path = tmp_path / "report-2.json"
            app.query_one("#report-export-path", Input).value = str(export_path)
            app._export_selected_report()
            assert export_path.exists()
            assert '"report_id": 2' in export_path.read_text(encoding="utf-8")
            app._export_selected_report()
            assert "already exists" in app.notice
            app.query_one("#reports-before", Select).value = "1"
            app.query_one("#reports-after", Select).value = "2"
            app._compare_selected_reports()
            assert "hosts: +0" in str(app.query_one("#reports-compare-result", Static).render())

            app.query_one("#nav-timeline", Button).scroll_visible(animate=False)
            await pilot.click("#nav-timeline")
            await pilot.pause()
            assert app.query_one("#timeline-table", DataTable).row_count == 2
            app.query_one("#timeline-type-filter", Select).value = "evidence_recorded"
            app._refresh_timeline()
            assert app.query_one("#timeline-table", DataTable).row_count == 1
            app.query_one("#timeline-type-filter", Select).value = "all"
            app.query_one("#timeline-search", Input).value = "reviewer"
            app._refresh_timeline()
            assert app.query_one("#timeline-table", DataTable).row_count == 1
            app.query_one("#timeline-search", Input).value = ""
            app._refresh_timeline()
            app._show_timeline_event("task:evt-1")
            detail = str(app.query_one("#timeline-detail", Static).render())
            assert "Task completed" in detail
            assert "succeeded" in detail

    asyncio.run(scenario())


def test_knowledge_base_screen_search_article_and_validation() -> None:
    async def scenario() -> None:
        article = SimpleNamespace(
            kb_id="aptt.test.article",
            title="Test article",
            path="Tools/Test/Article.md",
            category="Tools/Test",
            status="reviewed",
            tags=("testing",),
            content="# Test article\n\nLocal reference content.",
        )

        class _KnowledgeBase:
            def categories(self):
                return [{"name": "Tools", "path": "Tools", "article_count": 1}]

            def articles(self):
                return [article]

            def search(self, query, *, category=None, tag=None, limit=20):
                return [{
                    "kb_id": article.kb_id, "title": article.title, "path": article.path,
                    "category": article.category, "status": article.status,
                    "score": 10, "snippet": "Local reference content",
                }]

            def show(self, identifier):
                assert identifier in {article.kb_id, article.path}
                return article

            def sources(self, identifier):
                return [{
                    "title": "Project docs", "publisher": "APTT",
                    "url": "https://example.invalid/docs", "reliability": "high",
                }]

            def validate(self):
                return []

        app = OperatorWorkspaceApp(knowledge_base_factory=_KnowledgeBase)
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.press("b")
            await pilot.pause()
            assert app.query_one("#kb-view").display
            assert app.query_one("#kb-table", DataTable).row_count == 1, str(
                app.query_one("#kb-intro", Static).render()
            )
            app._show_kb_article(article.kb_id)
            assert "Local reference content" in str(
                app.query_one("#kb-article", Static).render()
            )
            assert "Project docs" in str(app.query_one("#kb-sources", Static).render())
            app._validate_kb()
            assert "Validation passed" in str(
                app.query_one("#kb-validation", Static).render()
            )

    asyncio.run(scenario())


def test_settings_diagnostics_adapters_and_backup_workflows(tmp_path) -> None:
    async def scenario() -> None:
        store = WorkspacePreferencesStore(tmp_path / "settings.json")
        backup_calls = []
        app = OperatorWorkspaceApp(
            preferences_store=store,
            project_loader=lambda: [],
            backup_creator=lambda destination, database_url: (
                backup_calls.append((destination, database_url)) or tmp_path / "backup.dump"
            ),
        )
        async with app.run_test(size=(150, 65)) as pilot:
            assert app.theme == "aptt-dark"
            await pilot.press("s")
            await pilot.pause()
            app.query_one("#settings-theme", Select).value = "light"
            app.query_one("#settings-output-style", Select).value = "compact"
            settings_save = app.query_one("#settings-save", Button)
            settings_save.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(settings_save)
            await pilot.pause()
            assert store.load_preferences()["theme"] == "light"
            assert store.load_preferences()["output_style"] == "compact"
            assert app.theme == "aptt-light"

            await pilot.press("a")
            await pilot.pause()
            assert app.query_one("#adapters-table", DataTable).row_count > 0

            await pilot.press("x")
            await pilot.pause()
            app._run_diagnostics()
            assert app.query_one("#diagnostics-table", DataTable).row_count >= 6

            app.query_one("#backup-path", Input).value = str(tmp_path / "backup.dump")
            app.query_one("#backup-confirm", Input).value = "BACKUP"
            app._create_backup()
            assert backup_calls
            assert "Backup created" in str(
                app.query_one("#backup-summary", Static).render()
            )
            app.backup_verifier = lambda source: source
            app._verify_backup()
            assert "Backup archive verified" in str(
                app.query_one("#backup-summary", Static).render()
            )

    asyncio.run(scenario())


def test_new_admin_selects_remain_interactive_after_language_change(tmp_path) -> None:
    async def scenario() -> None:
        store = WorkspacePreferencesStore(tmp_path / "settings.json")
        app = OperatorWorkspaceApp(
            preferences_store=store,
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
        )
        async with app.run_test(size=(150, 65)) as pilot:
            await pilot.press("s")
            await pilot.pause()
            app.query_one("#settings-theme", Select).value = "light"
            app.query_one("#settings-output-style", Select).value = "compact"
            app._change_language("ru")
            await pilot.pause()
            assert app.query_one("#settings-theme", Select).value == "light"
            assert app.query_one("#settings-output-style", Select).value == "compact"
            assert app.query_one("#nav-settings", Button).label == "Настройки рабочего пространства"
            app._save_workspace_settings()
            assert store.load_preferences() == {
                "language": "ru", "theme": "light", "output_style": "compact"
            }

    asyncio.run(scenario())


def test_aptt_tui_uses_red_team_visual_system() -> None:
    css = OperatorWorkspaceApp.CSS
    assert "background: #111116" in css
    assert "color: #E8E3E5" in css
    assert "#651B2A" in css
    assert "#A83A50" in css
    assert "#sidebar Button.-primary" in css
    assert "DataTable > .datatable--cursor" in css
    assert "Input:focus, Select:focus" in css
    assert "border: round #A83A50" in css


def test_explicit_cli_command_families_have_tui_coverage() -> None:
    from argparse import _SubParsersAction

    from vre.main import _build_parser

    parser = _build_parser()
    command_action = next(
        action for action in parser._actions
        if isinstance(action, _SubParsersAction) and action.dest == "command"
    )
    coverage = {
        "kb": "guided",
        "analyze": "guided",
        "history": "guided",
        "info": "operational",
        "timeline": "guided",
        "findings": "guided",
        "recommendations": "guided",
        "operations": "guided",
        "tools": "guided",
        "poc": "guided",
        "context": "guided",
        "campaign": "guided",
        "projects": "guided",
        "engagements": "guided",
        "assets": "guided",
        "recon": "guided",
        "tasks": "guided",
        "paths": "guided",
        "graph": "guided",
        "discovery": "guided",
        "evidence": "partial",
        "scope": "guided",
        "worker": "operational",
        "serve": "operational",
        "shell": "operational",
        "tui": "operational",
        "stages": "guided",
        "manual": "guided",
    }
    assert set(command_action.choices) == set(coverage)
    assert set(coverage.values()) <= {"guided", "partial", "operational"}
    assert coverage["assets"] == "guided"
    assert coverage["worker"] == "operational"
    assert coverage["serve"] == "operational"

    nested_coverage = {
        "kb": {"categories", "search", "show", "sources", "validate"},
        "history": {"list", "show", "compare"},
        "findings": {"list", "set-status", "events"},
        "recommendations": {"set-status", "list"},
        "operations": {
            "list", "plan", "refresh", "history", "handoff", "handoffs", "task-results",
            "review-artifact", "reviews", "discover",
        },
        "tools": {"list", "status", "options", "configure", "preview", "presets"},
        "poc": {
            "create", "generate-diagnostic", "generate-from-finding",
            "generate-exploit-from-finding", "generate-templates-from-finding",
            "list", "show", "context", "revise",
            "edit", "source", "validate", "start", "run", "result",
        },
        "context": {"show", "use", "clear"},
        "campaign": {"start", "open", "list"},
        "projects": {"create", "list", "show", "set-status"},
        "engagements": {
            "create", "report", "set-stealth-strategy", "stealth-history",
            "list", "show", "set-status",
        },
        "assets": {
            "add", "import-docker", "import-docker-images", "import-kubernetes",
            "diff-kubernetes-templates", "analyze-kubernetes", "list-kubernetes-analyses",
            "show-kubernetes-analysis", "list", "show", "observations", "link", "links",
        },
        "tasks": {
            "create", "list", "show", "transition", "events", "artifacts",
            "attempts", "queue", "dependencies", "graph",
        },
        "paths": {"create", "list", "show", "evaluate"},
        "graph": {"show"},
        "discovery": {"show", "refresh", "history", "diff"},
        "evidence": {"add", "list"},
        "scope": {"set", "show", "history", "evaluate", "decisions"},
        "recon": {"start"},
        "stages": {
            "list", "open", "progress", "history", "start", "complete", "skip",
        },
    }
    for family, expected_actions in nested_coverage.items():
        nested_action = next(
            action for action in command_action.choices[family]._actions
            if isinstance(action, _SubParsersAction)
        )
        assert set(nested_action.choices) == expected_actions, family

    tools_action = next(
        action for action in command_action.choices["tools"]._actions
        if isinstance(action, _SubParsersAction)
    )
    preset_action = next(
        action for action in tools_action.choices["presets"]._actions
        if isinstance(action, _SubParsersAction)
    )
    assert set(preset_action.choices) == {"list", "save", "use", "delete"}


def test_asset_cli_argument_parity_is_exposed_by_guided_tui_controls() -> None:
    from argparse import _SubParsersAction

    from vre.main import _build_parser

    parser = _build_parser()
    commands = next(
        action for action in parser._actions
        if isinstance(action, _SubParsersAction) and action.dest == "command"
    )
    assets = commands.choices["assets"]
    actions = next(
        action for action in assets._actions if isinstance(action, _SubParsersAction)
    )
    expected_arguments = {
        "add": {
            "engagement_id", "asset_type", "value", "display_name", "source",
            "source_ref", "confidence", "details_json", "observed_at", "created_by",
        },
        "import-docker": {"engagement_id", "input", "source_name", "created_by"},
        "import-docker-images": {"engagement_id", "input", "source_name", "created_by"},
        "import-kubernetes": {
            "engagement_id", "cluster_id", "cluster_name", "input", "source_name",
            "created_by",
        },
        "diff-kubernetes-templates": {
            "cluster_id", "previous", "current", "previous_captured_at",
            "current_captured_at", "audit_events",
        },
        "analyze-kubernetes": {
            "cluster_id", "previous_captured_at", "current_captured_at", "audit_events",
            "engagement_id", "created_by", "previous", "current",
        },
        "list-kubernetes-analyses": {"engagement_id", "cluster_id", "limit"},
        "show-kubernetes-analysis": {"engagement_id", "analysis_id"},
        "list": {"engagement_id"},
        "show": {"asset_id", "engagement_id"},
        "observations": {"asset_id", "engagement_id"},
        "link": {
            "engagement_id", "source_asset_id", "target_asset_id", "relationship_type",
            "source", "source_ref", "confidence", "evidence_json", "observed_at", "created_by",
        },
        "links": {"engagement_id", "asset_id"},
    }
    assert set(actions.choices) == set(expected_arguments)
    for command, expected in expected_arguments.items():
        actual = {
            action.dest for action in actions.choices[command]._actions
            if action.dest != "help"
        }
        assert actual == expected, command

    required_widgets = {
        "asset-type", "asset-value", "asset-display-name", "asset-source",
        "asset-source-ref", "asset-confidence", "asset-details-json", "asset-observed-at",
        "asset-created-by", "asset-relationship-target", "asset-relationship-type",
        "asset-relationship-source", "asset-relationship-ref",
        "asset-relationship-confidence", "asset-relationship-evidence",
        "asset-relationship-observed-at", "asset-relationship-created-by",
        "inventory-paste", "docker-container-file", "docker-container-source-name",
        "docker-container-created-by",
        "docker-image-file", "docker-image-source-name", "docker-image-created-by",
        "k8s-cluster-id", "k8s-cluster-name", "k8s-inventory-file", "k8s-source-name",
        "k8s-created-by", "k8s-previous-file", "k8s-current-file", "k8s-audit-file",
        "k8s-previous-time", "k8s-current-time", "k8s-assessment-created-by",
        "k8s-assess-preview", "k8s-save-confirm", "k8s-history-cluster-filter",
        "k8s-history-limit",
        "k8s-history-table", "k8s-analysis-details", "asset-table", "asset-details",
        "asset-evidence-table", "asset-relationship-table",
        "scope-policy-json-file", "scope-created-by",
    }

    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            asset_loader=lambda _engagement_id: [],
            report_loader=lambda **_kwargs: [],
            kubernetes_history_loader=lambda *_args, **_kwargs: [],
        )
        async with app.run_test(size=(160, 70)):
            for widget_id in required_widgets:
                app.query_one(f"#{widget_id}")

    import asyncio
    asyncio.run(scenario())


def test_analyze_cli_arguments_are_mapped_to_guided_workspace_controls() -> None:
    from argparse import _SubParsersAction

    from vre.main import _build_parser

    parser = _build_parser()
    commands = next(
        action for action in parser._actions
        if isinstance(action, _SubParsersAction) and action.dest == "command"
    )
    analyze = commands.choices["analyze"]
    actual = {
        action.dest for action in analyze._actions if action.dest != "help"
    }
    assert actual == {
        "input", "format", "output", "paste", "no_enrich", "json", "no_store",
        "engagement_id",
    }

    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            report_loader=lambda **_kwargs: [],
        )
        async with app.run_test(size=(140, 60)):
            for widget_id in (
                "analyze-file", "analyze-paste", "analyze-format", "analyze-enrich",
                "analyze-store", "analyze-output-format", "analyze-output-path",
                "analyze-run", "context",
            ):
                app.query_one(f"#{widget_id}")

    asyncio.run(scenario())


def test_scope_workspace_imports_cli_policy_json_with_version_and_actor(tmp_path) -> None:
    async def scenario() -> None:
        policy_file = tmp_path / "scope-policy.json"
        policy_file.write_text(
            json.dumps(
                {
                    "mode": "explicit",
                    "inclusions": [],
                    "exclusions": [],
                    "permitted_actions": ["passive_collection"],
                    "valid_from": "2026-12-01T00:00:00Z",
                    "valid_until": "2027-01-01T00:00:00Z",
                }
            ),
            encoding="utf-8",
        )
        saved = []

        class PolicyFactory:
            @classmethod
            def model_validate(cls, payload):
                return SimpleNamespace(version=payload["version"], payload=payload)

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            engagement_loader=lambda _project_id: [],
            scope_policy_saver=lambda policy, **kwargs: saved.append((policy, kwargs)),
            scope_policy_loader=lambda _engagement_id: None,
            scope_history_loader=lambda _engagement_id: [{
                "version": 4,
                "created_at": "2026-11-30T00:00:00+00:00",
                "created_by": "previous-operator",
                "change_reason": "Previous policy",
            }],
            scope_decision_loader=lambda _engagement_id, **_kwargs: [],
        )
        app._scope_policy_type = PolicyFactory
        async with app.run_test(size=(150, 65)):
            app._select_project("project-1")
            app._select_engagement("engagement-1")
            app.query_one("#scope-policy-json-file", Input).value = str(policy_file)
            app.query_one("#scope-created-by", Input).value = "scope-reviewer"
            app.query_one("#scope-reason", Input).value = "Approved scope revision"
            app._save_scope_policy()
            assert len(saved) == 1
            policy, metadata = saved[0]
            assert policy.payload["engagement_id"] == "engagement-1"
            assert policy.payload["version"] == 5
            assert metadata == {
                "created_by": "scope-reviewer",
                "change_reason": "Approved scope revision",
            }
            assert "version 5" in app.notice

    asyncio.run(scenario())


def test_asset_metadata_parsers_reject_non_object_json_and_accept_utc_timestamps() -> None:
    assert OperatorWorkspaceApp._parse_json_object('{"source":"nmap"}', "Details") == {
        "source": "nmap"
    }
    assert OperatorWorkspaceApp._parse_optional_timestamp(
        "2026-12-08T11:00:00Z"
    ).isoformat() == "2026-12-08T11:00:00+00:00"
    try:
        OperatorWorkspaceApp._parse_json_object("[]", "Details")
    except ValueError as exc:
        assert "Details must be a JSON object" in str(exc)
    else:
        raise AssertionError("non-object asset details were accepted")
    try:
        OperatorWorkspaceApp._parse_optional_timestamp("not-a-timestamp")
    except ValueError:
        pass
    else:
        raise AssertionError("invalid observation timestamp was accepted")


def test_tui_honors_no_color_environment(monkeypatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        project_loader=lambda: [],
    )
    assert app.no_color


def test_tui_renders_in_narrow_no_color_terminals(monkeypatch) -> None:
    async def scenario() -> None:
        monkeypatch.setenv("NO_COLOR", "1")
        for size in ((80, 24), (100, 30)):
            app = OperatorWorkspaceApp(
                context_service=_ContextService(),
                project_loader=lambda: [],
            )
            async with app.run_test(size=size) as pilot:
                await pilot.pause()
                assert app.no_color
                workspace = app.query_one("#workspace")
                sidebar = app.query_one("#sidebar")
                main = app.query_one("#main")
                assert workspace.region.width == size[0]
                assert sidebar.region.width > 0
                assert main.region.width > 0
                assert sidebar.region.height > 0
                assert main.region.height > 0
                assert app.query_one("#nav-projects", Button).display

    asyncio.run(scenario())


def test_analyze_workspace_supports_paste_no_store_enrichment_and_json_export(tmp_path) -> None:
    async def scenario() -> None:
        calls = []
        report_data = {"parser": "nmap", "findings": [], "services": []}
        report = SimpleNamespace(
            parser="nmap", hosts=[], services=[], findings=[], vulnerabilities=[],
            model_dump=lambda **_kwargs: report_data,
        )

        def analyze(raw_text, **kwargs):
            calls.append((raw_text, kwargs))
            return None, report

        app = OperatorWorkspaceApp(report_analyzer=analyze)
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-analyze")
            app.query_one("#analyze-paste", TextArea).text = "Nmap scan output"
            app.query_one("#analyze-enrich", Select).value = "true"
            app.query_one("#analyze-store", Select).value = "false"
            app.query_one("#analyze-output-format", Select).value = "json"
            destination = tmp_path / "analysis.json"
            app.query_one("#analyze-output-path", Input).value = str(destination)
            await pilot.click("#analyze-run")
            await pilot.pause()
            assert calls == [(
                "Nmap scan output",
                {
                    "input_format": "auto",
                    "source_name": "interactive paste",
                    "engagement_id": None,
                    "enrich": True,
                    "store": False,
                },
            )]
            assert destination.read_text(encoding="utf-8").endswith("\n")
            assert '"parser": "nmap"' in destination.read_text(encoding="utf-8")
            assert "not saved to local history" in str(
                app.query_one("#analyze-result", Static).render()
            )
            app.query_one("#analyze-paste", TextArea).text = "another scan"
            await pilot.click("#analyze-run")
            await pilot.pause()
            assert len(calls) == 1
            assert "already exists" in app.notice

    asyncio.run(scenario())


def test_textual_workspace_exposes_campaign_start_and_assessment_navigation() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(context_service=_ContextService())
        trace: list[dict[str, object]] = []

        def snapshot(label: str) -> None:
            def widget_state(selector: str) -> dict[str, object]:
                try:
                    widget = app.query_one(selector)
                except Exception as exc:
                    return {"missing": str(exc)}
                return {
                    "display": widget.display,
                    "classes": sorted(widget.classes),
                    "region": str(widget.region),
                }

            screen_stack = list(app.screen_stack)
            trace.append({
                "event": label,
                "screen": type(screen_stack[-1]).__name__ if screen_stack else None,
                "screen_stack": [type(screen).__name__ for screen in screen_stack],
                "project_id": getattr(app.active_project, "project_id", None),
                "engagement_id": getattr(app.active_engagement, "engagement_id", None),
                "notice": app.notice,
                "focused": (
                    f"{type(screen_stack[-1].focused).__name__}#{screen_stack[-1].focused.id}"
                    if screen_stack and screen_stack[-1].focused is not None else None
                ),
                "views": {
                    name: widget_state(f"#{name}-view")
                    for name in (
                        "dashboard", "projects", "engagements", "scope",
                        "planner", "tasks", "settings",
                    )
                },
                "engagement_form": widget_state("#engagement-form"),
                "dashboard_button": widget_state("#dashboard-engagements"),
            })

        # Record the actual transition methods and their state before/after.
        for method_name in (
            "_show_view", "action_show_engagements", "_show_engagement_form",
            "_ensure_engagements_view_visible", "on_button_pressed",
        ):
            original = getattr(app, method_name, None)
            if original is None:
                continue

            def make_traced(name, callback):
                def traced(*args, **kwargs):
                    snapshot(f"{name}:before args={args!r}")
                    try:
                        result = callback(*args, **kwargs)
                    except Exception as exc:
                        trace.append({
                            "event": f"{name}:exception",
                            "exception": repr(exc),
                        })
                        raise
                    snapshot(f"{name}:after")
                    return result
                return traced

            setattr(app, method_name, make_traced(method_name, original))

        try:
            async with app.run_test(size=(140, 50)) as pilot:
                snapshot("mounted")
                assert app.query_one("#dashboard-workflow-guide", Static).display
                assert app.query_one("#dashboard-projects", Button).display
                assert app.query_one("#dashboard-engagements", Button).display
                assert app.query_one("#dashboard-planner", Button).display
                assert app.query_one("#dashboard-tasks", Button).display
                app._select_project("workflow-project")
                snapshot("after _select_project")
                app.action_show_dashboard()
                snapshot("after action_show_dashboard")
                await pilot.pause()
                snapshot("before dashboard-engagements click")
                await pilot.click("#dashboard-engagements")
                snapshot("after dashboard-engagements click")
                await pilot.pause()
                snapshot("after pause following dashboard-engagements click")
                assert app.query_one("#engagements-view").display
                assert app.query_one("#engagement-form").display
                phase = app.query_one("#engagement-entry-point", Select)
                assert phase.value == "external_reconnaissance"
                # The editor is intentionally taller than the viewport and scrolls
                # inside the main workspace. Pilot.click does not scroll controls
                # into view, so model the operator's real scroll-before-click flow.
                for selector in (
                    "#engagement-cancel",
                    "#nav-dashboard",
                    "#dashboard-planner",
                    "#nav-dashboard",
                    "#dashboard-tasks",
                ):
                    app.query_one(selector, Button).scroll_visible(animate=False)
                    await pilot.pause()
                    await pilot.click(selector)
                    snapshot(f"after {selector} click")
                assert app.query_one("#engagements-view").display
                assert "active Engagement" in app.notice
                assert app.query_one("#engagements-view").display
                assert "active Engagement" in app.notice
                assert app.query_one("#engagements-view").display
                assert "active Engagement" in app.notice
                assert app.query_one("#main").styles.scrollbar_size_vertical == 1
                assert app.query_one("#sidebar").styles.scrollbar_size_vertical == 1
        except Exception:
            import pprint
            print("\n===== APTT TUI NAVIGATION FAILURE TRACE =====")
            pprint.pp(trace, sort_dicts=False)
            print("===== APTT TUI FINAL STATE =====")
            snapshot("failure-final-state")
            pprint.pp(trace[-1], sort_dicts=False)
            raise

    asyncio.run(scenario())


def test_tui_exposes_all_twelve_stages_and_prepares_standalone_context(monkeypatch) -> None:
    async def scenario() -> None:
        context = _ContextService()
        created = {"projects": [], "engagements": []}
        stage_state = {"status": "not_started", "visit_count": 0}
        stage_transitions = []

        def load_stage_progress(_engagement_id):
            return [SimpleNamespace(
                stage_id="external_reconnaissance",
                status=stage_state["status"],
                visit_count=stage_state["visit_count"],
                started_at=None,
                completed_at=None,
                skipped_at=None,
            )]

        def transition_stage(_engagement_id, stage_id, action, **kwargs):
            stage_transitions.append((stage_id, action, kwargs.get("reason", "")))
            if action == "start":
                stage_state["status"] = "in_progress"
                stage_state["visit_count"] += 1
            elif action == "complete":
                stage_state["status"] = "completed"
            else:
                stage_state["status"] = "skipped"
            return SimpleNamespace(
                status=stage_state["status"],
                visit_count=stage_state["visit_count"],
            )

        def create_project(name, description):
            project = SimpleNamespace(
                project_id="standalone-project",
                name=name,
                status="active",
                description=description or "",
            )
            context.projects[project.project_id] = project
            created["projects"].append(project)
            return project

        def create_engagement(project_id, name, objective, **configuration):
            engagement = SimpleNamespace(
                engagement_id="standalone-engagement",
                project_id=project_id,
                name=name,
                status="active",
                objective=objective,
                assessment_profile=configuration["assessment_profile"],
                operating_mode=configuration["operating_mode"],
                scope_mode=configuration["scope_mode"],
                execution_impact_profile=configuration["execution_impact_profile"],
            )
            context.engagements[engagement.engagement_id] = engagement
            created["engagements"].append((engagement, configuration))
            return engagement

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [],
            project_creator=create_project,
            engagement_loader=lambda _project_id: [],
            engagement_creator=create_engagement,
            finding_loader=lambda _engagement_id: [],
            evidence_record_loader=lambda _engagement_id: [],
            operation_plan_history_loader=lambda *_args, **_kwargs: [],
            task_loader=lambda *_args, **_kwargs: [],
            stage_progress_loader=load_stage_progress,
            stage_progress_transition=transition_stage,
            stage_progress_events_loader=lambda *_args, **_kwargs: [],
        )
        async with app.run_test(size=(140, 50)) as pilot:
            app.action_show_stages()
            await pilot.pause()
            assert app.query_one("#stages-view").display
            stage_table = app.query_one("#assessment-stages-table", DataTable)
            assert stage_table.row_count == 12
            assert stage_table.cursor_row == 1

            # Selecting a row in Stage Hub updates the details and operation
            # picker directly; no separate navigation command is required.
            stage_table.focus()
            stage_table.move_cursor(row=2)
            assert stage_table.cursor_row == 2
            await pilot.press("enter")
            await pilot.pause()
            assert app.selected_assessment_stage_id == "vulnerability_research"

            app._select_assessment_stage("external_reconnaissance")
            assert not app.query_one("#stage-open-planner", Button).disabled
            selected_tool_ids = []
            monkeypatch.setattr(app, "action_show_tools", lambda: None)
            monkeypatch.setattr(
                app, "_select_tool", lambda tool_id: selected_tool_ids.append(tool_id)
            )
            app._open_selected_stage_tool()
            assert selected_tool_ids == ["nmap"]
            from vre.cli.tui import _ASSESSMENT_STAGES, _stage_operation_records

            stage = next(
                item for item in _ASSESSMENT_STAGES
                if item["stage_id"] == "external_reconnaissance"
            )
            dynamic_operation = {
                "operation_id": "test.new_external_operation",
                "phase": "external_reconnaissance",
                "title": "New external operation",
            }
            assert dynamic_operation in _stage_operation_records(
                stage, [dynamic_operation]
            )
            stage_detail = str(app.query_one("#stage-details", Static).render())
            assert "network.service_inventory" in stage_detail
            assert "network_target" in stage_detail
            assert "Required inputs" in stage_detail
            assert "Assessment profiles" in stage_detail
            assert "Action category" in stage_detail
            assert "Produces evidence" in stage_detail
            assert "network.services" in stage_detail

            app._select_assessment_stage("vulnerability_research")
            research_detail = str(app.query_one("#stage-details", Static).render())
            assert "Required evidence" in research_detail
            assert "source.components —" in research_detail
            assert "source.findings —" in research_detail

            app._select_assessment_stage("external_reconnaissance")
            assert app.query_one("#stage-activity", Static)
            assert app.query_one("#stage-open-tasks", Button)
            assert app.query_one("#stage-open-findings", Button)
            assert app.query_one("#stage-open-assets", Button)
            assert app.query_one("#stage-open-scope", Button)
            assert app.query_one("#stage-open-attack-graph", Button)
            assert app.query_one("#stage-open-recommendations", Button)
            assert app.query_one("#stage-open-tools", Button)
            assert app.query_one("#stage-open-reports", Button)
            assert app.query_one("#stage-open-timeline", Button)
            assert app.query_one("#stage-open-poc", Button)
            assert app.query_one("#stage-open-kb", Button)
            assert app.query_one("#stage-progress-start", Button)
            assert app.query_one("#stage-progress-reason", Input)
            assert app.query_one("#stage-progress-complete", Button)
            assert app.query_one("#stage-progress-skip", Button)
            for stage_id in (
                "external_reconnaissance", "vulnerability_research", "poc_engineering",
                "initial_access", "internal_reconnaissance",
                "privilege_escalation_research", "persistence_research",
                "post_exploitation_research", "lateral_movement_pivot_research",
                "cleanup_recovery", "reporting",
            ):
                app._select_assessment_stage(stage_id)
                assert not app.query_one("#stage-open-planner", Button).disabled

            # Engagement Setup is the campaign entry point rather than a Core operation.
            app._select_assessment_stage("engagement_setup")
            assert app.query_one("#stage-open-planner", Button).disabled

            # Any registered stage remains independently enterable.
            app._select_assessment_stage("external_reconnaissance")
            stage_open_button = app.query_one("#stage-open", Button)
            stage_open_button.focus()
            await pilot.press("enter")
            await pilot.pause()
            assert app.query_one("#analyze-view").display

            # Preparing an available operation must not redirect the operator
            # into manual Project/Engagement creation.
            app.action_show_stages()
            app._select_assessment_stage("external_reconnaissance")
            app.query_one("#stage-open-planner", Button).scroll_visible(animate=False)
            await pilot.pause()
            app._open_selected_stage_operation()
            await pilot.pause()
            assert len(created["projects"]) == 1
            assert len(created["engagements"]) == 1
            engagement, configuration = created["engagements"][0]
            assert configuration == {
                "assessment_profile": "black_box",
                "operating_mode": "manual",
                "scope_mode": "unscoped",
                "execution_impact_profile": "low_impact",
                "lifecycle_entry_point": "external_reconnaissance",
            }
            assert app.active_engagement.engagement_id == engagement.engagement_id
            assert context.stage_id == "external_reconnaissance"
            stage_activity = str(app.query_one("#stage-activity", Static).render())
            assert "Stage plans: 0" in stage_activity
            assert "Tasks: 0" in stage_activity
            assert "Findings: 0" in stage_activity
            assert "Evidence records: 0" in stage_activity
            assert app.query_one("#planner-view").display
            assert "not authorization" in app.notice
            app.query_one("#stage-progress-reason", Input).value = (
                "Operator began external discovery"
            )
            app._transition_selected_stage("start")
            assert stage_state == {"status": "in_progress", "visit_count": 1}
            assert stage_transitions == [(
                "external_reconnaissance", "start",
                "Operator began external discovery",
            )]

    asyncio.run(scenario())


def test_textual_evidence_records_support_asset_and_finding_subjects() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        engagement_id = str(uuid4())
        finding = SimpleNamespace(
            finding_id="finding-1",
            finding=SimpleNamespace(title="Exposed admin panel", host="192.0.2.10"),
        )
        asset = SimpleNamespace(
            asset_id="asset-1", asset_type="hostname",
            canonical_value="app.example.test", display_name="Application",
        )
        captured = {}

        def add_evidence(_engagement_id, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(record_id="evidence-record-1")

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_loader=lambda _engagement_id: [{
                "asset": asset, "observation_count": 1, "latest_observed_at": None,
            }],
            relationship_loader=lambda _engagement_id: [],
            finding_loader=lambda _engagement_id: [finding],
            attack_path_claim_loader=lambda _engagement_id: [],
            evidence_record_loader=lambda _engagement_id: [],
            evidence_record_adder=add_evidence,
            report_loader=lambda **_kwargs: [],
            access_context_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(140, 60)):
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            app._refresh_evidence_record_subjects()
            assert app.query_one("#evidence-record-subject", Select).value == "asset-1"
            subject_kind = app.query_one("#evidence-record-subject-kind", Select)
            subject_kind.value = "finding"
            app._refresh_evidence_record_subjects()
            subject = app.query_one("#evidence-record-subject", Select)
            assert subject.value == "finding-1"
            app.query_one("#evidence-record-kind", Select).value = "observation"
            app.query_one("#evidence-record-outcome", Select).value = "observed"
            app.query_one("#evidence-record-source", Input).value = "manual"
            app.query_one("#evidence-record-actor", Input).value = "operator"
            app.query_one("#evidence-record-context", Input).value = "{}"
            app._add_evidence_record()
            assert captured["subject_kind"] == "finding"
            assert captured["subject_id"] == "finding-1"
            assert captured["evidence_kind"] == "observation"
            assert captured["outcome"] == "observed"

    asyncio.run(scenario())


def test_textual_visual_system_has_resting_panel_and_scrollbar_contrast() -> None:
    css = OperatorWorkspaceApp.CSS
    assert "border: round #4A2630" in css
    assert "background: #25252E" in css
    assert "scrollbar-color: #651B2A" in css
    assert "scrollbar-color-hover: #A83A50" in css
    assert "scrollbar-size-vertical: 1" in css
    assert "scrollbar-gutter: stable" in css



def test_textual_red_team_theme_is_independent_of_terminal_theme() -> None:
    css = OperatorWorkspaceApp.CSS
    assert "$secondary" not in css
    assert "$accent" not in css
    assert "$success" not in css
    assert "$warning" not in css
    assert "$error" not in css
    assert "#111116" in css
    assert "#651B2A" in css
    assert "#A83A50" in css
    assert "#7D293A" in css
    assert "#008080" not in css.lower()


def test_textual_tables_do_not_consume_entire_vertical_workspace() -> None:
    css = OperatorWorkspaceApp.CSS
    assert "DataTable {\n        height: auto;" in css
    assert "max-height: 12;" in css
    assert "#engagements-view DataTable { height: 7;" in css
    assert "#engagement-form { height: auto; max-height: 1fr; overflow-y: auto; }" in css



def test_russian_translation_covers_dynamic_core_plan_metadata() -> None:
    app = OperatorWorkspaceApp(context_service=_ContextService(), project_loader=lambda: [])
    app.language = "ru"
    assert app._tr("Network service inventory") == "Инвентаризация сетевых служб"
    assert app._tr("Source code security review") == "Анализ безопасности исходного кода"
    assert app._tr("external_reconnaissance") == "Внешняя разведка"
    assert app._tr("network.services") == "Сетевые службы"
    assert app._tr("source_ref") == "Источник исходного кода"
    assert app._tr("proposed") == "Предложено"
    assert app._tr("Network service inventory") != "Network service inventory"



def test_russian_translation_covers_remaining_workspace_navigation_and_lifecycle() -> None:
    app = OperatorWorkspaceApp(context_service=_ContextService(), project_loader=lambda: [])
    app.language = "ru"
    assert app._tr("Projects") == "Проекты"
    assert app._tr("Assets & Evidence") == "Активы и доказательства"
    assert app._tr("Core Planner") == "Планировщик"
    assert app._tr("Reports & History") == "Отчёты и история"
    assert app._tr("Knowledge Base") == "База знаний"
    assert app._tr("Create engagement") == "Создать кампанию"
    assert app._tr("awaiting_approval") == "Ожидает подтверждения"
    assert app._tr("cancellation_requested") == "Запрошена отмена"
    assert app._tr("Intrusive") == "Инвазивное"
    assert app._tr("High") == "Высокая"
    assert app._tr("Low priority") == "Низкий"
    assert app._tr("Normal priority") == "Обычный"
    assert app._tr("High priority") == "Высокий"
    assert app._tr("Critical priority") == "Критический"


def test_textual_red_team_styles_cover_multiline_and_choice_controls() -> None:
    css = OperatorWorkspaceApp.CSS
    assert "TextArea {" in css
    assert "TextArea:focus {" in css
    assert "Checkbox, RadioButton {" in css
    assert "Switch.-on > .switch--slider" in css
    assert "ScrollBar {" in css
    assert "scrollbar-color-active: #C65A70;" in css



def test_tui_routes_poc_engineering_stage_to_poc_workbench_with_standalone_context() -> None:
    async def scenario() -> None:
        context = _ContextService()
        projects = []
        engagements = []

        def create_project(name, description):
            project = SimpleNamespace(
                project_id="poc-standalone-project",
                name=name,
                status="active",
                description=description or "",
            )
            projects.append(project)
            context.projects[project.project_id] = project
            return project

        def create_engagement(project_id, name, objective, **configuration):
            engagement = SimpleNamespace(
                engagement_id="poc-standalone-engagement",
                project_id=project_id,
                name=name,
                status="active",
                objective=objective,
                assessment_profile=configuration["assessment_profile"],
                operating_mode=configuration["operating_mode"],
                scope_mode=configuration["scope_mode"],
                execution_impact_profile=configuration["execution_impact_profile"],
            )
            engagements.append((engagement, configuration))
            context.engagements[engagement.engagement_id] = engagement
            return engagement

        finding = SimpleNamespace(
            title="Reflected input",
            cve_ids=["CVE-2026-1234"],
            cwe_ids=["CWE-79"],
        )
        finding_record = SimpleNamespace(
            finding_id="finding-poc-1",
            finding=finding,
        )
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: projects,
            project_creator=create_project,
            engagement_loader=lambda _project_id: engagements,
            engagement_creator=create_engagement,
            finding_loader=lambda _engagement_id: [finding_record],
            poc_loader=lambda: [],
        )
        async with app.run_test(size=(140, 50)) as pilot:
            app.action_show_stages()
            app._select_assessment_stage("poc_engineering")
            app.selected_finding_id = "finding-poc-1"
            app._open_selected_stage_workspace()
            await pilot.pause()
            assert app.query_one("#poc-view").display
            assert app.query_one("#poc-table", DataTable).row_count == 0
            assert app.active_engagement.engagement_id == "poc-standalone-engagement"
            assert context.stage_id == "poc_engineering"
            assert engagements[0][1]["lifecycle_entry_point"] == "exploit_poc"
            context_text = str(app.query_one("#poc-workbench-context", Static).render())
            assert "poc-standalone-engagement" in context_text
            assert "PoC Engineering" in context_text
            assert "Edit source" in context_text
            assert "Reflected input" in context_text
            assert app.query_one("#poc-finding", Input).value == "finding-poc-1"
            assert app.query_one("#poc-cves", Input).value == "CVE-2026-1234"
            assert app.query_one("#poc-cwes", Input).value == "CWE-79"
            assert "not authorization" in app.notice

    asyncio.run(scenario())


def test_tui_engagement_setup_stage_prepares_standalone_context(monkeypatch) -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
        )
        prepared: list[str] = []

        def prepare(stage: dict[str, Any]) -> bool:
            prepared.append(str(stage["stage_id"]))
            return True

        monkeypatch.setattr(app, "_prepare_standalone_stage_context", prepare)
        async with app.run_test(size=(140, 50)) as pilot:
            app.action_show_stages()
            app._select_assessment_stage("engagement_setup")
            app._open_selected_stage_workspace()
            await pilot.pause()
            assert prepared == ["engagement_setup"]
            assert app.query_one("#engagements-view").display

    asyncio.run(scenario())



def test_textual_attack_graph_projects_nodes_edges_paths_and_evidence_blockers() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        from vre.core.assets import AssetRecord, AssetRelationshipRecord
        from vre.core.attack_paths import AttackPathClaim, evaluate_attack_path
        from vre.core.evidence import EvidenceRecord

        engagement_id = str(uuid4())
        project_id = str(uuid4())
        source_id = str(uuid4())
        target_id = str(uuid4())
        relationship_id = str(uuid4())
        now = datetime.fromisoformat("2026-12-11T12:00:00+00:00")
        source = AssetRecord(
            asset_id=source_id,
            project_id=project_id,
            asset_type="host",
            canonical_value="app.internal",
        )
        target = AssetRecord(
            asset_id=target_id,
            project_id=project_id,
            asset_type="application",
            canonical_value="https://app.internal",
        )
        relationship = AssetRelationshipRecord(
            relationship_id=relationship_id,
            engagement_id=engagement_id,
            source_asset_id=source_id,
            target_asset_id=target_id,
            relationship_type="serves_application",
            source="httpx",
            source_ref="httpx:task-1",
            confidence="unverified",
            created_at=now,
            created_by="test",
        )
        claim = AttackPathClaim(
            claim_id=str(uuid4()),
            engagement_id=engagement_id,
            source_asset_id=source_id,
            terminal_asset_id=target_id,
            relationship_ids=(relationship_id,),
            impact_objective="Read protected application records.",
            created_at=now,
            created_by="test",
        )
        asset_evidence = EvidenceRecord(
            engagement_id=engagement_id,
            subject_kind="asset",
            subject_id=source_id,
            evidence_kind="observation",
            outcome="observed",
            source="nmap",
            observed_at=now,
            recorded_at=now,
            actor="test",
            context={"port": 443},
        )
        evidence = EvidenceRecord(
            engagement_id=engagement_id,
            subject_kind="relationship",
            subject_id=relationship_id,
            evidence_kind="observation",
            outcome="observed",
            source="httpx",
            observed_at=now,
            recorded_at=now,
            actor="test",
            context={
                "relationship_id": relationship_id,
                "source_asset_id": source_id,
                "target_asset_id": target_id,
            },
        )
        evaluation = evaluate_attack_path(claim, [relationship], [evidence])
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_loader=lambda _engagement_id: [
                {"asset": source, "observation_count": 2},
                {"asset": target, "observation_count": 1},
            ],
            relationship_loader=lambda _engagement_id: [relationship],
            attack_path_claim_loader=lambda _engagement_id: [claim],
            attack_path_evaluator=lambda _engagement_id, _claim_id: evaluation,
            evidence_record_loader=lambda _engagement_id, **filters: (
                [asset_evidence]
                if filters.get("subject_kind") == "asset"
                else [evidence]
                if filters.get("subject_kind") == "relationship"
                else []
            ),
        )
        async with app.run_test(size=(160, 70)):
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            app.action_show_attack_graph()

            assert app.query_one("#attack-graph-nodes-table", DataTable).row_count == 2
            assert app.query_one("#attack-graph-edges-table", DataTable).row_count == 1
            assert app.query_one("#attack-graph-paths-table", DataTable).row_count == 1
            summary = str(app.query_one("#attack-graph-summary", Static).render())
            assert "Nodes: 2" in summary
            assert "Edges: 1" in summary
            assert "confirmed: 0" in summary

            app._select_attack_graph_node(source_id)
            node_details = str(app.query_one("#attack-graph-details", Static).render())
            assert "Observations: 2" in node_details
            assert "Incident relationships: 1" in node_details
            assert app.query_one("#attack-graph-evidence-table", DataTable).row_count == 2

            app._select_attack_graph_edge(relationship_id)
            edge_details = str(app.query_one("#attack-graph-details", Static).render())
            assert "State: observed" in edge_details
            assert "httpx:task-1" in edge_details
            assert app.query_one("#attack-graph-evidence-table", DataTable).row_count == 1

            app._select_attack_graph_path(claim.claim_id)
            path_details = str(app.query_one("#attack-graph-details", Static).render())
            assert "State: hypothesized" in path_details
            assert "Impact state: missing" in path_details
            assert str(evidence.record_id) in path_details
            assert app.query_one("#attack-graph-evidence-table", DataTable).row_count == 1

    asyncio.run(scenario())



def test_textual_attack_graph_filters_preserve_the_underlying_projection() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        from vre.core.assets import AssetRecord, AssetRelationshipRecord
        from vre.core.attack_paths import AttackPathClaim, evaluate_attack_path

        engagement_id = str(uuid4())
        project_id = str(uuid4())
        source_id, target_id = str(uuid4()), str(uuid4())
        relationship_id = str(uuid4())
        now = datetime.fromisoformat("2026-12-11T12:00:00+00:00")
        source = AssetRecord(
            asset_id=source_id,
            project_id=project_id,
            asset_type="host",
            canonical_value="app.internal",
        )
        target = AssetRecord(
            asset_id=target_id,
            project_id=project_id,
            asset_type="application",
            canonical_value="https://app.internal",
        )
        relationship = AssetRelationshipRecord(
            relationship_id=relationship_id,
            engagement_id=engagement_id,
            source_asset_id=source_id,
            target_asset_id=target_id,
            relationship_type="serves_application",
            source="httpx",
            source_ref="httpx:task-2",
            confidence="unverified",
            created_at=now,
            created_by="test",
        )
        claim = AttackPathClaim(
            claim_id=str(uuid4()),
            engagement_id=engagement_id,
            source_asset_id=source_id,
            terminal_asset_id=target_id,
            relationship_ids=(relationship_id,),
            impact_objective="Read protected application records.",
            created_at=now,
            created_by="test",
        )
        evaluation = evaluate_attack_path(claim, [relationship], [])
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            asset_loader=lambda _engagement_id: [
                {"asset": source, "observation_count": 1},
                {"asset": target, "observation_count": 1},
            ],
            relationship_loader=lambda _engagement_id: [relationship],
            attack_path_claim_loader=lambda _engagement_id: [claim],
            attack_path_evaluator=lambda _engagement_id, _claim_id: evaluation,
            evidence_record_loader=lambda _engagement_id, **_filters: [],
        )
        async with app.run_test(size=(160, 70)):
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            app.action_show_attack_graph()

            app.query_one("#attack-graph-search", Input).value = "host"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-graph-apply-filters", Button))
            )
            assert app.query_one("#attack-graph-nodes-table", DataTable).row_count == 1
            assert app.query_one("#attack-graph-edges-table", DataTable).row_count == 1
            assert app.query_one("#attack-graph-paths-table", DataTable).row_count == 1

            app.query_one("#attack-graph-search", Input).value = ""
            app.query_one("#attack-graph-edge-state", Select).value = "validated"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-graph-apply-filters", Button))
            )
            assert app.query_one("#attack-graph-edges-table", DataTable).row_count == 0
            assert app._attack_graph_projection is not None
            assert len(app._attack_graph_projection.edges) == 1

            app.query_one("#attack-graph-edge-state", Select).value = "all"
            app.query_one("#attack-graph-path-state", Select).value = "hypothesized"
            app.on_button_pressed(
                Button.Pressed(app.query_one("#attack-graph-apply-filters", Button))
            )
            assert app.query_one("#attack-graph-paths-table", DataTable).row_count == 1

    asyncio.run(scenario())


def test_tui_builds_and_exports_evidence_linked_engagement_report(tmp_path) -> None:
    async def scenario() -> None:
        engagement = SimpleNamespace(
            engagement_id="report-engagement", name="Evidence campaign", status="active"
        )
        context = _ContextService()
        context.engagement = engagement
        context.project = SimpleNamespace(
            project_id="report-project", name="Report project", status="active"
        )
        payload = {
            "generated_at": "2026-12-12T00:00:00+00:00",
            "engagement": {"engagement_id": "report-engagement", "name": "Evidence campaign"},
            "summary": {
                "scan_report_count": 2, "finding_count": 3, "recommendation_count": 1,
                "asset_count": 4, "relationship_count": 3,
                "edge_counts": {
                    "observed": 2, "validated": 1, "contradicted": 0, "inconclusive": 0
                },
                "path_counts": {
                    "confirmed": 1, "partially_confirmed": 1, "hypothesized": 2,
                    "rejected": 0, "inconclusive": 0,
                },
            },
            "completeness": {
                "status": "truncated",
                "sections": {
                    "scan_reports": {
                        "included_count": 200, "total_count": 205,
                        "limit": 200, "truncated": True,
                    },
                    "path_claims": {
                        "included_count": 1000, "total_count": 1000,
                        "limit": 1000, "truncated": False,
                    },
                },
            },
            "attack_graph": {"finding_evidence_records": [{"record_id": "evidence-1"}]},
            "interpretation": "Observed relationships are not validated transitions.",
        }
        app = OperatorWorkspaceApp(
            context_service=context,
            engagement_report_loader=lambda engagement_id, *, graph_limit: payload,
            report_loader=lambda **_kwargs: [],
        )
        async with app.run_test(size=(160, 70)):
            app.action_show_reports()
            app._build_engagement_report()
            rendered = str(app.query_one("#engagement-report-details", Static).render())
            assert "confirmed: 1" in rendered
            assert "hypothesized: 2" in rendered
            assert "observed: 2" in rendered
            assert "Included 200 / Total 205" in rendered
            assert "Included 1000 / Total 1000" in rendered
            assert "Truncated: yes" in rendered
            assert app.query_one("#engagement-report-export", Button).disabled is False
            destination = tmp_path / "engagement-report.json"
            app.query_one("#engagement-report-export-path", Input).value = str(destination)
            app._export_engagement_report()
            exported = destination.read_text(encoding="utf-8")
            assert '"finding_evidence_records"' in exported
            assert '"interpretation"' in exported
            app._export_engagement_report()
            assert "already exists" in app.notice

    asyncio.run(scenario())




def test_textual_external_recon_workflow_queues_subfinder_dnsx_and_optional_httpx(
    monkeypatch,
) -> None:
    async def scenario() -> None:
        import vre.storage
        from vre.core.scope import ScopeAction
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="recon-engagement", name="Recon", status="active"
        )
        project = SimpleNamespace(
            project_id="recon-project", name="Recon project", status="active",
            description="",
        )
        context = _ContextService(projects={"recon-project": project})
        context.project = project
        context.engagement = engagement
        created = []

        def create_task(**kwargs):
            created.append(kwargs)
            return SimpleNamespace(
                task_id=f"recon-task-{len(created)}", status=TaskStatus.QUEUED,
                tool_id=kwargs["tool_id"],
            )

        monkeypatch.setattr(vre.storage, "create_task", create_task)
        app = OperatorWorkspaceApp(context_service=context)
        async with app.run_test(size=(120, 55)) as pilot:
            nav_tools = app.query_one("#nav-tools", Button)
            nav_tools.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(nav_tools)
            await pilot.pause()
            app.query_one("#tools-recon-domain", Input).value = "Example.COM."
            app.query_one("#tools-actor", Input).value = "operator"
            app.query_one("#tools-recon-httpx", Select).value = "yes"
            button = app.query_one("#tools-recon-start", Button)
            button.scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click(button)
            await pilot.pause()

        assert [item["tool_id"] for item in created] == [
            "subfinder", "dnsx", "httpx"
        ]
        assert [item["action"] for item in created] == [
            ScopeAction.PASSIVE_COLLECTION,
            ScopeAction.LOW_IMPACT_DISCOVERY,
            ScopeAction.LOW_IMPACT_DISCOVERY,
        ]
        assert [item["target"] for item in created] == [
            "example.com", "example.com", "https://example.com"
        ]
        assert all(
            item["input_data"]["workflow"] == "external_reconnaissance"
            for item in created
        )
        assert all(item["third_party"] is None for item in created)

    asyncio.run(scenario())

def test_textual_nuclei_task_button_tracks_selected_executable_adapter() -> None:
    class _Registry:
        def list(self):
            return [
                SimpleNamespace(
                    display_name="Nuclei",
                    tool_id="nuclei",
                    integration_level="command_guidance",
                    execution_adapter=True,
                    domains=("web",),
                    actions=("active_scanning",),
                    supported_platforms=("linux",),
                    import_formats=(),
                    output_formats=("nuclei_jsonl",),
                    notes="Bounded HTTP(S) vulnerability scan.",
                ),
                SimpleNamespace(
                    display_name="Nikto",
                    tool_id="nikto",
                    integration_level="import_only",
                    execution_adapter=False,
                    domains=("web",),
                    actions=("import",),
                    supported_platforms=("linux",),
                    import_formats=("nikto_text",),
                    output_formats=(),
                    notes="Import existing reports only.",
                ),
            ]

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        tool_registry=_Registry(),
    )

    async def scenario() -> None:
        async with app.run_test(size=(140, 55)) as pilot:
            await pilot.click("#nav-tools")
            await pilot.pause()
            button = app.query_one("#tools-nuclei-prepare", Button)
            assert button.disabled is True
            app._select_tool("nuclei")
            assert button.disabled is False
            app._select_tool("nikto")
            assert button.disabled is True

    asyncio.run(scenario())


def test_tui_nuclei_core_handoff_requires_exact_planned_url(monkeypatch) -> None:
    from types import SimpleNamespace

    import pytest

    import vre.core.task_handoff as handoff

    captured = {}

    def create_task(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(
            task_id="nuclei-task",
            model_dump=lambda mode: {"task_id": "nuclei-task"},
        )

    monkeypatch.setattr(handoff, "create_task", create_task)
    monkeypatch.setattr(
        handoff, "list_core_operation_handoffs", lambda *_args, **_kwargs: []
    )
    monkeypatch.setattr(
        handoff,
        "record_core_operation_handoff",
        lambda engagement_id, **kwargs: {
            "handoff_id": "handoff-test",
            "engagement_id": engagement_id,
            "task_id": kwargs["task_id"],
            "automatic_execution": False,
        },
    )
    plan = {
        "engagement_id": "engagement-1",
        "selected_operation": "web.vulnerability_scan",
        "entry_point": "web_url",
        "status": "ready_for_analysis",
        "stealth_strategy": {},
        "stealth_strategy_version": 1,
    }
    stored_plan = {
        "plan_id": "nuclei-plan",
        "plan_sha256": hashlib.sha256(
            json.dumps(
                plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        ).hexdigest(),
        "engagement_id": "engagement-1",
        "operation_id": "web.vulnerability_scan",
        "entry_point": "web_url",
        "request": {"inputs": {"base_url": "https://app.example.test/path"}},
        "plan": plan,
    }
    engagement = SimpleNamespace(
        status="active", engagement_id="engagement-1"
    )

    with pytest.raises(ValueError, match="explicitly mapped Worker adapter"):
        handoff.handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=engagement,
            stored_plan=stored_plan,
            target="https://app.example.test/path",
            tool_id="httpx",
            idempotency_key="nuclei-plan-task",
            created_by="operator",
        )

    with pytest.raises(ValueError, match="must exactly match"):
        handoff.handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=engagement,
            stored_plan=stored_plan,
            target="https://other.example.test/",
            tool_id="nuclei",
            idempotency_key="nuclei-plan-task",
            created_by="operator",
        )

    result = handoff.handoff_core_operation_plan(
        engagement_id="engagement-1",
        engagement=engagement,
        stored_plan=stored_plan,
        target="https://app.example.test/path",
        tool_id="nuclei",
        idempotency_key="nuclei-plan-task",
        created_by="operator",
    )
    assert result["task"]["task_id"] == "nuclei-task"
    assert captured["target"] == "https://app.example.test/path"
    assert captured["tool_id"] == "nuclei"
    assert captured["action"] == "active_scanning"
    assert captured["input_data"]["aptt_core_operation"] == {
        "plan_id": "nuclei-plan",
        "plan_sha256": stored_plan["plan_sha256"],
        "operation_id": "web.vulnerability_scan",
        "entry_point": "web_url",
    }


def test_tui_dns_core_handoff_requires_exact_planned_domain(monkeypatch) -> None:
    from types import SimpleNamespace

    import pytest

    import vre.core.task_handoff as handoff

    captured = {}

    def create_task(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(
            task_id="dns-task",
            model_dump=lambda mode: {"task_id": "dns-task"},
        )

    monkeypatch.setattr(handoff, "create_task", create_task)
    monkeypatch.setattr(
        handoff, "list_core_operation_handoffs", lambda *_args, **_kwargs: []
    )
    monkeypatch.setattr(
        handoff,
        "record_core_operation_handoff",
        lambda engagement_id, **kwargs: {
            "handoff_id": "handoff-test",
            "engagement_id": engagement_id,
            "task_id": kwargs["task_id"],
            "automatic_execution": False,
        },
    )
    plan = {
        "engagement_id": "engagement-1",
        "selected_operation": "network.dns_resolution",
        "entry_point": "domain",
        "status": "ready_for_analysis",
        "stealth_strategy": {},
        "stealth_strategy_version": 1,
    }
    stored_plan = {
        "plan_id": "dns-plan",
        "plan_sha256": hashlib.sha256(
            json.dumps(
                plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        ).hexdigest(),
        "engagement_id": "engagement-1",
        "operation_id": "network.dns_resolution",
        "entry_point": "domain",
        "request": {"inputs": {"domain": "example.test"}},
        "plan": plan,
    }
    engagement = SimpleNamespace(
        status="active", engagement_id="engagement-1"
    )

    with pytest.raises(ValueError, match="must exactly match"):
        handoff.handoff_core_operation_plan(
            engagement_id="engagement-1",
            engagement=engagement,
            stored_plan=stored_plan,
            target="other.example.test",
            tool_id="dnsx",
            idempotency_key="dns-plan-task",
            created_by="operator",
        )

    result = handoff.handoff_core_operation_plan(
        engagement_id="engagement-1",
        engagement=engagement,
        stored_plan=stored_plan,
        target="example.test",
        tool_id="dnsx",
        idempotency_key="dns-plan-task",
        created_by="operator",
    )
    assert result["task"]["task_id"] == "dns-task"
    assert captured["target"] == "example.test"
    assert captured["tool_id"] == "dnsx"
    assert captured["action"] == "low_impact_discovery"
    assert captured["input_data"]["aptt_core_operation"] == {
        "plan_id": "dns-plan",
        "plan_sha256": stored_plan["plan_sha256"],
        "operation_id": "network.dns_resolution",
        "entry_point": "domain",
    }



def test_textual_access_context_registers_and_transitions_operator_observed_access() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        from vre.core.access_context import AccessContextRecord

        engagement_id = str(uuid4())
        records = []
        events = []

        def create_context(record, *, reason):
            assert reason
            records.append(record)
            events.append({
                "from_state": None, "to_state": "observed", "actor": record.actor,
            })
            return record

        def transition_context(_engagement_id, session_id, state, *, actor, reason):
            current = records[0]
            updated = current.model_copy(update={"state": state, "actor": actor})
            records[0] = updated
            events.append({
                "from_state": current.state, "to_state": state, "actor": actor,
            })
            return updated

        evidence_loads = []

        def load_evidence(loaded_engagement_id):
            evidence_loads.append(loaded_engagement_id)
            return []

        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            evidence_record_loader=load_evidence,
            access_context_creator=create_context,
            access_context_loader=lambda _engagement_id: records,
            access_context_transition=transition_context,
            access_context_events_loader=lambda _engagement_id, _session_id: events,
            report_loader=lambda **_kwargs: [],
        )
        async with app.run_test(size=(140, 60)) as pilot:
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            await pilot.click("#nav-assets")
            await pilot.pause()
            assert app.query_one("#asset-classification-details", Static).has_class("hidden")
            access_context_button = app.query_one("#access-context-new", Button)
            access_context_button.focus()
            await pilot.press("enter")
            await pilot.pause()
            app.query_one("#access-context-principal", Input).value = "DOMAIN\\analyst"
            app.query_one("#access-context-source", Input).value = "winrm_observation"
            app.query_one("#access-context-actor", Input).value = "operator"
            app.query_one("#access-context-note", Input).value = "Validated shell access"
            app._create_access_context()
            await pilot.pause()

            assert len(records) == 1
            assert isinstance(records[0], AccessContextRecord)
            assert records[0].state == "observed"
            assert records[0].method == "ssh"
            assert app.query_one("#access-context-table", DataTable).row_count == 1
            assert "No live session was opened" in app.notice

            # Engagement selection also refreshes the Dashboard's Stage Hub
            # activity summary. Verify that analysis performs its own fresh
            # append-only lineage read, independent of earlier view refreshes.
            loads_before_analysis = len(evidence_loads)
            app._analyze_selected_access_context()
            await pilot.pause()
            assert evidence_loads[loads_before_analysis:] == [engagement_id]
            assert app.query_one("#post-access-analysis-table", DataTable).row_count == 1
            post_access_summary = str(
                app.query_one("#post-access-summary", Static).render()
            )
            assert "unverified" in post_access_summary
            assert "No commands or remote sessions were executed" in post_access_summary

            # Language redraw must preserve the evidence-lineage column.
            app._change_language("ru")
            await pilot.pause()
            assert len(app.query_one("#post-access-operation-table", DataTable).columns) == 6

            app.selected_access_context_id = str(records[0].session_id)
            app._transition_selected_access_context()
            await pilot.pause()
            assert records[0].state == "validated"
            assert [event["to_state"] for event in events] == ["observed", "validated"]
            assert "state updated: validated" in app.notice

    asyncio.run(scenario())



def test_tui_default_post_access_evidence_loader_reads_complete_history(monkeypatch):
    from vre import storage

    calls = []

    def load_records(engagement_id, *, limit=500, **_kwargs):
        calls.append((engagement_id, limit))
        return []

    monkeypatch.setattr(storage, "list_engagement_evidence_records", load_records)
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        project_loader=lambda: [],
        report_loader=lambda **_kwargs: [],
    )

    assert app.evidence_record_loader("engagement-history") == []
    assert calls == [("engagement-history", None)]



def test_tui_post_access_candidate_uses_validated_lineage_and_binds_session_to_planner():
    from types import SimpleNamespace
    from uuid import uuid4

    from vre.core.access_context import AccessContextRecord
    from vre.core.assets import AssetRecord

    engagement_id = str(uuid4())
    session_id = str(uuid4())
    host_id = str(uuid4())
    service_id = str(uuid4())
    evidence_id = str(uuid4())
    context = AccessContextRecord(
        session_id=session_id,
        engagement_id=engagement_id,
        asset_id=host_id,
        principal="operator-user",
        method="ssh",
        privilege="user",
        state="validated",
        source="operator_observation",
        actor="tester",
        evidence_record_ids=(evidence_id,),
    )
    host = AssetRecord(
        asset_id=host_id,
        project_id=str(uuid4()),
        asset_type="host",
        canonical_value="host.internal",
    )
    service = AssetRecord(
        asset_id=service_id,
        project_id=host.project_id,
        asset_type="network_service",
        canonical_value="tcp://192.0.2.10:8443",
    )
    relationship = SimpleNamespace(
        engagement_id=engagement_id,
        source_asset_id=host_id,
        target_asset_id=service_id,
        relationship_type="hosts_service",
        confidence="unverified",
    )
    evidence = SimpleNamespace(
        record_id=evidence_id,
        engagement_id=engagement_id,
        subject_kind="asset",
        subject_id=host_id,
        evidence_kind="validation",
        outcome="validated",
        task_id=str(uuid4()),
        artifact_id=str(uuid4()),
        artifact_sha256="d" * 64,
        supersedes_id=None,
    )
    plan_arguments = {}

    def capture_plan(**kwargs):
        plan_arguments.update(kwargs)
        return {
            "status": "ready_for_analysis",
            "selected_phase": "internal_reconnaissance",
            "assessment_profile_compatible": True,
            "impact_profile_allows_action": True,
            "stealth_strategy_version": None,
            "verified_evidence": kwargs["verified_evidence"],
            "missing_prerequisites": [],
            "unverified_evidence_claims": [],
            "suggested_branches": [],
            "forward_candidates": [],
        }

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        project_loader=lambda: [],
        access_context_loader=lambda _engagement_id: [context],
        asset_loader=lambda _engagement_id: [{"asset": host}, {"asset": service}],
        relationship_loader=lambda _engagement_id: [relationship],
        evidence_record_loader=lambda _engagement_id: [evidence],
        operation_evidence_resolver=lambda *_args, **_kwargs: {},
        operation_reviewed_evidence_loader=lambda _engagement_id: {},
        operation_plan_builder=capture_plan,
        report_loader=lambda **_kwargs: [],
    )

    async def scenario() -> None:
        async with app.run_test(size=(150, 65)):
            app._select_project("project-1")
            app._select_engagement(engagement_id)
            app.selected_access_context_id = session_id
            app._analyze_selected_access_context()

            candidates = app._post_access_operation_candidates_by_id
            environment_key = f"{session_id}:internal.environment_review"
            candidate = candidates[environment_key]
            assert candidate["status"] == "ready_for_analysis"
            resolved = next(
                item for item in candidate["verified_evidence"]
                if item["key"] == "access.session_observations"
            )
            assert resolved["sources"][0]["record_id"] == evidence_id
            assert resolved["sources"][0]["artifact_sha256"] == "d" * 64

            # Exercise the row-selection handoff without saving or executing a plan.
            app.action_show_planner = lambda: None
            app.on_data_table_row_selected(
                SimpleNamespace(
                    data_table=SimpleNamespace(id="post-access-operation-table"),
                    row_key=SimpleNamespace(value=environment_key),
                )
            )
            assert app.query_one("#planner-operation", Select).value == (
                "internal.environment_review"
            )
            assert app.query_one("#planner-entry-point", Select).value == (
                "post_access_context"
            )
            operation = next(
                item for item in app.operation_loader()
                if item["operation_id"] == "internal.environment_review"
            )
            session_input_index = next(
                index for index, requirement in enumerate(
                    item for item in operation["prerequisites"]
                    if item.get("kind") == "input"
                )
                if requirement["key"] == "session_ref"
            )
            assert app.query_one(
                f"#planner-input-{session_input_index}", Input
            ).value == session_id
            assert candidate["automatic_task_creation"] is False
            assert candidate["automatic_execution"] is False

            app.active_engagement.model_dump = lambda mode="json": {
                "engagement_id": engagement_id,
                "assessment_profile": "hybrid",
                "execution_impact_profile": "passive",
                "scope_mode": "unscoped",
                "stealth_strategy": {},
            }
            app._preview_operation_plan()
            assert plan_arguments["inputs"]["session_ref"] == session_id
            linked_evidence = plan_arguments["verified_evidence"][
                "access.session_observations"
            ]["sources"]
            assert linked_evidence[0]["record_id"] == evidence_id
            assert linked_evidence[0]["artifact_sha256"] == "d" * 64

    asyncio.run(scenario())


def test_tui_renders_branded_project_header() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            report_loader=lambda **_kwargs: [],
        )
        async with app.run_test(size=(100, 30)):
            assert app.title == "APTT"
            assert "Automated Penetration Testing Toolkit" in app.sub_title
            assert "PostgreSQL" in app.sub_title

    asyncio.run(scenario())


def test_tui_discovery_filters_core_planner_by_entry_point_and_profile() -> None:
    async def scenario() -> None:
        project = SimpleNamespace(
            project_id="discovery-project",
            name="Discovery project",
            status="active",
            description="",
        )
        engagement = SimpleNamespace(
            engagement_id="discovery-engagement",
            project_id="discovery-project",
            name="Discovery campaign",
            status="active",
            objective="",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="unscoped",
            execution_impact_profile="passive",
            model_dump=lambda mode="json": {
                "engagement_id": "discovery-engagement",
                "assessment_profile": "black_box",
                "operating_mode": "manual",
                "scope_mode": "unscoped",
                "execution_impact_profile": "passive",
                "stealth_strategy": {},
            },
        )
        context = _ContextService({"discovery-project": project})
        context.project = project
        context.engagement = engagement
        app = OperatorWorkspaceApp(context_service=context)

        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-planner")
            await pilot.pause()
            app.query_one("#planner-discovery-type", Select).value = "ip_address"
            await pilot.click("#planner-discover")
            await pilot.pause()

            assert app.query_one("#planner-operation", Select).value == (
                "network.service_inventory"
            )
            assert app.query_one("#planner-entry-point", Select).value == "ip"
            assert app._tr("Discovery candidates") in str(
                app.query_one("#planner-preview-details", Static).render()
            )
            assert app._tr("Profile-incompatible candidates") in str(
                app.query_one("#planner-preview-details", Static).render()
            )

            app.query_one("#planner-discovery-type", Select).value = "mobile_application"
            await pilot.click("#planner-discover")
            await pilot.pause()
            mobile_preview = str(
                app.query_one("#planner-preview-details", Static).render()
            )
            assert app._tr("Recognized domain") in mobile_preview
            assert "mobile" in mobile_preview
            assert app._tr("Discovery candidates") in mobile_preview
            assert app._tr("Profile-incompatible candidates") in mobile_preview
            assert "mobile.evidence_intake" not in mobile_preview

    asyncio.run(scenario())


def test_tui_asset_selection_renders_evidence_classification_and_conflicts() -> None:
    async def scenario() -> None:
        from uuid import uuid4

        from vre.core.assets import AssetObservationRecord, AssetRecord

        engagement_id = str(uuid4())
        project_id = str(uuid4())
        asset = AssetRecord(
            project_id=project_id,
            asset_type="ip_address",
            canonical_value="192.0.2.88",
        )
        observation = AssetObservationRecord(
            engagement_id=engagement_id,
            asset_id=asset.asset_id,
            source="nmap_xml",
            source_ref="report:tui-classification",
            confidence="high",
            details={
                "host": {"os_matches": ["Linux 6.1"]},
                "services": [{
                    "service": "http",
                    "product": "nginx",
                    "version": "1.24",
                    "port": 443,
                    "protocol": "tcp",
                }],
            },
            observed_at=datetime.now().astimezone(),
        )
        project = SimpleNamespace(
            project_id=project_id,
            name="Classification project",
            status="active",
            description="",
        )
        engagement = SimpleNamespace(
            engagement_id=engagement_id,
            project_id=project_id,
            name="Classification campaign",
            status="active",
            assessment_profile="black_box",
            operating_mode="manual",
            scope_mode="unscoped",
            execution_impact_profile="passive",
        )
        context = _ContextService({project_id: project})
        context.project = project
        context.engagement = engagement
        asset_items = [{
            "asset": asset,
            "observation_count": 1,
            "latest_observed_at": observation.observed_at,
        }]
        app = OperatorWorkspaceApp(
            context_service=context,
            asset_loader=lambda _engagement_id: asset_items,
            observation_loader=lambda _asset_id, _engagement_id: [observation],
            relationship_loader=lambda _engagement_id, *, asset_id=None: [],
        )
        app.language = "en"

        async with app.run_test(size=(140, 60)):
            app._refresh_attack_surface_summary(engagement_id, asset_items)
            surface_summary = str(
                app.query_one("#attack-surface-summary", Static).render()
            )
            assert "Attack Surface Map" in surface_summary
            assert "network: 1 assets" in surface_summary
            app._select_asset(asset.asset_id)
            rendered = str(
                app.query_one("#asset-classification-details", Static).render()
            )
            assert "Classification: classified" in rendered
            assert "platform: linux" in rendered
            assert "technology: nginx" in rendered
            assert "report:tui-classification" in rendered
            assert "Domain workflow candidates" in surface_summary
            assert "Coverage: partial" in surface_summary
            assert "network: partial" in surface_summary
            assert "Scope and prerequisites are not evaluated here" in surface_summary

    asyncio.run(scenario())


def test_tui_nmap_option_editor_previews_exact_argv() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(context_service=_ContextService())
        async with app.run_test(size=(140, 60)):
            app.query_one("#tools-target", Input).value = "192.0.2.10"
            app.query_one("#tools-nmap-profile", Select).value = "top_tcp"
            app.query_one("#tools-nmap-timing", Select).value = "T4"
            app.query_one("#tools-nmap-service-version", Select).value = "true"
            app.query_one("#tools-nmap-default-scripts", Select).value = "true"
            app.query_one("#tools-nmap-os-detection", Select).value = "true"
            app.query_one("#tools-nmap-ports", Input).value = "22,80,443"
            app._refresh_nmap_argv_preview()
            rendered = str(app.query_one("#tools-nmap-argv-preview", Static).render())
            assert '"-sV"' in rendered
            assert '"-sC"' in rendered
            assert '"-O"' in rendered
            assert '"-T4"' in rendered
            assert '"22,80,443"' in rendered
            assert '"-p"' in rendered

    asyncio.run(scenario())


def test_tui_tool_details_show_native_option_descriptions() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(context_service=_ContextService())
        async with app.run_test(size=(140, 60)):
            app._select_tool("nmap")
            rendered = str(app.query_one("#tools-details", Static).render())
            assert "-sV (service_version)" in rendered
            assert "-sC (default_scripts)" in rendered
            assert "-O (os_detection)" in rendered
            assert "Probe open ports to identify service names and versions." in rendered
            assert "scope=required" in rendered
            assert "approval=not required" in rendered

    asyncio.run(scenario())


def test_tui_nmap_service_version_auto_mode_explains_follow_up_enrichment() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(context_service=_ContextService())
        async with app.run_test(size=(140, 60)):
            app.query_one("#tools-target", Input).value = "192.0.2.10"
            app.query_one("#tools-nmap-profile", Select).value = "top_tcp"
            app._refresh_nmap_argv_preview()
            rendered = str(app.query_one("#tools-nmap-argv-preview", Static).render())
            assert (
                "Automatic mode keeps APTT's post-discovery service-version enrichment."
                in rendered
            )
            assert '"-sV"' not in rendered

    asyncio.run(scenario())



def test_dashboard_guided_campaign_flow_creates_project_and_engagement() -> None:
    async def scenario() -> None:
        context = _ContextService()
        projects = []
        engagements = []

        def create_project(name, description):
            project = SimpleNamespace(
                project_id="campaign-project-1",
                name=name,
                status="active",
                description=description or "",
            )
            projects.append(project)
            context.projects[project.project_id] = project
            return project

        def create_engagement(project_id, name, objective, **configuration):
            engagement = SimpleNamespace(
                engagement_id="campaign-engagement-1",
                project_id=project_id,
                name=name,
                status="active",
                objective=objective,
                assessment_profile=configuration["assessment_profile"],
                operating_mode=configuration["operating_mode"],
                scope_mode=configuration["scope_mode"],
                execution_impact_profile=configuration["execution_impact_profile"],
                stealth_strategy={},
                lifecycle_entry_point=configuration["lifecycle_entry_point"],
            )
            engagements.append(engagement)
            context.engagements[engagement.engagement_id] = engagement
            return engagement

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: projects,
            project_creator=create_project,
            engagement_loader=lambda _project_id: engagements,
            engagement_creator=create_engagement,
            stealth_history_loader=lambda _engagement_id: [],
        )
        async with app.run_test(size=(120, 50)) as pilot:
            await pilot.click("#dashboard-campaign-start")
            await pilot.pause()
            assert not app.query_one("#project-form").has_class("hidden")

            app.query_one("#project-name", Input).value = "Client assessment"
            app.query_one("#project-description", Input).value = "Authorized test workspace"
            await pilot.click("#project-save")
            await pilot.pause()
            assert app.active_project.name == "Client assessment"
            assert not app.query_one("#engagement-form").has_class("hidden")

            app.query_one("#engagement-name", Input).value = "External perimeter"
            app.query_one("#engagement-objective", Input).value = "Review exposed services"
            save_button = app.query_one("#engagement-save", Button)
            save_button.focus()
            await pilot.press("enter")
            await pilot.pause()

            assert app.active_engagement.name == "External perimeter"
            assert app.active_engagement.project_id == app.active_project.project_id
            assert context.engagement.engagement_id == "campaign-engagement-1"
            assert app._campaign_setup_pending is False
            assert len(projects) == 1
            assert len(engagements) == 1

    asyncio.run(scenario())


def test_tui_generic_tool_profile_editor_saves_enum_and_boolean_options(
    monkeypatch, tmp_path
) -> None:
    async def scenario() -> None:
        from vre.application.tool_profiles import ToolOptionProfileStore

        monkeypatch.setenv(
            "APTT_TOOL_PROFILES_FILE",
            str(tmp_path / "tool-profiles.json"),
        )
        app = OperatorWorkspaceApp(context_service=_ContextService())
        async with app.run_test(size=(140, 50)):
            app._select_tool("nmap")
            assert not app.query_one("#tools-profile-editor").has_class("hidden")

            option_select = app.query_one("#tools-option-select", Select)
            option_select.value = "timing"
            app._load_tool_profile_option("timing")
            value_select = app.query_one("#tools-option-value-select", Select)
            assert value_select.display
            value_select.value = "T4"
            app._apply_tool_profile_option()

            option_select.value = "service_version"
            app._load_tool_profile_option("service_version")
            value_select.value = "true"
            app._apply_tool_profile_option()
            app._save_tool_profile()

            assert ToolOptionProfileStore().get_profile("nmap") == {
                "timing": "T4",
                "service_version": True,
            }

    asyncio.run(scenario())



def test_textual_tool_editor_manages_named_presets(monkeypatch, tmp_path) -> None:
    async def scenario() -> None:
        from vre.tools.registry import create_default_tool_registry

        monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(tmp_path / "profiles.json"))
        app = OperatorWorkspaceApp(context_service=_ContextService())
        app.tool_registry = create_default_tool_registry()
        async with app.run_test(size=(180, 140)) as pilot:
            app._show_view("tools")
            await pilot.pause()
            app._select_tool("nmap")
            app._tool_profile_draft = {"profile": "syn_tcp", "timing": "T4"}
            app.query_one("#tools-named-preset-name", Input).value = "internal-audit"
            app._save_named_tool_preset()
            await pilot.pause()

            assert app.query_one("#tools-named-preset-select", Select).value == "internal-audit"
            app._tool_profile_draft = {"profile": "quick_tcp", "timing": "T1"}
            app._activate_named_tool_preset()
            await pilot.pause()
            assert app._tool_profile_draft == {"profile": "syn_tcp", "timing": "T4"}

            app._delete_named_tool_preset()
            await pilot.pause()
            assert app.query_one("#tools-named-preset-select", Select).value in (None, Select.NULL)

    asyncio.run(scenario())



def test_tui_manual_command_preview_and_import_are_read_only(monkeypatch, tmp_path):
    async def scenario() -> None:
        from uuid import uuid4

        monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(tmp_path / "profiles.json"))
        app = OperatorWorkspaceApp(context_service=_ContextService())
        worker_calls = []
        app.worker_once_runner = lambda **kwargs: worker_calls.append(kwargs)

        async with app.run_test(size=(180, 180)) as pilot:
            app.active_engagement = SimpleNamespace(
                engagement_id=str(uuid4()),
                status="active",
                scope_mode="unscoped",
                assessment_profile="black_box",
                stealth_strategy=SimpleNamespace(
                    profile="quiet", execution_mode="manual"
                ),
            )
            app.pending_operation_plan = {"assessment_profile": "black_box"}
            app.pending_operation_request = {
                "operation_id": "network.service_inventory",
                "inputs": {"target": "192.0.2.10"},
            }
            app._show_view("planner")
            await pilot.pause()
            app._preview_manual_command()
            await pilot.pause()

            assert app._manual_import_context is not None
            assert app._manual_import_context["tool_id"] == "nmap"
            assert app.query_one("#planner-manual-import", Button).disabled is False
            preview = app._planner_preview_text
            assert "192.0.2.10" in preview
            assert "network.service_inventory" in preview

            app._open_manual_import()
            await pilot.pause()
            assert app.query_one("#analyze-format", Select).value == "nmap_xml"
            assert app.query_one("#analyze-store", Select).disabled is True
            assert app._manual_import_context is not None
            assert worker_calls == []

    asyncio.run(scenario())



def test_textual_manual_import_accepts_stderr_without_stdout() -> None:
    async def scenario() -> None:
        engagement = SimpleNamespace(
            engagement_id="manual-stderr-engagement",
            name="Manual stderr campaign",
            status="active",
        )
        context = _ContextService()
        context.engagement = engagement
        report = SimpleNamespace(
            parser="manual_stderr",
            hosts=[],
            services=[],
            findings=[],
            vulnerabilities=[],
            model_dump=lambda **_kwargs: {"parser": "manual_stderr", "warnings": []},
        )
        calls = []

        def analyze(raw_text, **kwargs):
            calls.append((raw_text, kwargs))
            return 42, report

        app = OperatorWorkspaceApp(
            context_service=context,
            report_analyzer=analyze,
        )
        app._refresh_reports = lambda: None
        app._refresh_assets = lambda: None
        app._refresh_findings = lambda: None
        app._refresh_recommendations = lambda: None
        async with app.run_test(size=(140, 60)) as pilot:
            app._manual_import_context = {
                "operation_id": "network.service_inventory",
                "tool_id": "nmap",
                "target": "192.0.2.10",
                "engagement_id": engagement.engagement_id,
                "command": "nmap -sT 192.0.2.10",
            }
            app._open_manual_import()
            app.query_one("#analyze-paste", TextArea).text = ""
            app.query_one("#analyze-stderr", TextArea).text = (
                "WARNING: Host seems down; verify reachability."
            )
            app.query_one("#analyze-output-format", Select).value = "json"
            app._run_analysis()
            await pilot.pause()

            assert calls[0][0] == ""
            assert calls[0][1]["source_name"] == "manual operator stderr"
            assert calls[0][1]["stderr_text"] == (
                "WARNING: Host seems down; verify reachability."
            )
            assert calls[0][1]["record_evidence"] is True
            assert "saved as report #42" in str(
                app.query_one("#analyze-result", Static).render()
            )
            assert app._manual_import_context is None

    asyncio.run(scenario())



def test_textual_task_manager_diagnoses_retained_stderr_artifact() -> None:
    async def scenario() -> None:
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="task-stderr-engagement",
            name="Nmap timeout reproduction",
            status="active",
        )
        context = _ContextService()
        context.engagement = engagement
        task = SimpleNamespace(
            task_id="task-stderr-1",
            engagement_id=engagement.engagement_id,
            task_type="network_discovery",
            target="192.168.1.103",
            status=TaskStatus.FAILED,
            tool_id="nmap",
            action="active_scanning",
            attempt=1,
            created_by="operator",
            input={"profile": "quick_tcp"},
            worker_id=None,
            lease_expires_at=None,
            heartbeat_at=None,
            error="Process exited with status 1.",
            started_at=None,
            finished_at=None,
            updated_at="2026-12-19T00:00:00Z",
            result=None,
        )
        app = OperatorWorkspaceApp(context_service=context)
        app.task_loader = lambda _engagement_id, *, limit: [task]
        app.task_getter = lambda task_id: task if task_id == task.task_id else None
        app.task_events_loader = lambda _task_id, *, limit: []
        app.task_artifacts_loader = lambda _task_id: [
            {
                "artifact_id": "stderr-artifact",
                "name": "nmap-attempt-1.partial.stderr.txt",
                "media_type": "text/plain",
                "size_bytes": 48,
                "attempt": 1,
                "sha256": "c" * 64,
            }
        ]
        app.task_artifact_getter = lambda _task_id, artifact_id: (
            {"content": b"WARNING: Host seems down; verify reachability."}
            if artifact_id == "stderr-artifact" else None
        )
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-tasks")
            await pilot.pause()
            detail = str(app.query_one("#tasks-detail", Static).render())
            assert "192.168.1.103" in detail
            assert "discovery response filtering" in detail
            assert "verify routing" in detail

    asyncio.run(scenario())



def test_tui_help_documents_all_global_shortcuts_and_sidebar_workspaces(tmp_path) -> None:
    from vre.application.preferences import WorkspacePreferencesStore

    preferences = WorkspacePreferencesStore(tmp_path / "settings.json")
    preferences.save_preferences(language="ru")

    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            preferences_store=preferences,
        )
        async with app.run_test(size=(100, 30)) as pilot:
            app.action_show_help()
            await pilot.pause()
            content = app.query_one("#help-content", Static).render().plain
            # Explicitly configure Russian and assert localized labels rather
            # than relying on the workstation's default language.
            assert "G этапы оценки" in content
            assert "D обзор" in content
            assert "H справка" in content
            assert "Q выход" in content
            assert "Scope" in content
            assert "боковую панель" in content

    asyncio.run(scenario())


def test_tui_attack_graph_exposes_campaign_discovery_candidates(tmp_path) -> None:
    from vre.core.assets import AssetRecord

    project = SimpleNamespace(
        project_id="discovery-project",
        name="Discovery project",
        status="active",
        description="",
    )
    engagement = SimpleNamespace(
        engagement_id="00000000-0000-0000-0000-000000000001",
        project_id=project.project_id,
        name="Discovery campaign",
        status="active",
        objective="",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
        model_dump=lambda mode="python": {
            "engagement_id": "00000000-0000-0000-0000-000000000001",
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
            "stealth_strategy": {},
            "stealth_strategy_version": 1,
        },
    )
    context = _ContextService({"discovery-project": project})
    context.project = project
    context.engagement = engagement
    reviewed_evidence = {}
    saved_snapshots: list[dict[str, Any]] = []

    def save_discovery_snapshot(
        engagement_id: str, snapshot: dict[str, Any], *, created_by: str
    ) -> dict[str, Any]:
        record = {
            "snapshot_id": f"snapshot-{len(saved_snapshots) + 1}",
            "engagement_id": engagement_id,
            "revision": len(saved_snapshots) + 1,
            "snapshot": snapshot,
            "snapshot_sha256": "a" * 64,
            "created_by": created_by,
            "created_at": "2026-12-23T00:00:00+00:00",
            "duplicate": False,
        }
        saved_snapshots.append(record)
        return record

    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        asset_loader=lambda _engagement_id: [
            {
                "asset": AssetRecord(
                    asset_id="00000000-0000-0000-0000-000000000002",
                    project_id="00000000-0000-0000-0000-000000000003",
                    asset_type="ip_address",
                    canonical_value="192.0.2.10",
                ),
                "observation_count": 0,
            }
        ],
        engagement_observation_loader=lambda _engagement_id: [],
        relationship_loader=lambda _engagement_id: [],
        operation_evidence_resolver=lambda *_args, **_kwargs: {},
        operation_reviewed_evidence_loader=lambda _engagement_id: reviewed_evidence,
        operation_refresh_event_loader=lambda *_args, **_kwargs: [{
            "event_id": 1,
            "task_id": "source-task",
            "task_type": "core_operation",
            "task_status": "succeeded",
            "task_attempt": 1,
            "event_type": "core_operation_candidates_refreshed",
            "payload": {
                "engagement_id": "00000000-0000-0000-0000-000000000001",
                "source_task_id": "source-task",
                "source_attempt": 1,
                "source_plan_id": "source-plan",
                "source_plan_sha256": "a" * 64,
                "status": "completed",
                "candidates": [{
                    "candidate_key": "worker-candidate",
                    "operation_id": "network.service_inventory",
                    "title": "Network service inventory",
                    "domain": "network",
                    "phase": "external_reconnaissance",
                    "entry_point": "ip",
                    "status": "needs_prerequisites",
                    "missing_prerequisites": [],
                    "suggested_branches": [],
                    "forward_candidates": [],
                    "expected_evidence": ["network.services"],
                }],
            },
        }],
        discovery_snapshot_saver=save_discovery_snapshot,
        discovery_snapshot_history_loader=lambda _engagement_id, limit: [
            {
                "snapshot_id": item["snapshot_id"],
                "engagement_id": item["engagement_id"],
                "revision": item["revision"],
                "snapshot_sha256": item["snapshot_sha256"],
                "created_by": item["created_by"],
                "created_at": item["created_at"],
            }
            for item in reversed(saved_snapshots)
        ][:limit],
        discovery_snapshot_revision_loader=lambda _engagement_id, revision: next(
            (
                item for item in saved_snapshots
                if item["revision"] == revision
            ),
            None,
        ),
        operation_handoffs_loader=lambda *_args, **_kwargs: [{
            "handoff_id": "handoff-1",
            "source_task_id": "source-task",
            "source_attempt": 1,
            "source_candidate_key": "worker-candidate",
            "operation_id": "network.service_inventory",
            "entry_point": "ip",
            "plan_id": "follow-up-plan",
            "task_id": "follow-up-task",
            "task_status": "awaiting_operator",
            "task_attempt": 1,
            "tool_id": "nmap",
            "target": "192.0.2.10",
            "artifact_count": 0,
            "resume_supported": True,
        }],
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app._refresh_campaign_discovery()
            feedback_action = next(
                item for item in app._campaign_discovery_actions_by_id.values()
                if item.get("kind") == "worker_feedback_candidate"
            )
            assert feedback_action["lifecycle_status"] == "awaiting_operator"
            assert feedback_action["handoff"]["task_id"] == "follow-up-task"
            actions = app.query_one("#campaign-discovery-actions-table", DataTable)
            assert actions.row_count > 0
            action_id = next(
                key for key, item in app._campaign_discovery_actions_by_id.items()
                if item["operation_id"] == "network.service_inventory"
            )
            app._select_campaign_discovery_action(action_id)
            assert app.query_one("#campaign-discovery-open", Button).disabled is False
            assert app.selected_campaign_discovery_action_id == action_id
            app._refresh_campaign_discovery()
            assert app.selected_campaign_discovery_action_id == action_id
            assert app.query_one("#campaign-discovery-open", Button).disabled is False
            assert len(saved_snapshots) >= 2
            assert saved_snapshots[-1]["created_by"] == "tui"
            reviewed_evidence["network.services"] = {
                "resolver": "accepted_artifact_review",
                "sources": [{"target": "192.0.2.10"}],
            }
            app._refresh_campaign_discovery()
            refreshed_action = app._campaign_discovery_actions_by_id[action_id]
            assert any(
                item["key"] == "network.services"
                for item in refreshed_action["verified_evidence"]
            )
            app._open_selected_campaign_discovery_action()
            assert app.query_one("#planner-operation", Select).value == (
                "network.service_inventory"
            )
            assert app.query_one("#planner-entry-point", Select).value == "ip"
            assert app.query_one("#planner-input-0", Input).value == "192.0.2.10"
            assert app.pending_operation_plan["status"] == "ready_for_analysis"
            assert len(saved_snapshots) >= 3
            revision = app._campaign_discovery_snapshot_record["revision"]
            assert f"Snapshot: r{revision}" in str(
                app.query_one("#campaign-discovery-summary", Static).render()
            )
            baseline = app.query_one("#campaign-discovery-baseline-revision", Select)
            assert baseline.value not in (None, Select.BLANK)
            assert app.query_one("#campaign-discovery-compare", Button).disabled is False
            app._compare_campaign_discovery_revisions()
            diff_text = str(app.query_one("#campaign-discovery-diff", Static).render())
            assert "DISCOVERY DIFF" in diff_text
            assert "campaign_operations" in diff_text
            assert "relationships" in diff_text
            assert "stage_progress" in diff_text

    asyncio.run(scenario())


def test_tui_poc_create_preserves_generated_validation_contract(tmp_path) -> None:
    captured: dict[str, Any] = {}
    revision_capture: dict[str, Any] = {}
    record = SimpleNamespace(
        poc_id="00000000-0000-0000-0000-000000000099",
        current_revision=1,
        title="Diagnostic",
        purpose="Check ownership",
        language="python",
        origin="generated_diagnostic",
        updated_at="2026-12-23T00:00:00Z",
        created_by="operator",
        cve_ids=[],
        cwe_ids=[],
        finding_id=None,
    )
    revision = SimpleNamespace(
        revision_number=1,
        source_sha256="e" * 64,
        author="operator",
        created_at="2026-12-23T00:00:00Z",
        source_reference={"validation_contract": {}},
        source_code="def check(target):\n    return target",
    )

    def create_poc(**kwargs):
        captured.update(kwargs)
        revision.source_reference = {
            "validation_contract": kwargs["source_reference"]["validation_contract"]
        }
        return record

    def revise_poc(*_args, **kwargs):
        revision_capture.update(kwargs)
        return SimpleNamespace(revision_number=2, source_sha256="f" * 64)

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_creator=create_poc,
        poc_revision_adder=revise_poc,
        poc_loader=lambda: [record],
        poc_getter=lambda _poc_id: record,
        poc_revision_loader=lambda _poc_id: [revision],
        poc_revision_getter=lambda _poc_id, _revision_number: revision,
        poc_validator=lambda _poc_id, *, revision_number: SimpleNamespace(
            status="passed", revision_number=revision_number,
            source_sha256="f" * 64, checks=[],
        ),
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-name", Input).value = "Diagnostic"
            app.query_one("#poc-purpose", Input).value = "Check ownership"
            app.query_one("#poc-origin", Select).value = "generated_diagnostic"
            app.query_one("#poc-validation-contract", TextArea).text = json.dumps({
                "objective": "Check object ownership",
                "success_criteria": ["Unauthorized object denied"],
                "failure_criteria": ["Unauthorized object returned"],
                "max_impact": "low_impact",
                "timeout_seconds": 30,
                "cleanup": "No state changed",
            })
            app.query_one("#poc-source", TextArea).text = "def check(target):\n    return target"
            app._create_poc_from_form()
            assert app.query_one("#poc-validation-contract", TextArea).text
            app.query_one("#poc-validation-contract", TextArea).text = json.dumps({
                "vulnerability_context": "CWE-639",
                "prerequisites": ["test account"],
                "expected_impact": "controlled read",
                "risk": "data exposure",
                "limitations": ["test environment only"],
                "usage_guide": ["select target", "review result"],
                "acknowledgement_required": True,
            })
            app._save_poc_revision()
            validation_text = str(
                app.query_one("#poc-validation-result", Static).render()
            )
            assert "PASSED" in validation_text
            assert "revision 2" in validation_text
            assert "Static validation" in app.notice

    asyncio.run(scenario())
    assert captured["source_reference"]["validation_contract"]["max_impact"] == "low_impact"
    assert captured["source_reference"]["validation_contract"]["timeout_seconds"] == 30
    assert (
        revision_capture["source_reference"]["validation_contract"][
            "acknowledgement_required"
        ] is True
    )


def test_tui_poc_execution_requires_acknowledgement_and_records_operator_result(
    tmp_path,
) -> None:
    from types import SimpleNamespace

    from textual.widgets import Checkbox, Input, Select, Static

    from vre.cli.tui import OperatorWorkspaceApp

    record = SimpleNamespace(
        poc_id="00000000-0000-0000-0000-000000000099",
        title="Diagnostic", purpose="Check ownership", language="python",
        origin="user_authored", current_revision=1, cve_ids=[], cwe_ids=[],
        finding_id=None, created_by="operator", updated_at="2026-12-25T10:00:00Z",
    )
    revision = SimpleNamespace(
        revision_number=1, source_sha256="a" * 64, author="operator",
        created_at="2026-12-25T10:00:00Z", source_code="def check(): return True",
        source_reference={},
    )
    attempts = []
    events = []

    def start(*args, **kwargs):
        attempts.append((args, kwargs))
        return SimpleNamespace(
            attempt_id="attempt-000000000001", status="running", revision_number=1,
            created_at="2026-12-25T10:00:00Z", poc_id=record.poc_id,
            task_id="task-000000000001",
        )

    def finish(attempt_id, **kwargs):
        events.append((attempt_id, kwargs))
        return SimpleNamespace(status=kwargs["outcome"], poc_id=record.poc_id)

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [record],
        poc_getter=lambda _id: record,
        poc_revision_loader=lambda _id: [revision],
        poc_revision_getter=lambda _id, _revision: revision,
        poc_execution_starter=start,
        poc_execution_recorder=finish,
        poc_execution_attempt_loader=lambda _id: [
            SimpleNamespace(
                attempt_id="attempt-000000000001", status="running",
                revision_number=1, created_at="2026-12-25T10:00:00Z",
                task_id="task-000000000001",
            )
        ],
        poc_execution_events_loader=lambda _id: [],
    )

    async def exercise():
        async with app.run_test(size=(160, 80)):
            app.action_show_poc()
            app._select_poc(record.poc_id)
            app._start_selected_poc_execution()
            assert not attempts
            app.query_one("#poc-risk-ack", Checkbox).value = True
            app.query_one("#poc-risk-reason", Input).value = "Approved in-scope diagnostic"
            app._start_selected_poc_execution()
            assert attempts[0][1]["risk_acknowledged"] is True
            assert attempts[0][1]["acknowledgement_reason"] == "Approved in-scope diagnostic"
            assert "source was not executed" in app.notice
            assert "Task task-0000000" in app.notice
            app.query_one("#poc-execution-summary", Input).value = "Expected state observed"
            app.query_one("#poc-execution-outcome", Select).value = "succeeded"
            app.query_one("#poc-execution-evidence", Input).value = "evidence-000000000001"
            app._select_poc_execution_attempt("attempt-000000000001")
            assert app.selected_poc_execution_attempt_id == "attempt-000000000001"
            app._record_selected_poc_execution_result()
            assert events[0][0] == "attempt-000000000001"
            assert events[0][1]["evidence_record_ids"] == ["evidence-000000000001"]
            assert "Operator-reported result recorded" in app.notice
            assert app.query_one("#poc-execution-history", Static)

    import asyncio
    asyncio.run(exercise())


def test_tui_runs_selected_poc_revision_and_displays_process_output(
    tmp_path, monkeypatch
) -> None:
    from types import SimpleNamespace

    from textual.widgets import Checkbox, Input, Select, Static

    from vre.cli.tui import OperatorWorkspaceApp

    record = SimpleNamespace(
        poc_id="poc-tui-run", title="Operator PoC", purpose="Run selected revision",
        language="python", runtime=None, origin="user_authored", current_revision=2,
        cve_ids=[], cwe_ids=[], finding_id=None, created_by="operator",
        updated_at="2026-12-26T00:00:00Z",
    )
    revision = SimpleNamespace(
        revision_number=2, source_sha256="b" * 64, author="operator",
        created_at="2026-12-26T00:00:00Z", source_code="print('ran')",
        source_reference={},
    )
    attempts = []
    results = []

    def start(*args, **kwargs):
        attempts.append(kwargs)
        return SimpleNamespace(
            attempt_id="attempt-tui-run", status="running", revision_number=2,
            created_at="2026-12-26T00:00:00Z", poc_id=record.poc_id,
            task_id="task-tui-worker",
        )

    def finish(attempt_id, **kwargs):
        results.append((attempt_id, kwargs))
        return SimpleNamespace(status=kwargs["outcome"], poc_id=record.poc_id)

    monkeypatch.setattr("vre.poc_runtime.resolve_poc_runtime", lambda *_args: ["python"])
    monkeypatch.setattr(
        "vre.poc_runtime.execute_poc_source",
        lambda **_kwargs: {
            "performed": True,
            "runtime_argv": ["python"],
            "arguments": [],
            "exit_code": 0,
            "error": None,
            "stdout": "ran\n",
            "stderr": "",
        },
    )
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [record],
        poc_getter=lambda _poc_id: record,
        poc_revision_loader=lambda _poc_id: [revision],
        poc_revision_getter=lambda _poc_id, _revision: revision,
        poc_execution_starter=start,
        poc_execution_recorder=finish,
        poc_execution_attempt_loader=lambda _poc_id: [
            SimpleNamespace(
                attempt_id="attempt-tui-run",
                status="succeeded",
                revision_number=2,
                created_at="2026-12-26T00:00:00Z",
                task_id=None,
                result={
                    "process": {
                        "runtime_argv": ["python"],
                        "exit_code": 0,
                        "error": None,
                        "stdout": "complete process output\\n",
                        "stderr": "complete stderr\\n",
                        "stdout_excerpt": "ran\\n",
                        "stderr_excerpt": "",
                    }
                },
            )
        ],
        poc_execution_events_loader=lambda _attempt_id: [],
    )

    async def exercise():
        async with app.run_test(size=(160, 80)):
            app.action_show_poc()
            app._select_poc(record.poc_id)
            app.query_one("#poc-risk-ack", Checkbox).value = True
            app.query_one("#poc-risk-reason", Input).value = "Operator approved execution"
            app._run_selected_poc_revision()
            assert attempts[0]["risk_acknowledged"] is True
            assert results[0][0] == "attempt-tui-run"
            assert results[0][1]["outcome"] == "succeeded"
            output = str(app.query_one("#poc-execution-output", Static).render())
            assert "Exit code: 0" in output
            assert "ran" in output
            monkeypatch.setattr(
                "vre.poc_runtime.execute_poc_source",
                lambda **_kwargs: {
                    "performed": False,
                    "runtime_argv": ["missing-runtime"],
                    "arguments": [],
                    "exit_code": None,
                    "error": "runtime executable not found",
                    "stdout": "",
                    "stderr": "",
                },
            )
            app._run_selected_poc_revision()
            assert results[1][1]["outcome"] == "inconclusive"
            assert "stdout:" not in results[1][1]["summary"].lower()
            output = str(app.query_one("#poc-execution-output", Static).render())
            assert "missing-runtime" in output
            assert "runtime executable not found" in output
            app._select_poc_execution_attempt("attempt-tui-run")
            restored_output = str(
                app.query_one("#poc-execution-output", Static).render()
            )
            assert "complete process output" in restored_output
            assert "complete stderr" in restored_output
            assert "\nSTDERR:" in restored_output
            app.query_one("#poc-execution-mode", Select).value = "worker_queued"
            app._run_selected_poc_revision()
            assert attempts[-1]["execution_mode"] == "worker_queued"
            assert attempts[-1]["runtime_command"] is None
            assert "PoC execution queued" in app.notice
            assert "task-tui-worker" in app.notice
            assert len(results) == 2

    import asyncio
    asyncio.run(exercise())


def test_tui_poc_context_preview_keeps_explicit_cve_and_cwe_independent(
    tmp_path,
) -> None:
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)) as pilot:
            app.action_show_poc()
            await pilot.pause()
            app.query_one("#poc-cves", Input).value = "CVE-2026-1234"
            button = app.query_one("#poc-context-preview", Button)
            button.scroll_visible(animate=False)
            await pilot.pause()
            app.on_button_pressed(Button.Pressed(button))
            await pilot.pause()
            assert app._poc_context_preview is not None
            assert app._poc_context_preview["cve"]["ids"] == ["CVE-2026-1234"]
            assert app._poc_context_preview["cwe"]["ids"] == []

    asyncio.run(scenario())



def test_tui_assessment_stage_selection_persists_in_shared_context() -> None:
    project = SimpleNamespace(
        project_id="stage-project",
        name="Stage project",
        status="active",
        description="",
    )
    engagement = SimpleNamespace(
        engagement_id="stage-engagement",
        project_id="stage-project",
        name="Stage campaign",
        status="active",
        objective="",
        assessment_profile="gray_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    context = _ContextService({"stage-project": project})
    context.project = project
    context.engagement = engagement
    app = OperatorWorkspaceApp(context_service=context)

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app._select_assessment_stage("vulnerability_research")
            assert context.stage_id == "vulnerability_research"
            assert app.selected_assessment_stage_id == "vulnerability_research"

        restored_app = OperatorWorkspaceApp(context_service=context)
        async with restored_app.run_test(size=(160, 60)):
            assert restored_app.selected_assessment_stage_id == "vulnerability_research"

    asyncio.run(scenario())


def test_tui_planner_can_refresh_and_return_to_campaign_discovery() -> None:
    app = OperatorWorkspaceApp(context_service=_ContextService())
    calls = []
    app._refresh_campaign_operation_candidates = lambda: calls.append("planner")
    app._refresh_campaign_discovery = lambda: calls.append("discovery")
    app.action_show_attack_graph = lambda: calls.append("return")

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app._show_view("planner")
            assert app.query_one("#planner-campaign-refresh")
            assert app.query_one("#planner-discovery-return")
            app.on_button_pressed(
                SimpleNamespace(
                    button=SimpleNamespace(id="planner-campaign-refresh")
                )
            )
            assert calls == ["planner", "discovery"]
            app.on_button_pressed(
                SimpleNamespace(
                    button=SimpleNamespace(id="planner-discovery-return")
                )
            )
            assert calls == ["planner", "discovery", "return"]

    asyncio.run(scenario())



def test_tui_worker_feedback_shows_branch_dependencies_and_opens_planner(tmp_path) -> None:
    project = SimpleNamespace(
        project_id="feedback-project",
        name="Feedback project",
        status="active",
        description="",
    )
    engagement_id = "00000000-0000-0000-0000-000000000101"
    engagement = SimpleNamespace(
        engagement_id=engagement_id,
        project_id=project.project_id,
        name="Feedback campaign",
        status="active",
        objective="",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
        model_dump=lambda mode="python": {
            "engagement_id": engagement_id,
            "assessment_profile": "black_box",
            "operating_mode": "manual",
            "scope_mode": "unscoped",
            "execution_impact_profile": "passive",
            "stealth_strategy": {},
            "stealth_strategy_version": 1,
        },
    )
    context = _ContextService({"feedback-project": project})
    context.project = project
    context.engagement = engagement
    task_id = "task-00000000-0000-0000-0000-000000000101"
    task = SimpleNamespace(
        task_id=task_id,
        task_type="core_operation",
        target="source_repository",
        priority=50,
        status="succeeded",
        attempt=3,
        input={"aptt_core_operation": {"operation_id": "source.sbom_import"}},
    )
    event = SimpleNamespace(
        task_id=task_id,
        event_type="core_operation_candidates_refreshed",
        payload={
            "engagement_id": engagement_id,
            "source_task_id": task_id,
            "source_attempt": 3,
            "source_plan_id": "plan-00000000-0000-0000-0000-000000000101",
            "source_plan_sha256": "b" * 64,
            "status": "completed",
            "candidates": [{
                "candidate_key": "source-follow-up",
                "operation_id": "source.dependency_review",
                "title": "Source dependency review",
                "domain": "source",
                "phase": "vulnerability_research",
                "entry_point": "source_repository",
                "status": "needs_prerequisites",
                "missing_prerequisites": [
                    {"kind": "evidence", "key": "source.components"}
                ],
                "operator_input_requests": [],
                "suggested_branches": [{
                    "branch_type": "backward",
                    "operation": {
                        "operation_id": "source.sbom_import",
                        "title": "Import source inventory",
                        "phase": "external_reconnaissance",
                        "provider_missing_inputs": ["source_ref"],
                        "provider_missing_evidence": [],
                    },
                }],
                "forward_candidates": [{
                    "operation_id": "source.dependency_review",
                    "title": "Dependency review",
                    "phase": "vulnerability_research",
                }],
                "expected_evidence": ["source.dependencies"],
            }],
        },
    )
    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        asset_loader=lambda _engagement_id: [],
        engagement_observation_loader=lambda _engagement_id: [],
        relationship_loader=lambda _engagement_id: [],
        operation_evidence_resolver=lambda *_args, **_kwargs: {},
        operation_reviewed_evidence_loader=lambda _engagement_id: {},
        operation_refresh_event_loader=lambda _engagement_id: [{
            "task_id": task_id,
            "event_type": event.event_type,
            "payload": event.payload,
            "task_type": "core_operation",
            "task_status": "succeeded",
            "task_attempt": 3,
        }],
    )
    app.task_loader = lambda _engagement_id, limit=100: [task]
    task_event_calls = []
    app.task_events_loader = lambda _task_id, limit=200: task_event_calls.append(
        _task_id
    ) or [event]

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app._refresh_campaign_discovery()
            action_id = next(
                key for key, item in app._campaign_discovery_actions_by_id.items()
                if item.get("kind") == "worker_feedback_candidate"
            )
            app._select_campaign_discovery_action(action_id)
            details = app.query_one("#campaign-discovery-details", Static).render().plain
            assert "backward: source.sbom_import" in details
            assert "missing inputs: source_ref" in details
            assert "forward: source.dependency_review" in details
            app._open_selected_campaign_discovery_action()
            assert app.pending_operation_request["source_feedback"] == {
                "source_task_id": task_id,
                "source_attempt": 3,
                "candidate_key": "source-follow-up",
            }
            app._open_selected_campaign_discovery_action()
            assert app.query_one("#planner-operation", Select).value == (
                "source.dependency_review"
            )
            assert app.query_one("#planner-entry-point", Select).value == (
                "source_repository"
            )
            assert app.pending_operation_plan is not None

            branch_id = next(
                key for key, item in app._campaign_discovery_actions_by_id.items()
                if item.get("kind") == "worker_feedback_branch"
            )
            app._select_campaign_discovery_action(branch_id)
            app._open_selected_campaign_discovery_action()
            assert app.query_one("#planner-operation", Select).value == (
                "source.sbom_import"
            )
            assert app.query_one("#planner-entry-point", Select).value == (
                "source_repository"
            )
            assert app.pending_operation_plan is not None
            assert task_event_calls == []

    asyncio.run(scenario())


def test_tui_worker_completion_refreshes_campaign_discovery(tmp_path) -> None:
    project = SimpleNamespace(
        project_id="worker-refresh-project",
        name="Worker refresh",
        status="active",
        description="",
    )
    engagement_id = "00000000-0000-0000-0000-000000000121"
    engagement = SimpleNamespace(
        engagement_id=engagement_id,
        project_id=project.project_id,
        name="Worker refresh campaign",
        status="active",
        objective="",
        assessment_profile="black_box",
        operating_mode="manual",
        scope_mode="unscoped",
        execution_impact_profile="passive",
    )
    context = _ContextService({"worker-refresh-project": project})
    context.project = project
    context.engagement = engagement
    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        worker_once_runner=lambda _engagement_id: asyncio.sleep(0, result=True),
    )
    calls = []
    app._refresh_tasks = lambda: calls.append("tasks")
    app._refresh_campaign_discovery = lambda: calls.append("discovery")

    async def scenario() -> None:
        async with app.run_test(size=(140, 50)):
            # App startup refreshes the Tasks view before the Worker action.
            # Isolate calls made by the Worker cycle itself.
            calls.clear()
            await app._run_worker_once()
            assert calls == ["tasks", "discovery"]

    asyncio.run(scenario())


def test_textual_task_retry_requires_explicit_acknowledgement_and_reason() -> None:
    async def scenario() -> None:
        from vre.core.tasks import TaskStatus

        engagement = SimpleNamespace(
            engagement_id="retry-engagement", name="Retry campaign", status="active"
        )
        project = SimpleNamespace(
            project_id="retry-project", name="Retry project", status="active",
            description="",
        )
        context = _ContextService(projects={"retry-project": project})
        context.engagements["retry-engagement"] = engagement
        context.project = project
        context.engagement = engagement
        task = SimpleNamespace(
            task_id="retry-task",
            engagement_id="retry-engagement",
            task_type="network_discovery",
            target="198.51.100.93",
            status=TaskStatus.FAILED,
            tool_id="nmap",
            action="active_scanning",
            attempt=1,
            created_by="operator",
            input={"profile": "quick_tcp"},
            worker_id=None,
            lease_expires_at=None,
            heartbeat_at=None,
            error="Worker lease expired; execution outcome is uncertain.",
            started_at="2026-12-24T00:00:00Z",
            finished_at="2026-12-24T00:01:00Z",
            updated_at="2026-12-24T00:01:00Z",
            result=None,
        )
        calls = []
        app = OperatorWorkspaceApp(context_service=context)
        app.task_loader = lambda _engagement_id, *, limit: [task]
        app.task_queue_overview_loader = lambda _engagement_id: {
            "counts": {"failed": 1}, "queue_depth": 0, "running": 0,
            "expired_leases": 0, "total_tasks": 1,
        }
        app.task_getter = lambda task_id: task if task_id == "retry-task" else None
        app.task_events_loader = lambda _task_id, *, limit: []
        app.task_artifacts_loader = lambda _task_id: []
        app.task_transition = lambda task_id, action, **kwargs: calls.append(
            (task_id, action, kwargs)
        )
        async with app.run_test(size=(140, 60)) as pilot:
            await pilot.click("#nav-tasks")
            await pilot.pause()
            app.query_one("#tasks-action", Select).value = "retry"
            app.query_one("#tasks-retry-reason", Input).value = (
                "Reviewed uncertain outcome and approved a deliberate retry."
            )
            app.selected_task_id = "retry-task"
            app._apply_task_action()
            await pilot.pause()
            assert calls == []
            notice = str(app.query_one("#workspace-notice", Static).render()).lower()
            assert "acknowledgement" in notice
            app.query_one("#tasks-retry-acknowledge").value = True
            app._apply_task_action()
            await pilot.pause()
            assert len(calls) == 1
            assert calls[0][1].value == "retry"
            assert calls[0][2]["retry_acknowledged"] is True
            assert "Reviewed uncertain outcome" in calls[0][2]["retry_reason"]

    asyncio.run(scenario())


def test_tui_generates_diagnostic_source_into_immutable_poc_editor(tmp_path) -> None:
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-generation-template", Select).value = "http_header"
            app.query_one("#poc-generation-header", Input).value = "X-Environment"
            app.query_one("#poc-generation-header-value", Input).value = "staging"
            app.query_one("#poc-name", Input).value = "Header diagnostic"
            app.query_one("#poc-purpose", Input).value = "Check the environment response header."
            app._generate_diagnostic_poc_from_form()
            assert app.query_one("#poc-origin", Select).value == "generated_diagnostic"
            assert app.query_one("#poc-language", Select).value == "python"
            assert "X-Environment" in app.query_one("#poc-source", TextArea).text
            contract = json.loads(app.query_one("#poc-validation-contract", TextArea).text)
            assert contract["generator"] == "aptt-diagnostic-http"
            assert contract["usage_guide"]["parameters"][1] == "Template: http_header."
            assert contract["template"] == "http_header"
            assert "one operator-invoked HTTP GET" in contract["execution_note"]
            captured = {}
            generated_record = SimpleNamespace(
                poc_id="00000000-0000-0000-0000-000000000099",
                current_revision=1,
            )
            app.poc_creator = lambda **kwargs: (
                captured.update(kwargs) or generated_record
            )
            app._refresh_pocs = lambda: None
            app._preview_poc_context = lambda: None
            app._create_poc_from_form()
            assert captured["source_reference"]["generator"] == "aptt-diagnostic-http"
            assert captured["source_reference"]["usage_guide"]["invocation"].startswith(
                "python generated_poc.py"
            )
            assert captured["source_reference"]["validation_contract"]["max_impact"] == "low_impact"

    asyncio.run(scenario())


def test_tui_reviews_public_poc_source_and_requires_both_acknowledgements(tmp_path) -> None:
    captured = {}
    reviewed = {
        "source_code": "def check():\\n    return True\\n",
        "source_sha256": "a" * 64,
        "source": {
            "canonical_url": "https://github.com/acme/demo/blob/main/check.py",
            "revision": "main",
            "language": "python",
        },
        "license": {"status": "identified", "spdx_id": "MIT"},
        "review": {
            "checks": [
                {"status": "passed", "check_id": "syntax", "summary": "Python parses."}
            ]
        },
    }

    def importer(**kwargs):
        captured.update(kwargs)
        return {
            "poc": {
                "poc_id": "00000000-0000-0000-0000-000000000098",
                "current_revision": 1,
            }
        }

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
        poc_public_source_inspector=lambda _url: reviewed,
        poc_public_source_importer=importer,
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-source-url", Input).value = (
                "https://github.com/acme/demo/blob/main/check.py"
            )
            app.query_one("#poc-name", Input).value = "Imported diagnostic"
            app.query_one("#poc-purpose", Input).value = "Review upstream source."
            app._inspect_public_poc_source_from_form()
            assert app.query_one("#poc-source", TextArea).text == reviewed["source_code"]
            assert "MIT" in str(app.query_one("#poc-source-review-details", Static).render())
            app.query_one("#poc-source-review-ack", Checkbox).value = True
            app.query_one("#poc-license-review-ack", Checkbox).value = True
            app._refresh_pocs = lambda: None
            app._preview_poc_context = lambda: None
            app._create_poc_from_form()
            assert captured["source_review_acknowledged"] is True
            assert captured["license_reviewed"] is True
            assert captured["expected_source_sha256"] == "a" * 64
            assert captured["expected_license_spdx_id"] == "MIT"
            assert captured["poc_type"] == "diagnostic"
            assert app.selected_poc_id == "00000000-0000-0000-0000-000000000098"

    asyncio.run(scenario())


def test_tui_searches_public_poc_repository_leads_without_importing_source(tmp_path) -> None:
    captured = {}
    search_result = {
        "candidates": [
            {
                "repository": "acme/security-poc",
                "license_spdx_id": "MIT",
                "description": "Unverified research lead",
                "repository_url": "https://github.com/acme/security-poc",
                "matched_queries": ['"CVE-2025-1234"'],
            }
        ],
        "source_downloaded": False,
        "source_executed": False,
    }

    def searcher(**kwargs):
        captured.update(kwargs)
        return search_result

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
        poc_public_source_searcher=searcher,
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-cves", Input).value = "CVE-2025-1234"
            app._search_public_poc_sources_from_form()
            assert captured["cve_ids"] == ["CVE-2025-1234"]
            assert captured["cwe_ids"] == []
            assert "acme/security-poc" in str(
                app.query_one("#poc-source-search-results", Static).render()
            )
            assert app.notice

    asyncio.run(scenario())


def test_tui_generates_cwe79_reflected_marker_diagnostic(tmp_path) -> None:
    captured = {}
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-generation-template", Select).value = "http_reflected_marker"
            app.query_one("#poc-generation-parameter", Input).value = "search"
            app.query_one("#poc-generation-reflection-marker", Input).value = (
                "APTT_REFLECT_<tag>_END"
            )
            app.query_one("#poc-cwes", Input).value = "CWE-79"
            app.query_one("#poc-name", Input).value = "CWE-79 reflection diagnostic"
            app.query_one("#poc-purpose", Input).value = "Check reflected input."
            app._generate_diagnostic_poc_from_form()
            source = app.query_one("#poc-source", TextArea).text
            assert "raw_reflection_observed" in source
            assert "html.escape" in source
            contract = json.loads(app.query_one("#poc-validation-contract", TextArea).text)
            assert contract["template"] == "http_reflected_marker"
            assert contract["validation_contract"]["weakness_context"]["cwe_ids"] == [
                "CWE-79"
            ]
            generated_record = SimpleNamespace(
                poc_id="00000000-0000-0000-0000-000000000097",
                current_revision=1,
            )
            app.poc_creator = lambda **kwargs: (
                captured.update(kwargs) or generated_record
            )
            app._refresh_pocs = lambda: None
            app._preview_poc_context = lambda: None
            app._create_poc_from_form()
            assert captured["cwe_ids"] == ["CWE-79"]
            assert captured["poc_type"] == "diagnostic"

    asyncio.run(scenario())


def test_tui_exposes_cwe_specific_http_diagnostic_templates(tmp_path) -> None:
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            cases = [
                ("http_security_headers", "CWE-693", "security_headers_missing"),
                ("http_cookie_flags", "CWE-614", "cookie_flags_missing"),
                ("http_cors_origin", "CWE-942", "permissive_origin_policy_observed"),
            ]
            for template, cwe_id, expected_signal in cases:
                app.query_one("#poc-generation-template", Select).value = template
                app.query_one("#poc-cwes", Input).value = cwe_id
                app.query_one("#poc-name", Input).value = f"{template} diagnostic"
                app.query_one("#poc-purpose", Input).value = "Review a bounded HTTP property."
                app._generate_diagnostic_poc_from_form()
                source = app.query_one("#poc-source", TextArea).text
                assert expected_signal in source
                contract = json.loads(
                    app.query_one("#poc-validation-contract", TextArea).text
                )
                assert contract["template"] == template
                assert contract["validation_contract"]["weakness_context"]["cwe_ids"] == [
                    cwe_id
                ]

    asyncio.run(scenario())


def test_tui_generates_diagnostics_from_selected_finding(tmp_path, monkeypatch) -> None:
    engagement = SimpleNamespace(engagement_id="engagement-1", status="active")
    context = _ContextService()
    context.engagement = engagement
    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
        finding_loader=lambda _engagement_id: [
            SimpleNamespace(
                finding_id="finding-1",
                finding=SimpleNamespace(title="Test Finding"),
            )
        ],
    )
    generated = {
        "template": "http_security_headers",
        "poc": {
            "poc_id": "poc-from-finding",
            "title": "HTTP finding — security headers",
            "purpose": "Review browser security headers.",
        },
        "revision": {"source_code": "generated diagnostic source"},
    }
    monkeypatch.setattr(
        "vre.poc_engine.generate_diagnostic_pocs_for_finding",
        lambda **kwargs: {
            "finding": {"finding_id": "finding-1"},
            "cve_context": {"ids": ["CVE-2025-1234"]},
            "cwe_context": {"ids": ["CWE-693"]},
            "generated": [generated],
            "skipped": [],
            "execution_performed": False,
            "network_requests_performed": 0,
        },
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app._refresh_pocs = lambda: None
            app._preview_poc_context = lambda: None
            app.query_one("#poc-finding", Input).value = "finding-1"
            app._generate_diagnostics_from_finding()
            assert app.selected_poc_id == "poc-from-finding"
            assert app.query_one("#poc-source", TextArea).text == (
                "generated diagnostic source"
            )
            assert app.query_one("#poc-cves", Input).value == "CVE-2025-1234"
            assert app.query_one("#poc-cwes", Input).value == "CWE-693"

    asyncio.run(scenario())


def test_tui_exploit_generation_displays_static_validation_and_editable_source(
    tmp_path, monkeypatch
) -> None:
    engagement = SimpleNamespace(
        engagement_id="engagement-1", status="active", name="Test engagement"
    )
    context = _ContextService()
    context.engagement = engagement
    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
        finding_loader=lambda _engagement_id: [
            SimpleNamespace(
                finding_id="finding-1",
                finding=SimpleNamespace(title="Test Finding"),
            )
        ],
    )
    generated = {
        "poc": {
            "poc_id": "poc-exploit",
            "title": "Authorization finding — exploit development scaffold",
            "purpose": "Check object authorization.",
        },
        "revision": {
            "revision_number": 1,
            "source_code": "def check():\\n    return None\\n",
        },
        "generation": {"template": "http_authorization_matrix"},
        "validation": {"status": "passed", "checks": []},
        "cve_context": {"ids": ["CVE-2025-1234"]},
        "cwe_context": {"ids": ["CWE-639"]},
        "operator_editable": True,
    }
    monkeypatch.setattr(
        "vre.poc_engine.generate_exploit_poc_scaffold_for_finding",
        lambda **_kwargs: generated,
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app._refresh_pocs = lambda: None
            app._preview_poc_context = lambda: None
            app.query_one("#poc-finding", Input).value = "finding-1"
            app._generate_exploit_scaffold_from_finding()
            assert app.selected_poc_id == "poc-exploit"
            assert app.query_one("#poc-type", Select).value == "exploit"
            assert "return None" in app.query_one("#poc-source", TextArea).text
            validation = str(app.query_one("#poc-validation-result", Static).render())
            assert "PASSED" in validation
            assert "Static validation" in validation
            assert "editable source" in app.notice

    asyncio.run(scenario())



def test_tui_assesses_source_applicability_without_claiming_confirmation(tmp_path) -> None:
    captured = {}

    def assessor(**kwargs):
        captured.update(kwargs)
        return {
            "status": "claims_match",
            "evidence_coverage_score": 100,
            "applicability_confirmed": False,
            "exploitability_confirmed": False,
            "source_executed": False,
        }

    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
        poc_source_applicability_assessor=assessor,
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-source-claims", TextArea).text = (
                '{"cve_ids":["CVE-2025-12345"]}'
            )
            app.query_one("#poc-target-evidence", TextArea).text = (
                '{"cve_ids":["CVE-2025-12345"]}'
            )
            app._assess_poc_source_applicability_from_form()
            assert captured["source_claims"] == {"cve_ids": ["CVE-2025-12345"]}
            assert captured["target_evidence"] == {"cve_ids": ["CVE-2025-12345"]}
            result = str(
                app.query_one("#poc-source-applicability-result", Static).render()
            )
            assert "claims_match" in result
            assert "applicability_confirmed" in result
            assert app.notice

    asyncio.run(scenario())

def test_tui_generates_cwe_and_cve_templates_into_editable_poc_workbench(
    tmp_path, monkeypatch
) -> None:
    from types import SimpleNamespace

    engagement = SimpleNamespace(
        engagement_id="engagement-1", status="active", name="Test engagement"
    )
    context = _ContextService()
    context.engagement = engagement
    app = OperatorWorkspaceApp(
        context_service=context,
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        poc_loader=lambda: [],
        finding_loader=lambda _engagement_id: [
            SimpleNamespace(
                finding_id="finding-1",
                finding=SimpleNamespace(title="Test Finding"),
            )
        ],
    )
    generated = {
        "generated_count": 2,
        "cve_context": {"ids": ["CVE-2025-12345"]},
        "cwe_context": {"ids": ["CWE-79"]},
        "generated": [{
            "template": "cwe_79",
            "cwe_ids": ["CWE-79"],
            "cve_ids": [],
            "poc": {
                "poc_id": "poc-cwe-79",
                "title": "Finding — cwe_79",
                "purpose": "Compare raw and encoded reflection.",
            },
            "revision": {
                "revision_number": 1,
                "source_code": "print('CWE-79 template')\\n",
            },
            "validation": {"status": "passed"},
        }, {
            "template": "cve_2025_12345",
            "cwe_ids": [],
            "cve_ids": ["CVE-2025-12345"],
            "poc": {"poc_id": "poc-cve", "title": "Finding — CVE", "purpose": "CVE check"},
            "revision": {"revision_number": 1, "source_code": "print('CVE template')\\n"},
            "validation": {"status": "passed"},
        }],
    }
    monkeypatch.setattr(
        "vre.poc_engine.generate_vulnerability_poc_templates_for_finding",
        lambda **_kwargs: generated,
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app._refresh_pocs = lambda: None
            app._preview_poc_context = lambda: None
            app.query_one("#poc-finding", Input).value = "finding-1"
            app._generate_vulnerability_templates_from_finding()
            assert app.selected_poc_id == "poc-cwe-79"
            assert app.query_one("#poc-type", Select).value == "diagnostic"
            assert "CWE-79 template" in app.query_one("#poc-source", TextArea).text
            contract = app.query_one("#poc-validation-contract", TextArea).text
            assert "cwe_79" in contract
            assert "cve_2025_12345" in contract
            assert "Generated 2 editable" in app.notice

    asyncio.run(scenario())




def test_tui_poc_template_finding_selection_accepts_number_and_selected_row(tmp_path):
    finding = SimpleNamespace(
        finding_id="finding-000000000000000000000001",
        finding=SimpleNamespace(title="Authorization issue"),
    )
    app = OperatorWorkspaceApp(
        context_service=_ContextService(),
        preferences_store=WorkspacePreferencesStore(tmp_path / "settings.json"),
        finding_loader=lambda _engagement_id: [finding],
    )

    async def scenario() -> None:
        async with app.run_test(size=(160, 60)):
            app.action_show_poc()
            app.query_one("#poc-finding", Input).value = "1"
            assert app._resolve_poc_finding_id("engagement-1") == finding.finding_id
            app.query_one("#poc-finding", Input).value = ""
            app.selected_finding_id = finding.finding_id
            assert app._resolve_poc_finding_id("engagement-1") == finding.finding_id

    import asyncio
    asyncio.run(scenario())
