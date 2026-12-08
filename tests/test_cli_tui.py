from __future__ import annotations

import asyncio
from types import SimpleNamespace

from textual.widgets import DataTable, Input

from vre.cli.tui import OperatorWorkspaceApp


class _ContextService:
    def __init__(self) -> None:
        self.project = None

    def restore(self):
        return SimpleNamespace(project=self.project, engagement=None, notice=None)

    def select(self, project_id, engagement_id):
        del engagement_id
        self.project = SimpleNamespace(
            project_id=project_id, name="Pilot project", status="active", description=""
        )
        return SimpleNamespace(project=self.project, engagement=None)


def test_textual_workspace_navigation_and_project_creation() -> None:
    async def scenario() -> None:
        context = _ContextService()
        projects = []

        def create(name, description):
            project = SimpleNamespace(
                project_id="project-1", name=name, status="active", description=description
            )
            projects.append(project)
            return project

        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: projects,
            project_creator=create,
        )
        async with app.run_test() as pilot:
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

    asyncio.run(scenario())


def test_textual_project_form_requires_a_name() -> None:
    async def scenario() -> None:
        app = OperatorWorkspaceApp(
            context_service=_ContextService(),
            project_loader=lambda: [],
            project_creator=lambda _name, _description: None,
        )
        async with app.run_test() as pilot:
            await pilot.click("#nav-projects")
            await pilot.click("#project-new")
            await pilot.click("#project-save")
            await pilot.pause()
            assert app.notice == "Project name is required."
            assert app.query_one("#project-name", Input).has_focus

    asyncio.run(scenario())



def test_textual_project_row_selection_persists_active_context() -> None:
    async def scenario() -> None:
        context = _ContextService()
        project = SimpleNamespace(
            project_id="existing-project",
            name="Existing project",
            status="active",
            description="Imported workspace",
        )
        app = OperatorWorkspaceApp(
            context_service=context,
            project_loader=lambda: [project],
            project_creator=lambda _name, _description: None,
        )
        async with app.run_test() as pilot:
            await pilot.click("#nav-projects")
            table = app.query_one("#project-table", DataTable)
            table.focus()
            table.move_cursor(row=0, column=0)
            await pilot.press("enter")
            await pilot.pause()
            assert app.active_project is not None
            assert app.active_project.project_id == "existing-project"
            assert context.project.project_id == "existing-project"
            assert app.notice == "Selected project: Existing project"

    asyncio.run(scenario())
