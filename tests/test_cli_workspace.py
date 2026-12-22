"""Tests for the interactive terminal workspace."""

from __future__ import annotations

import pytest

from vre.cli.workspace import run_interactive_workspace


@pytest.fixture(autouse=True)
def isolate_workspace_context_file(tmp_path, monkeypatch):
    from vre.cli.context import WorkspaceContextStore

    monkeypatch.setattr(
        WorkspaceContextStore,
        "default_path",
        staticmethod(lambda: tmp_path / "workspace-context.json"),
    )


def test_workspace_runs_worker_once_with_guided_worker_configuration(monkeypatch) -> None:
    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    calls: list[str | None] = []
    configs = []

    class FakeWorker:
        def __init__(self, config) -> None:
            configs.append(config)

        async def run_once(self, *, engagement_id=None):
            calls.append(engagement_id)
            return True

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter(["15", "1", "workspace-worker", "90", "RUN ONCE", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert calls == [engagement.engagement_id]
    assert configs[0].worker_id == "workspace-worker"
    assert configs[0].lease_seconds == 90
    assert any("One-shot mode processes at most one eligible task" in line for line in output)
    assert any("Worker processed one task." in line for line in output)


def test_workspace_worker_run_requires_explicit_confirmation(monkeypatch) -> None:
    _workspace_with_active_engagement(scope_mode="unscoped")
    called: list[bool] = []

    class FakeWorker:
        def __init__(self, _config) -> None:
            called.append(True)

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter(["15", "1", "", "", "no", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert called == []
    assert any("Worker run cancelled." in line for line in output)


def test_workspace_rejects_invalid_worker_lease_before_confirmation(monkeypatch) -> None:
    _workspace_with_active_engagement(scope_mode="unscoped")
    called: list[bool] = []

    class FakeWorker:
        def __init__(self, _config) -> None:
            called.append(True)

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter(["15", "1", "", "4", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert called == []
    assert any("whole number from 5 to 3600" in line for line in output)


def test_workspace_switches_context_with_searchable_project_and_engagement_selectors() -> None:
    from vre.application.context import WorkspaceContextService
    from vre.storage import create_engagement, create_project

    _workspace_with_active_engagement(scope_mode="unscoped")
    project = create_project("Target project", "Project selected through search")
    engagement = create_engagement(project.project_id, "Target engagement")
    output: list[str] = []
    answers = iter(["16", "target project", "1", "target engagement", "1", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    restored = WorkspaceContextService().restore()
    assert restored.project is not None
    assert restored.project.project_id == project.project_id
    assert restored.engagement is not None
    assert restored.engagement.engagement_id == engagement.engagement_id
    assert any(
        "Active context updated: Target project / Target engagement" in line
        for line in output
    )


def test_workspace_context_switch_can_select_project_without_engagement() -> None:
    from vre.application.context import WorkspaceContextService
    from vre.storage import create_project

    _workspace_with_active_engagement(scope_mode="unscoped")
    project = create_project("Project-only context")
    answers = iter(["16", "Project-only", "1", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=lambda _line: None,
    )

    restored = WorkspaceContextService().restore()
    assert restored.project is not None
    assert restored.project.project_id == project.project_id
    assert restored.engagement is None


def test_workspace_context_switch_cancel_preserves_existing_context() -> None:
    from vre.application.context import WorkspaceContextService

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    answers = iter(["16", "no matching project", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=lambda _line: None,
    )

    restored = WorkspaceContextService().restore()
    assert restored.engagement is not None
    assert restored.engagement.engagement_id == engagement.engagement_id


def test_workspace_worker_can_run_once_across_all_active_engagements(monkeypatch) -> None:
    from vre.storage import create_engagement, create_project

    _workspace_with_active_engagement(scope_mode="unscoped")
    other_project = create_project("Other Worker project")
    create_engagement(other_project.project_id, "Other active engagement")
    calls: list[str | None] = []

    class FakeWorker:
        def __init__(self, _config) -> None:
            pass

        async def run_once(self, *, engagement_id=None):
            calls.append(engagement_id)
            return False

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter([
        "15", "2", "", "", "ALL ENGAGEMENTS", "RUN ONCE", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert calls == [None]
    assert any("Worker scope: all active Engagements" in line for line in output)


def test_workspace_worker_global_scope_available_without_active_context(monkeypatch) -> None:
    calls: list[str | None] = []

    class FakeWorker:
        def __init__(self, _config) -> None:
            pass

        async def run_once(self, *, engagement_id=None):
            calls.append(engagement_id)
            return False

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter([
        "15", "", "", "ALL ENGAGEMENTS", "RUN ONCE", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert calls == [None]
    assert any("No active Engagement is selected" in line for line in output)


def test_workspace_runs_and_gracefully_stops_continuous_worker_service(monkeypatch) -> None:
    from threading import Event

    started = Event()
    stopped = Event()
    configs = []

    class FakeWorker:
        def __init__(self, config) -> None:
            configs.append(config)

        async def run_forever(self, stop_event) -> None:
            started.set()
            await stop_event.wait()
            stopped.set()

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter([
        "17", "workspace-service", "2.5", "120", "4",
        "START WORKER", "STOP", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert started.is_set()
    assert stopped.is_set()
    assert configs[0].worker_id == "workspace-service"
    assert configs[0].poll_interval_seconds == 2.5
    assert configs[0].lease_seconds == 120
    assert configs[0].max_concurrency == 4
    assert any("Worker service stopped cleanly." in line for line in output)


def test_workspace_worker_service_requires_explicit_start_confirmation(monkeypatch) -> None:
    called: list[bool] = []

    class FakeWorker:
        def __init__(self, _config) -> None:
            called.append(True)

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter(["17", "", "", "", "", "no", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert called == []
    assert any("Worker service start cancelled." in line for line in output)


def test_workspace_worker_service_rejects_invalid_concurrency(monkeypatch) -> None:
    called: list[bool] = []

    class FakeWorker:
        def __init__(self, _config) -> None:
            called.append(True)

    monkeypatch.setattr("vre.worker.TaskWorker", FakeWorker)
    output: list[str] = []
    answers = iter(["17", "", "", "", "17", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert called == []
    assert any("Worker concurrency must be between 1 and 16" in line for line in output)


def test_workspace_starts_and_stops_loopback_api_server(monkeypatch) -> None:
    import time
    from threading import Event
    from types import SimpleNamespace

    import uvicorn

    from vre import config

    monkeypatch.setattr(
        config,
        "settings",
        SimpleNamespace(
            host="127.0.0.1", port=8000, log_level="info",
            api_token="", allow_non_loopback_api=False,
        ),
    )
    started = Event()
    stopped = Event()
    configs = []

    class FakeServer:
        def __init__(self, server_config) -> None:
            self.config = server_config
            self.started = False
            self.should_exit = False
            self.force_exit = False
            configs.append(server_config)

        def run(self) -> None:
            self.started = True
            started.set()
            while not self.should_exit:
                time.sleep(0.005)
            stopped.set()

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    output: list[str] = []
    answers = iter(["18", "", "8765", "debug", "START API", "STOP", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert started.is_set()
    assert stopped.is_set()
    assert configs[0].host == "127.0.0.1"
    assert configs[0].port == 8765
    assert configs[0].log_level == "debug"
    assert any("APTT API server stopped cleanly." in line for line in output)


def test_workspace_refuses_non_loopback_api_without_security_configuration(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre import config

    monkeypatch.setattr(
        config,
        "settings",
        SimpleNamespace(
            host="127.0.0.1", port=8000, log_level="info",
            api_token="", allow_non_loopback_api=False,
        ),
    )
    output: list[str] = []
    answers = iter(["18", "0.0.0.0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("Refusing non-loopback API binding" in line for line in output)


def test_workspace_rejects_invalid_api_port_before_starting_server(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre import config

    monkeypatch.setattr(
        config,
        "settings",
        SimpleNamespace(
            host="127.0.0.1", port=8000, log_level="info",
            api_token="", allow_non_loopback_api=False,
        ),
    )
    output: list[str] = []
    answers = iter(["18", "127.0.0.1", "70000", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("API port must be an integer" in line for line in output)


def test_workspace_api_server_requires_explicit_start_confirmation(monkeypatch) -> None:
    from types import SimpleNamespace

    import uvicorn

    from vre import config

    monkeypatch.setattr(
        config,
        "settings",
        SimpleNamespace(
            host="127.0.0.1", port=8000, log_level="info",
            api_token="", allow_non_loopback_api=False,
        ),
    )
    called: list[bool] = []

    class FakeServer:
        def __init__(self, _server_config) -> None:
            called.append(True)

    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    output: list[str] = []
    answers = iter(["18", "", "", "", "no", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert called == []
    assert any("API server start cancelled." in line for line in output)


def _workspace_task_with_artifact(engagement):
    from vre.core.scope import ScopeAction
    from vre.storage import create_task, save_task_artifact

    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="evidence_collection",
        target="192.0.2.25",
        action=ScopeAction.ACTIVE_SCANNING,
        tool_id="nmap",
        idempotency_key="workspace-artifact-download",
        created_by="tester",
    )
    artifact = save_task_artifact(
        task.task_id,
        name="evidence.txt",
        media_type="text/plain",
        content=b"verified evidence\n",
        actor="worker",
    )
    return task, artifact


def test_task_manager_downloads_artifact_after_hash_verification(tmp_path) -> None:
    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    task, artifact = _workspace_task_with_artifact(engagement)
    destination = tmp_path / "nested" / "evidence.txt"
    output: list[str] = []
    answers = iter(["6", "7", "1", "1", str(destination), "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert destination.read_bytes() == b"verified evidence\n"
    assert any(
        f"Artifact downloaded: {destination}" in line
        and artifact["sha256"] in line
        for line in output
    )
    assert artifact["task_id"] == task.task_id


def test_task_manager_preserves_existing_file_without_overwrite_confirmation(tmp_path) -> None:
    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    _workspace_task_with_artifact(engagement)
    destination = tmp_path / "existing.txt"
    destination.write_bytes(b"keep this file")
    output: list[str] = []
    answers = iter(["6", "7", "1", "1", str(destination), "no", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert destination.read_bytes() == b"keep this file"
    assert any("existing file was preserved" in line for line in output)


def test_task_manager_requires_explicit_overwrite_for_artifact_download(tmp_path) -> None:
    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    _workspace_task_with_artifact(engagement)
    destination = tmp_path / "existing.txt"
    destination.write_bytes(b"old evidence")
    output: list[str] = []
    answers = iter([
        "6", "7", "1", "1", str(destination), "OVERWRITE", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert destination.read_bytes() == b"verified evidence\n"
    assert any("Artifact downloaded:" in line for line in output)


def test_workspace_exits_cleanly() -> None:
    output: list[str] = []
    answers = iter(["0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )
    assert any("APTT — Operator Workspace" in line for line in output)
    assert output[-1] == "Workspace closed."


def test_workspace_guides_project_and_engagement_creation() -> None:
    from vre.storage import list_projects

    output: list[str] = []
    answers = iter([
        "1", "n", "CLI workspace project", "Project description from workspace", "0",
        "2", "n", "External assessment", "Assess the external web surface",
        "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1",
        "1", "", "", "", "", "",
        '{"hosts": ["192.0.2.0/24"], "domains": ["example.test"]}', "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )
    projects = list_projects()
    assert any(item.name == "CLI workspace project" for item in projects)
    created_project = next(item for item in projects if item.name == "CLI workspace project")
    assert created_project.description == "Project description from workspace"
    assert any("Created engagement: External assessment" in line for line in output)
    from vre.storage import list_engagements

    created_engagement = next(
        item for item in list_engagements(created_project.project_id)
        if item.name == "External assessment"
    )
    assert created_engagement.objective == "Assess the external web surface"
    assert created_engagement.scope == {
        "hosts": ["192.0.2.0/24"],
        "domains": ["example.test"],
    }
    assert any("Campaign lifecycle starting phase" in line for line in output)
    assert any("Stealth visibility profile" in line for line in output)
    assert any("Project: CLI workspace project" in line for line in output)


def test_bare_cli_opens_workspace_only_when_both_streams_are_tty(monkeypatch) -> None:
    from io import StringIO

    from vre import main

    class TTYStringIO(StringIO):
        def isatty(self) -> bool:
            return True

    called: list[bool] = []
    monkeypatch.setattr(
        "vre.cli.tui.run_textual_workspace",
        lambda: called.append(True),
    )
    monkeypatch.setattr(main.sys, "stdin", TTYStringIO())
    monkeypatch.setattr(main.sys, "stdout", TTYStringIO())
    monkeypatch.setattr("builtins.input", lambda _prompt: "1")

    main.run([])

    assert called == [True]


def test_bare_cli_non_tty_prints_help_without_starting_workspace(monkeypatch) -> None:
    from io import StringIO

    from vre import main

    class NonTTYStringIO(StringIO):
        def isatty(self) -> bool:
            return False

    called: list[bool] = []
    output = NonTTYStringIO()
    monkeypatch.setattr(
        "vre.cli.workspace.run_interactive_workspace",
        lambda: called.append(True),
    )
    monkeypatch.setattr(main.sys, "stdin", NonTTYStringIO())
    monkeypatch.setattr(main.sys, "stdout", output)

    main.run([])

    assert called == []
    assert "usage: aptt" in output.getvalue()


def test_explicit_help_remains_non_interactive(capsys) -> None:
    import pytest

    from vre.main import run

    with pytest.raises(SystemExit) as exc_info:
        run(["--help"])

    assert exc_info.value.code == 0
    assert "usage: aptt" in capsys.readouterr().out


def test_tool_catalog_prepares_scope_gated_nmap_task() -> None:
    from vre.core.tasks import TaskStatus
    from vre.storage import list_tasks

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "3", "nmap", "1", "e", "192.0.2.44", "1", "tester@example.test",
        "2", "CREATE", "", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = tasks[0]
    assert task.task_type == "network_discovery"
    assert task.tool_id == "nmap"
    assert task.target == "192.0.2.44"
    assert task.action == "active_scanning"
    assert task.input == {"profile": "quick_tcp"}
    assert task.status is TaskStatus.AWAITING_OPERATOR
    assert task.scope_decision_id is not None
    assert any("Task created:" in line for line in output)
    assert any(
        "Operator start is required in Task Manager" in line for line in output
    )


@pytest.mark.parametrize(
    ("tool_id", "target", "expected_target", "expected_action"),
    [
        ("subfinder", "Example.COM.", "example.com", "passive_collection"),
        (
            "httpx", "HTTPS://Example.COM:443/",
            "https://example.com/", "low_impact_discovery"
        ),
        ("dnsx", "Example.COM.", "example.com", "low_impact_discovery"),
    ],
)
def test_tool_catalog_prepares_scope_gated_domain_tasks(
    tool_id: str, target: str, expected_target: str, expected_action: str
) -> None:
    from vre.core.tasks import TaskStatus
    from vre.storage import list_tasks

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "3", tool_id, "1", "e", target, "tester@example.test",
        "1", "CREATE", "", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = tasks[0]
    assert task.tool_id == tool_id
    assert task.target == expected_target
    assert task.action == expected_action
    assert task.input == {}
    assert task.status is TaskStatus.AWAITING_OPERATOR
    assert task.scope_decision_id is not None
    assert any("Task created:" in line for line in output)
    assert any("Operator start is required in Task Manager" in line for line in output)


@pytest.mark.parametrize("target", ["bad..hostname"])
def test_tool_catalog_rejects_unsupported_nmap_targets(target: str) -> None:
    from vre.storage import list_tasks

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter(["3", "nmap", "1", "e", target, "1", "", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert list_tasks(engagement.engagement_id) == []
    assert any("Unsupported Nmap target or profile:" in line for line in output)


def test_tool_catalog_supports_search_and_capability_details(monkeypatch) -> None:
    from vre.cli.workspace import run_interactive_workspace

    output: list[str] = []
    answers = iter(["3", "nmap", "1", "", "", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("1 matching capabilities" in line for line in output)
    assert any("Nmap (nmap)" in line for line in output)
    assert any("Execution adapter: yes" in line for line in output)
    assert any("quick_tcp" in line for line in output)



def test_workspace_context_store_round_trips_and_clears(tmp_path) -> None:
    from vre.cli.context import WorkspaceContext, WorkspaceContextStore

    store = WorkspaceContextStore(tmp_path / "nested" / "context.json")
    selected = WorkspaceContext(
        project_id="project-123",
        engagement_id="engagement-456",
    )

    store.save(selected)

    assert store.load() == selected
    assert store.path.stat().st_mode & 0o777 in {0o600, 0o666}

    store.clear()

    assert store.load() == WorkspaceContext()


def test_workspace_context_rejects_engagement_without_project() -> None:
    import pytest

    from vre.cli.context import WorkspaceContext

    with pytest.raises(ValueError, match="requires an active Project"):
        WorkspaceContext(engagement_id="engagement-456")


def test_workspace_context_store_rejects_unknown_schema(tmp_path) -> None:
    import pytest

    from vre.cli.context import WorkspaceContextStore

    path = tmp_path / "context.json"
    path.write_text('{"schema_version": 99}', encoding="utf-8")

    with pytest.raises(ValueError, match="Unsupported"):
        WorkspaceContextStore(path).load()


def test_workspace_restores_saved_context_and_clear_removes_it(tmp_path, monkeypatch) -> None:
    from vre.cli.context import WorkspaceContext, WorkspaceContextStore
    from vre.storage import create_engagement, create_project

    store = WorkspaceContextStore()
    project = create_project("Persistent CLI context project")
    engagement = create_engagement(project.project_id, "Persistent CLI context engagement")
    store.save(WorkspaceContext(project.project_id, engagement.engagement_id))

    output: list[str] = []
    answers = iter(["0"])
    run_interactive_workspace(input_fn=lambda _prompt: next(answers), output_fn=output.append)

    assert any(
        f"Project: {project.name}  |  Engagement: {engagement.name}" in line
        for line in output
    )

    output.clear()
    answers = iter(["7", "0"])
    run_interactive_workspace(input_fn=lambda _prompt: next(answers), output_fn=output.append)
    assert store.load() == WorkspaceContext()



def test_context_cli_selects_and_shows_project_and_engagement(
    tmp_path, monkeypatch, capsys
) -> None:
    from types import SimpleNamespace

    from vre import main
    from vre.cli.context import WorkspaceContextStore

    project = SimpleNamespace(project_id="project-1", name="Demo Project")
    engagement = SimpleNamespace(
        engagement_id="engagement-1",
        project_id="project-1",
        name="Demo Engagement",
    )
    monkeypatch.setattr(
        WorkspaceContextStore,
        "default_path",
        staticmethod(lambda: tmp_path / "context.json"),
    )
    monkeypatch.setattr(
        main,
        "get_project",
        lambda project_id: project if project_id == "project-1" else None,
    )
    monkeypatch.setattr(
        main,
        "get_engagement",
        lambda engagement_id: engagement if engagement_id == "engagement-1" else None,
    )

    main.run(["context", "use", "--project-id", "project-1", "--engagement-id", "engagement-1"])
    assert "Demo Project" in capsys.readouterr().out

    main.run(["context", "show"])
    shown = capsys.readouterr().out
    assert "Project: Demo Project" in shown
    assert "Engagement: Demo Engagement" in shown


def test_context_cli_rejects_engagement_from_another_project(
    tmp_path, monkeypatch, capsys
) -> None:
    from types import SimpleNamespace

    import pytest

    from vre import main
    from vre.cli.context import WorkspaceContextStore

    project = SimpleNamespace(project_id="project-1", name="Demo Project")
    engagement = SimpleNamespace(
        engagement_id="engagement-2",
        project_id="project-2",
        name="Other Project Engagement",
    )
    monkeypatch.setattr(
        WorkspaceContextStore,
        "default_path",
        staticmethod(lambda: tmp_path / "context.json"),
    )
    monkeypatch.setattr(main, "get_project", lambda _project_id: project)
    monkeypatch.setattr(main, "get_engagement", lambda _engagement_id: engagement)

    with pytest.raises(SystemExit) as exc_info:
        main.run(["context", "use", "--project-id", "project-1", "--engagement-id", "engagement-2"])

    assert exc_info.value.code == 2
    assert "not found in the selected Project" in capsys.readouterr().err


def test_context_cli_clear_removes_selected_context(tmp_path, monkeypatch, capsys) -> None:
    from vre.cli.context import WorkspaceContext, WorkspaceContextStore
    from vre.main import run

    monkeypatch.setattr(
        WorkspaceContextStore,
        "default_path",
        staticmethod(lambda: tmp_path / "context.json"),
    )
    store = WorkspaceContextStore()
    store.save(WorkspaceContext(project_id="project-1"))

    run(["context", "clear"])

    assert store.load() == WorkspaceContext()
    assert "cleared" in capsys.readouterr().out



def test_application_context_service_selects_and_restores_context(tmp_path) -> None:
    from types import SimpleNamespace

    from vre.application.context import WorkspaceContextService
    from vre.application.context_store import WorkspaceContextStore

    project = SimpleNamespace(project_id="project-a", name="Project A")
    engagement = SimpleNamespace(
        engagement_id="engagement-a",
        project_id="project-a",
        name="Engagement A",
    )
    service = WorkspaceContextService(
        store=WorkspaceContextStore(tmp_path / "context.json"),
        get_project=lambda identifier: project if identifier == "project-a" else None,
        get_engagement=lambda identifier: (
            engagement if identifier == "engagement-a" else None
        ),
    )

    selected = service.select("project-a", "engagement-a")
    restored = service.restore()

    assert selected.project is project
    assert selected.engagement is engagement
    assert restored.context == selected.context
    assert restored.project is project
    assert restored.engagement is engagement


def test_application_context_service_repairs_stale_engagement(tmp_path) -> None:
    from types import SimpleNamespace

    from vre.application.context import WorkspaceContextService
    from vre.application.context_store import WorkspaceContext, WorkspaceContextStore

    project = SimpleNamespace(project_id="project-a", name="Project A")
    other_engagement = SimpleNamespace(
        engagement_id="engagement-b",
        project_id="project-b",
        name="Wrong Project",
    )
    store = WorkspaceContextStore(tmp_path / "context.json")
    store.save(WorkspaceContext("project-a", "engagement-b"))
    service = WorkspaceContextService(
        store=store,
        get_project=lambda _identifier: project,
        get_engagement=lambda _identifier: other_engagement,
    )

    restored = service.restore()

    assert restored.project is project
    assert restored.engagement is None
    assert restored.context == WorkspaceContext("project-a")
    assert restored.notice is not None
    assert store.load() == WorkspaceContext("project-a")


def test_application_context_service_rejects_missing_project(tmp_path) -> None:
    import pytest

    from vre.application.context import WorkspaceContextService
    from vre.application.context_store import WorkspaceContextStore

    service = WorkspaceContextService(
        store=WorkspaceContextStore(tmp_path / "context.json"),
        get_project=lambda _identifier: None,
        get_engagement=lambda _identifier: None,
    )

    with pytest.raises(ValueError, match="Project was not found"):
        service.select("missing-project")



def test_campaign_setup_offers_hybrid_assessment_profile(monkeypatch) -> None:
    from vre.cli.workspace import _choose_value

    messages: list[str] = []
    answers = iter(["4"])
    selected = _choose_value(
        "Assessment profile:",
        ("black_box", "gray_box", "white_box", "hybrid"),
        input_fn=lambda _prompt: next(answers),
        output_fn=messages.append,
    )

    assert selected == "hybrid"
    assert any("Hybrid" in message for message in messages)


def test_workspace_can_show_and_archive_a_project_with_confirmation() -> None:
    from vre.storage import create_project, get_project

    project = create_project("Workspace archive project")
    output: list[str] = []
    answers = iter(["1", "d", "1", "", "a", "1", "ARCHIVE", "0", "0"])

    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    archived = get_project(project.project_id)
    assert archived is not None
    assert archived.status == "archived"
    assert any("Description:" in line for line in output)
    assert any("Archived Project: Workspace archive project" in line for line in output)


def test_workspace_can_change_engagement_status_and_clear_active_engagement() -> None:
    from vre.application.context_store import WorkspaceContextStore
    from vre.storage import create_engagement, create_project, get_engagement

    project = create_project("Workspace status project")
    engagement = create_engagement(project.project_id, "Workspace status engagement")
    output: list[str] = []
    answers = iter(["2", "1", "s", "1", "2", "CLOSED", "0", "0"])

    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    updated = get_engagement(engagement.engagement_id)
    assert updated is not None
    assert updated.status == "closed"
    assert any("Engagement status set to closed." in line for line in output)
    assert WorkspaceContextStore().load().engagement_id is None


def test_workspace_edits_stealth_strategy_and_shows_version_history() -> None:
    from vre.storage import (
        create_engagement,
        create_project,
        get_engagement,
        list_engagement_stealth_strategy_events,
    )

    project = create_project("Workspace strategy project")
    engagement = create_engagement(project.project_id, "Workspace strategy engagement")
    output: list[str] = []
    answers = iter([
        "2", "1", "1", "2", "t", "1",
        "2", "2", "2", "2", "3", "1", "2",
        "2", "1", "syslog,edr", "validate alert coverage",
        "unexpected write,scope violation", "restore snapshot",
        "operator@example.test", "Approved detection validation exercise", "SAVE",
        "h", "1", "", "0", "0",
    ])

    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    updated = get_engagement(engagement.engagement_id)
    assert updated is not None
    assert updated.stealth_strategy_version == 2
    assert updated.stealth_strategy.profile == "low_observability"
    assert updated.stealth_strategy.execution_mode == "simulation"
    assert updated.stealth_strategy.request_rate_per_second == 3
    assert updated.stealth_strategy.scheduling_windows == ["1"]
    assert updated.stealth_strategy.defenders_informed is True
    assert updated.stealth_strategy.expected_telemetry == ["syslog", "edr"]
    assert updated.stealth_strategy.detection_objectives == ["validate alert coverage"]
    assert updated.stealth_strategy.stop_conditions == ["unexpected write", "scope violation"]
    assert updated.stealth_strategy.recovery_plan == "restore snapshot"
    events = list_engagement_stealth_strategy_events(engagement.engagement_id)
    assert len(events) == 2
    assert events[0].version == 1
    assert events[0].change_reason == "Initial campaign strategy"
    assert events[-1].version == 2
    assert events[-1].actor == "operator@example.test"
    assert events[-1].change_reason == "Approved detection validation exercise"
    assert any("Stealth Strategy updated to version 2." in line for line in output)
    assert any("Version 2" in line for line in output)


def test_workspace_follow_up_planner_shows_attack_graph_context():
    _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter(["20", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("20. Follow-up Planner" in line for line in output)
    assert any("FOLLOW-UP PLANNER — read-only Engagement assessment" in line for line in output)
    assert any("No persisted evidence gaps require follow-up." in line for line in output)
    assert any("No Finding-to-service associations are available." in line for line in output)
    assert any("do not create tasks" in line for line in output)



def test_follow_up_planner_persists_operator_selected_core_plan(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.core.models import Finding
    from vre.storage import add_asset_observation, list_core_operation_plans

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    add_asset_observation(
        engagement.engagement_id,
        "hostname",
        "example.test",
        source="manual",
        source_ref="test:planner-target",
    )
    finding = Finding(
        source="nuclei",
        title="Login endpoint weakness",
        severity="high",
        host="example.test",
        matched_at="https://example.test/login",
        cwe_ids=["CWE-89"],
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_attack_graph_projection",
        lambda _engagement_id: SimpleNamespace(
            nodes=[],
            edges=[],
            paths=[],
            finding_links=[],
            model_dump=lambda mode="json": {
                "nodes": [], "edges": [], "paths": [], "finding_links": [],
            },
            counts={},
        ),
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_findings",
        lambda _engagement_id: [
            SimpleNamespace(finding_id="finding-1", finding=finding)
        ],
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_recommendations",
        lambda _engagement_id: [],
    )
    monkeypatch.setattr(
        "vre.storage.get_engagement_cwe_hypotheses",
        lambda _engagement_id: [
            SimpleNamespace(
                model_dump=lambda mode="json": {
                    "cwe_id": "CWE-89",
                    "finding_id": "finding-1",
                    "status": "open",
                    "domain": "web_api",
                    "missing_evidence": ["reproduction"],
                    "contradictory_evidence_refs": [],
                }
            )
        ],
    )
    monkeypatch.setattr(
        "vre.storage.list_engagement_evidence_gaps",
        lambda _engagement_id: [],
    )

    output: list[str] = []
    answers = iter([
        "20", "1", "1", "https://example.test", "tester", "SAVE", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    saved = list_core_operation_plans(engagement.engagement_id)
    assert len(saved) == 1
    assert saved[0]["request"]["origin"] == "follow_up_planner"
    assert saved[0]["request"]["cwe_id"] == "CWE-89"
    assert saved[0]["operation_id"] == "web.endpoint_inventory"
    assert saved[0]["plan"]["selected_operation"] == "web.endpoint_inventory"
    source = saved[0]["plan"]["source_cwe"]
    assert source["cwe_id"] == "CWE-89"
    assert source["finding_ids"] == ["finding-1"]
    assert source["source_context"]["target_binding"] is False
    assert source["scope_recheck_required"] is True
    assert any("Immutable Core plan saved" in line for line in output)
    assert any("Inventory match: resolved" in line for line in output)
    assert any("does not create a Task" in line for line in output)


def _workspace_with_active_engagement(*, impact="active", scope_mode="scoped"):
    from vre.application.context import WorkspaceContext, WorkspaceContextService
    from vre.storage import create_engagement, create_project

    project = create_project("Interactive workflow project")
    engagement = create_engagement(
        project.project_id,
        "Interactive workflow engagement",
        scope_mode=scope_mode,
        execution_impact_profile=impact,
    )
    WorkspaceContextService().save(
        WorkspaceContext(
            project_id=project.project_id,
            engagement_id=engagement.engagement_id,
        )
    )
    return engagement


def test_workspace_creates_scope_policy_and_records_allowed_decision(monkeypatch) -> None:
    from vre.storage import get_scope_policy, list_scope_decisions

    engagement = _workspace_with_active_engagement()
    output: list[str] = []
    answers = iter([
        "4", "2", "1", "2", "192.0.2.0/24", "", "", "1", "1",
        "3", "1", "", "", "tester@example.test", "Approved assessment boundary", "SAVE",
        "4", "192.0.2.15", "3", "", "1", "1", "0", "tester@example.test",
        "5", "1", "", "100", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    policy = get_scope_policy(engagement.engagement_id)
    decisions = list_scope_decisions(engagement.engagement_id)
    assert policy is not None
    assert policy.version == 1
    assert policy.inclusions[0].value == "192.0.2.0/24"
    assert len(decisions) == 1
    assert decisions[0]["decision"].allowed is True
    assert decisions[0]["request"].port is None
    assert decisions[0]["request"].protocol is None
    assert decisions[0]["request"].third_party is None
    assert any("ALLOWED:" in line for line in output)


def test_scope_workspace_records_full_decision_context_and_task_filter() -> None:
    from vre.core.scope import ScopeAction
    from vre.core.tasks import TaskAction
    from vre.storage import (
        create_task,
        list_scope_decisions,
        transition_task_record,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="192.0.2.20",
        action=ScopeAction.ACTIVE_SCANNING,
        tool_id="nmap",
        idempotency_key="scope-context-task",
        created_by="tester",
    )
    transition_task_record(task.task_id, TaskAction.OPERATOR_START, actor="tester")
    output: list[str] = []
    answers = iter([
        "4", "4", "192.0.2.20", "1", "443", "2", "3", "1", "tester",
        "5", "2", "1", "100", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    all_decisions = list_scope_decisions(engagement.engagement_id)
    filtered = list_scope_decisions(
        engagement.engagement_id, task_id=task.task_id, limit=1
    )
    # Task creation records its own Scope preflight decision as well.
    assert len(all_decisions) == 2
    assert len(filtered) == 1
    record = filtered[0]
    assert record["task_id"] == task.task_id
    assert record["request"].port == 443
    assert record["request"].protocol == "tcp"
    assert record["request"].third_party is True
    assert any("task=" + task.task_id in line for line in output)


def test_scope_workspace_rejects_invalid_port_without_recording_decision() -> None:
    from vre.storage import list_scope_decisions

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter(["4", "4", "192.0.2.21", "1", "65536", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert list_scope_decisions(engagement.engagement_id) == []
    assert any("Port must be a whole number from 1 to 65535" in line for line in output)


def test_task_manager_filters_list_by_status() -> None:
    from vre.core.scope import ScopeAction
    from vre.core.tasks import TaskAction, TaskStatus
    from vre.storage import create_task, get_task, transition_task_record

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    awaiting = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="192.0.2.31",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="nmap",
        idempotency_key="task-filter-awaiting",
        created_by="tester",
    )
    queued = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="192.0.2.32",
        action=ScopeAction.PASSIVE_COLLECTION,
        tool_id="nmap",
        idempotency_key="task-filter-queued",
        created_by="tester",
    )
    transition_task_record(
        queued.task_id, TaskAction.OPERATOR_START, actor="tester"
    )
    queued_choice = list(TaskStatus).index(TaskStatus.QUEUED) + 2
    output: list[str] = []
    answers = iter(["6", "1", str(queued_choice), "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    rendered = "\n".join(output)
    assert awaiting.status is TaskStatus.AWAITING_OPERATOR
    assert get_task(queued.task_id).status is TaskStatus.QUEUED
    assert "192.0.2.32" in rendered
    assert "192.0.2.31" not in rendered
    assert any("Matching tasks: 1" in line for line in output)


def test_workspace_adds_and_lists_engagement_asset() -> None:
    from vre.storage import list_assets

    engagement = _workspace_with_active_engagement()
    output: list[str] = []
    answers = iter([
        "5", "2", "1", "192.0.2.10", "", "manual", "", "1",
        "{}", "", "tester@example.test", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assets = list_assets(engagement.engagement_id)
    assert len(assets) == 1
    assert assets[0]["asset"].canonical_value == "192.0.2.10"
    assert assets[0]["observation_count"] == 1
    assert any("Linked ip_address 192.0.2.10" in line for line in output)


def test_workspace_creates_and_inspects_evidence_backed_asset_relationships() -> None:
    from vre.storage import (
        add_asset_observation,
        list_asset_relationships,
    )

    engagement = _workspace_with_active_engagement()
    source_asset, _ = add_asset_observation(
        engagement.engagement_id, "ip_address", "192.0.2.10",
        source="nmap", source_ref="scan-01", created_by="tester",
    )
    target_asset, _ = add_asset_observation(
        engagement.engagement_id, "hostname", "app.example.test",
        source="dns", source_ref="dns-01", created_by="tester",
    )
    output: list[str] = []
    answers = iter([
        "5", "5", "2", "1", "4", "nmap", "scan-02", "1",
        "Observed service host mapping", "tester@example.test", "SAVE",
        "7", "6", "1", "0", "0",
    ])

    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    relationships = list_asset_relationships(engagement.engagement_id)
    assert len(relationships) == 1
    relationship = relationships[0]
    assert relationship.source_asset_id == source_asset.asset_id
    assert relationship.target_asset_id == target_asset.asset_id
    assert relationship.relationship_type == "hosts_service"
    assert relationship.source == "nmap"
    assert relationship.source_ref == "scan-02"
    assert relationship.confidence == "high"
    assert relationship.evidence == {"note": "Observed service host mapping"}
    assert relationship.created_by == "tester@example.test"
    assert any("192.0.2.10 --hosts_service--> app.example.test" in line for line in output)
    assert any("confidence=high" in line for line in output)


def test_workspace_rejects_self_relationship_before_persistence() -> None:
    from vre.storage import add_asset_observation, list_asset_relationships

    engagement = _workspace_with_active_engagement()
    asset, _ = add_asset_observation(
        engagement.engagement_id, "ip_address", "192.0.2.20",
        source="manual", created_by="tester",
    )
    add_asset_observation(
        engagement.engagement_id, "hostname", "same.example.test",
        source="manual", created_by="tester",
    )
    output: list[str] = []
    answers = iter(["5", "5", "1", "1", "0", "0"])

    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert list_asset_relationships(engagement.engagement_id) == []
    assert any("different assets" in line for line in output)


def test_workspace_creates_lists_and_starts_task_through_operator_workflow() -> None:
    from vre.core.tasks import TaskStatus
    from vre.storage import list_task_events, list_tasks

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "6", "2",
        "reconnaissance", "192.0.2.10", "1", "nmap",
        "tester@example.test", "1", "1", "{}", "",
        "CREATE",
        "4", "1", "1", "tester@example.test", "OPERATOR_START",
        "5", "1", "", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    assert tasks[0].status is TaskStatus.QUEUED
    assert tasks[0].action == "passive_collection"
    events = list_task_events(tasks[0].task_id)
    assert [event.event_type for event in events] == ["created", "operator_start"]
    assert any("Task status: queued" in line for line in output)
    assert any("operator_start" in line for line in output)


def test_scope_workspace_authors_multiple_rules_actions_ports_and_protocols() -> None:
    from vre.core.scope import ScopeAction
    from vre.storage import get_scope_policy

    engagement = _workspace_with_active_engagement(scope_mode="scoped")
    answers = iter([
        "4", "2", "1",
        "2", "198.51.100.0/24", "80,443", "tcp,https", "2",
        "3", "api.example.test", "", "", "1",
        "2", "2", "198.51.100.128/25", "", "", "1",
        "1", "2", "2", "1",
        "", "", "tester", "Multi-rule Scope policy", "SAVE", "0", "0",
    ])
    output: list[str] = []
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    policy = get_scope_policy(engagement.engagement_id)
    assert policy is not None
    assert policy.mode == "explicit"
    assert len(policy.inclusions) == 2
    assert policy.inclusions[0].value == "198.51.100.0/24"
    assert policy.inclusions[0].ports == (80, 443)
    assert policy.inclusions[0].protocols == ("https", "tcp")
    assert policy.inclusions[1].value == "api.example.test"
    assert len(policy.exclusions) == 1
    assert policy.exclusions[0].value == "198.51.100.128/25"
    assert policy.permitted_actions == (
        ScopeAction.PASSIVE_COLLECTION,
        ScopeAction.ACTIVE_SCANNING,
    )
    assert any("2 inclusions, 1 exclusions, 2 permitted actions" in line for line in output)


def test_scope_workspace_can_author_unrestricted_policy_with_reason() -> None:
    from vre.core.scope import ScopeAction
    from vre.storage import get_scope_policy

    engagement = _workspace_with_active_engagement(scope_mode="scoped")
    answers = iter([
        "4", "2", "2", "1", "1", "1",
        "", "", "tester", "Approved controlled assessment", "SAVE", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=lambda _line: None,
    )

    policy = get_scope_policy(engagement.engagement_id)
    assert policy is not None
    assert policy.mode == "unrestricted_targets"
    assert policy.unrestricted_reason == "Approved controlled assessment"
    assert policy.permitted_actions == (ScopeAction.PASSIVE_COLLECTION,)
    assert policy.inclusions == ()


def test_scope_workspace_rejects_invalid_port_without_persisting_policy() -> None:
    from vre.storage import get_scope_policy

    engagement = _workspace_with_active_engagement(scope_mode="scoped")
    output: list[str] = []
    answers = iter([
        "4", "2", "1", "2", "198.51.100.0/24", "70000", "", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert get_scope_policy(engagement.engagement_id) is None
    assert any("Scope ports must be between 1 and 65535" in line for line in output)


def test_workspace_task_creation_persists_scope_denial_without_bypassing_policy() -> None:
    from datetime import UTC, datetime, timedelta

    from vre.core.scope import ScopeAction, ScopePolicy, ScopeRule
    from vre.core.tasks import TaskStatus
    from vre.storage import list_tasks, save_scope_policy

    engagement = _workspace_with_active_engagement(scope_mode="scoped")
    now = datetime.now(UTC)
    save_scope_policy(
        ScopePolicy(
            engagement_id=engagement.engagement_id,
            version=1,
            inclusions=(ScopeRule(kind="cidr", value="198.51.100.0/24"),),
            permitted_actions=(ScopeAction.PASSIVE_COLLECTION,),
            valid_from=now - timedelta(minutes=1),
            valid_until=now + timedelta(hours=1),
        ),
        created_by="tester@example.test",
        change_reason="Test an explicit out-of-scope target denial",
    )
    output: list[str] = []
    answers = iter([
        "6", "2",
        "reconnaissance", "192.0.2.10", "1", "nmap",
        "tester@example.test", "1", "1", "{}", "",
        "CREATE", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    assert tasks[0].status is TaskStatus.AWAITING_OPERATOR
    assert any("Scope decision" in line or "advisory" in line.casefold() for line in output)




def test_workspace_reviews_updates_and_audits_engagement_findings() -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import get_engagement_findings, list_finding_events, save_report

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nmap",
                    title="Unexpected exposed service",
                    severity="high",
                    host="192.0.2.10",
                    port=8080,
                    description="A test service is reachable.",
                )
            ],
        )
    )
    output: list[str] = []
    answers = iter([
        "8", "3", "1", "2", "tester@example.test", "Verified manually", "UPDATE",
        "4", "1", "", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    records = get_engagement_findings(engagement.engagement_id)
    assert len(records) == 1
    assert records[0].status == "confirmed"
    events = list_finding_events(engagement.engagement_id, records[0].finding_id)
    assert len(events) == 2
    assert events[0].from_status is None
    assert events[0].to_status == "new"
    assert events[1].from_status == "new"
    assert events[1].to_status == "confirmed"
    assert events[1].actor == "tester@example.test"
    assert events[1].note == "Verified manually"
    assert any("Finding status updated to confirmed" in line for line in output)
    assert any("new → confirmed" in line for line in output)


def test_workspace_reviews_and_updates_engagement_recommendations() -> None:
    from vre.core.models import FollowUpRecommendation, ResearchReport
    from vre.storage import get_engagement_recommendations, save_report

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    recommendation = FollowUpRecommendation(
        recommendation_id="interactive-recommendation-01",
        reason="The service version is not known.",
        target="192.0.2.10:443/tcp",
        objective="Identify the exposed service version",
        tool="nmap",
        command="nmap -sV -p 443 192.0.2.10",
        expected_evidence="A verified service and version fingerprint",
        next_action="Import the scan result",
    )
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            services=[],
            recommendations=[recommendation],
        )
    )
    output: list[str] = []
    answers = iter([
        "9", "2", "1", "", "3", "1", "2", "UPDATE", "1", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    records = get_engagement_recommendations(engagement.engagement_id)
    assert len(records) == 1
    assert records[0].recommendation.status == "executed"
    assert any("Recommendation status updated to executed" in line for line in output)
    assert any("Identify the exposed service version" in line for line in output)

def test_workspace_browses_engagement_timeline_and_event_details() -> None:
    from vre.core.models import ResearchReport
    from vre.storage import get_engagement_timeline, save_report

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[],
        )
    )
    output: list[str] = []
    answers = iter(["10", "2", "1", "", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    events = get_engagement_timeline(engagement.engagement_id)
    assert len(events) == 1
    assert events[0].event_type == "report_saved"
    assert any("ENGAGEMENT TIMELINE" in line for line in output)
    assert any("Report saved (nmap)" in line for line in output)
    assert any("Event ID:" in line for line in output)
    assert any('"parser": "nmap"' in line for line in output)


def test_workspace_browses_operations_and_builds_a_guided_plan() -> None:
    from vre.storage import list_core_operation_plans

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "11", "1", "0",
        "11", "2", "1", "1", "192.0.2.10", "", '["network.services"]', "0",
        "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    plans = list_core_operation_plans(engagement.engagement_id)
    assert len(plans) == 1
    assert plans[0]["operation_id"] == "network.service_inventory"
    assert plans[0]["request"]["inputs"]["target"] == "192.0.2.10"
    assert any("Network service inventory" in line for line in output)
    assert any("Saved plan:" in line for line in output)
    assert any("Plan status:" in line for line in output)


def test_workspace_rejects_non_object_task_input_json() -> None:
    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "6", "2",
        "reconnaissance", "192.0.2.10", "1", "nmap",
        "tester@example.test", "2", "1", "[]",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    from vre.storage import list_tasks
    assert list_tasks(engagement.engagement_id) == []
    assert any("Task input must be a JSON object." in line for line in output)




def test_workspace_searches_knowledge_base_and_inspects_article_sources() -> None:
    output: list[str] = []
    answers = iter([
        "12", "2", "deterministic command generation", "", "", "1",
        "s", "", "0", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("KNOWLEDGE BASE" in line for line in output)
    assert any("COMMAND-GENERATION" in line or "command-generation" in line for line in output)
    assert any("Publisher: NIST" in line for line in output)
    assert any("https://csrc.nist.gov/pubs/sp/800/115/final" in line for line in output)


def test_workspace_browses_knowledge_base_categories_and_validates_corpus() -> None:
    output: list[str] = []
    answers = iter(["12", "1", "0", "4", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("articles)" in line for line in output)
    assert any("Knowledge Base validation passed" in line for line in output)



def test_workspace_guides_scanner_file_analysis_options(monkeypatch, tmp_path) -> None:
    captured = {}

    def fake_analyze(*args):
        captured["args"] = args
        print("Report summary")
        return 0

    monkeypatch.setattr("vre.main._analyze", fake_analyze)
    scan_file = tmp_path / "nmap.xml"
    scan_file.write_text("<nmaprun />", encoding="utf-8")
    output: list[str] = []
    answers = iter(["13", "1", str(scan_file), "1", "n", "y", "n", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    args = captured["args"]
    assert args[:8] == (
        str(scan_file), "auto", None, False, False, True, False, None
    )
    assert args[8] is None
    assert any("SCAN ANALYSIS" in line for line in output)
    assert any("Report summary" in line for line in output)
    assert any("Analysis completed." in line for line in output)


def test_workspace_pastes_scanner_output_and_selects_format(monkeypatch) -> None:
    captured = {}

    def fake_analyze(*args):
        captured["args"] = args
        return 0

    monkeypatch.setattr("vre.main._analyze", fake_analyze)
    output: list[str] = []
    answers = iter(["13", "2", "<nmaprun />", ".end", "3", "n", "n", "y", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    args = captured["args"]
    assert args[0] == "interactive paste"
    assert args[1] == "nmap"
    assert args[8] == "<nmaprun />\n"
    assert args[5] is False
    assert args[7] is None
    assert any("Analysis completed." in line for line in output)


def test_workspace_browses_report_history_details_and_comparisons() -> None:
    from vre.core.models import Finding, ResearchReport, VulnerabilityCandidate
    from vre.storage import save_report

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    earlier = save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            source_name="baseline.xml",
            services=[],
            vulnerabilities=[
                VulnerabilityCandidate(
                    cve_id="CVE-2026-12345",
                    description="A reproducible candidate vulnerability description.",
                    severity="high",
                )
            ],
            findings=[
                Finding(
                    source="nmap",
                    title="Baseline exposed service",
                    severity="medium",
                    host="192.0.2.10",
                    port=8080,
                    description="Baseline finding.",
                )
            ],
        )
    )
    later = save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            source_name="follow-up.xml",
            services=[],
            findings=[
                Finding(
                    source="nmap",
                    title="Baseline exposed service",
                    severity="medium",
                    host="192.0.2.10",
                    port=8080,
                    description="Baseline finding.",
                ),
                Finding(
                    source="nmap",
                    title="New exposed service",
                    severity="high",
                    host="192.0.2.10",
                    port=8443,
                    description="New finding.",
                ),
            ],
        )
    )
    output: list[str] = []
    answers = iter([
        "14", "1", "2", "n", "",
        "2", "2", "1", "n", "",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert earlier > 0
    assert later > earlier
    assert any("REPORT HISTORY" in line for line in output)
    assert any("baseline.xml" in line for line in output)
    assert any("Baseline exposed service" in line for line in output)
    assert any("CVE-2026-12345" in line for line in output)
    assert any(
        "A reproducible candidate vulnerability description." in line
        for line in output
    )
    assert any("COMPARISON:" in line for line in output)
    assert any("Findings: +1 added" in line for line in output)


def test_workspace_history_can_toggle_between_engagement_and_global_reports() -> None:
    from vre.core.models import ResearchReport
    from vre.storage import save_report

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    save_report(
        ResearchReport(
            parser="nmap",
            engagement_id=engagement.engagement_id,
            source_name="engagement-scan.xml",
            services=[],
        )
    )
    save_report(
        ResearchReport(
            parser="nmap",
            source_name="standalone-scan.xml",
            services=[],
        )
    )
    output: list[str] = []
    answers = iter(["14", "3", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    assert any("Filtered to active Engagement" in line for line in output)
    assert any("Showing reports across all Engagements" in line for line in output)
    assert any("Saved reports: 1" in line for line in output)
    assert any("Saved reports: 2" in line for line in output)


def test_assets_workspace_imports_docker_container_inventory_from_paste() -> None:
    import json

    from vre.storage import list_assets

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    container = {
        "Id": "a" * 64,
        "Name": "/workspace-api",
        "Image": "sha256:" + "b" * 64,
        "Config": {"Image": "example.test/api:1"},
        "State": {"Status": "running"},
    }
    raw = json.dumps([container], indent=2)
    output: list[str] = []
    answers = iter([
        "5", "8", "2", raw, ".end", "operator", "IMPORT", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assets = list_assets(engagement.engagement_id)
    assert any(item["asset"].asset_type == "container_instance" for item in assets)
    assert any("Original source SHA-256:" in line for line in output)
    assert any("Recorded" in line and "relationships" in line for line in output)


def test_assets_workspace_imports_kubernetes_inventory_with_explicit_cluster() -> None:
    import json

    from vre.storage import list_assets

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    payload = [{
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "uid": "11111111-1111-4111-8111-111111111111",
            "name": "worker-01",
        },
        "spec": {"providerID": "test://worker-01"},
    }]
    output: list[str] = []
    answers = iter([
        "5", "10", "cluster-prod", "Production cluster",
        "2", json.dumps(payload, indent=2), ".end", "operator", "IMPORT", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assets = list_assets(engagement.engagement_id)
    assert any(item["asset"].asset_type == "k8s_cluster" for item in assets)
    assert any("RBAC review:" in line for line in output)
    assert any("Original source SHA-256:" in line for line in output)


def test_assets_workspace_diffs_kubernetes_workload_templates_with_runtime_context() -> None:
    import json

    _workspace_with_active_engagement(scope_mode="unscoped")
    uid = "00000000-0000-0000-0000-000000000611"

    def snapshot(*, image: str, resource_version: str) -> str:
        return json.dumps([{
            "kind": "Deployment",
            "metadata": {
                "uid": uid,
                "name": "api",
                "namespace": "production",
                "resourceVersion": resource_version,
            },
            "spec": {
                "template": {
                    "spec": {
                        "serviceAccountName": "api-runtime",
                        "containers": [{"name": "api", "image": image}],
                    },
                },
            },
        }])

    previous_raw = snapshot(image="example/api:1", resource_version="10")
    current_raw = snapshot(image="example/api:2", resource_version="11")
    output: list[str] = []
    answers = iter([
        "5", "14", "cluster-prod",
        "2", previous_raw, ".end",
        "2", current_raw, ".end",
        "y", "2026-12-08T00:00:00Z", "2026-12-08T01:00:00Z",
        "n", "n", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("Workload template changes: 1" in line for line in output)
    assert any("modified: Deployment production/api" in line for line in output)
    assert any("Runtime correlations: 1" in line for line in output)
    assert any("No findings or Attack Graph edges are created" in line for line in output)


def test_assets_workspace_kubernetes_template_diff_rejects_naive_capture_times() -> None:
    import json

    _workspace_with_active_engagement(scope_mode="unscoped")
    uid = "00000000-0000-0000-0000-000000000612"
    raw = json.dumps([{
        "kind": "Deployment",
        "metadata": {
            "uid": uid, "name": "api", "namespace": "production",
        },
        "spec": {"template": {"spec": {"containers": []}}},
    }])
    output: list[str] = []
    answers = iter([
        "5", "14", "cluster-prod",
        "2", raw, ".end", "2", raw, ".end",
        "y", "2026-12-08T00:00:00", "2026-12-08T01:00:00Z",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("must include a timezone" in line for line in output)


def test_assets_workspace_creates_full_provenance_observation_for_extended_asset_type() -> None:
    from vre.storage import list_asset_observations, list_assets

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "5", "2", "10", "pkg:pypi/requests@2.32.0", "Requests library",
        "trivy", "scan-42", "2", '{"ecosystem":"pypi","version":"2.32.0"}',
        "2026-12-08T01:00:00Z", "tester", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    linked = list_assets(engagement.engagement_id)
    assert len(linked) == 1
    asset = linked[0]["asset"]
    assert asset.asset_type == "software_component"
    assert asset.canonical_value == "pkg:pypi/requests@2.32.0"
    observations = list_asset_observations(asset.asset_id, engagement.engagement_id)
    assert len(observations) == 1
    observation = observations[0]
    assert observation.source == "trivy"
    assert observation.source_ref == "scan-42"
    assert observation.confidence == "medium"
    assert observation.details == {"ecosystem": "pypi", "version": "2.32.0"}
    assert observation.observed_at.isoformat() == "2026-12-08T01:00:00+00:00"
    assert observation.created_by == "tester"
    assert any("software component" in line.lower() for line in output)


def test_assets_workspace_rejects_non_object_observation_details_without_persisting() -> None:
    from vre.storage import list_assets

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "5", "2", "10", "pkg:pypi/requests@2.32.0", "",
        "manual", "", "2", "[]", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert list_assets(engagement.engagement_id) == []
    assert any("details must be a JSON object" in line for line in output)


def test_assets_workspace_kubernetes_assessment_persists_and_browses_history() -> None:
    import json

    from vre.storage import (
        get_kubernetes_assessment_analysis,
        list_kubernetes_assessment_analyses,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    snapshot = [{
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "uid": "11111111-1111-4111-8111-111111111111",
            "name": "worker-01",
        },
        "spec": {"providerID": "test://worker-01"},
    }]
    audit_event = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": "assessment-event-1",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-08T00:30:00Z",
        "verb": "get",
        "user": {"username": "system:serviceaccount:default:observer"},
        "objectRef": {
            "apiGroup": "",
            "apiVersion": "v1",
            "resource": "pods",
            "namespace": "default",
            "name": "example",
        },
        "responseStatus": {"code": 200},
    }
    snapshot_raw = json.dumps(snapshot)
    audit_raw = json.dumps([audit_event])
    output: list[str] = []
    answers = iter([
        "5", "11", "cluster-prod",
        "2026-12-08T00:00:00Z", "2026-12-08T01:00:00Z",
        "2", snapshot_raw, ".end",
        "2", snapshot_raw, ".end",
        "2", audit_raw, ".end",
        "operator", "SAVE",
        "12", "cluster-prod",
        "13", "1",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    records = list_kubernetes_assessment_analyses(
        engagement.engagement_id, cluster_id="cluster-prod"
    )
    assert len(records) == 1
    assert any("Saved Kubernetes assessment:" in line for line in output)
    assert any("Verified analysis SHA-256:" in line for line in output)
    assert any("capture window:" in line for line in output)
    detail = get_kubernetes_assessment_analysis(
        engagement.engagement_id, str(records[0]["analysis_id"])
    )
    assert detail is not None
    assert detail["analysis"]["cluster_id"] == "cluster-prod"
    assert detail["analysis"]["findings_created"] is False
    assert detail["analysis"]["attack_graph_edges_created"] is False


def test_assets_workspace_cancelled_inventory_import_does_not_mutate_assets() -> None:
    import json

    from vre.storage import list_assets

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    raw = json.dumps([{
        "Id": "c" * 64,
        "Name": "/cancelled",
        "Image": "sha256:" + "d" * 64,
        "Config": {"Image": "example.test/cancelled:1"},
        "State": {"Status": "exited"},
    }])
    answers = iter(["5", "8", "2", raw, ".end", "operator", "NO", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=lambda _line: None,
    )

    assert list_assets(engagement.engagement_id) == []


def test_assets_workspace_kubernetes_assessment_rejects_naive_capture_time_before_input() -> None:
    from vre.storage import list_kubernetes_assessment_analyses

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "5", "11", "cluster-prod",
        "2026-12-08T00:00:00", "2026-12-08T01:00:00Z",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert list_kubernetes_assessment_analyses(engagement.engagement_id) == []
    assert any("must include a timezone" in line for line in output)


def test_assets_workspace_kubernetes_assessment_rejects_non_increasing_capture_window() -> None:
    from vre.storage import list_kubernetes_assessment_analyses

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "5", "11", "cluster-prod",
        "2026-12-08T01:00:00Z", "2026-12-08T01:00:00Z",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert list_kubernetes_assessment_analyses(engagement.engagement_id) == []
    assert any("must be later than previous" in line for line in output)


def test_assets_workspace_cancelled_kubernetes_assessment_does_not_persist() -> None:
    import json

    from vre.storage import list_kubernetes_assessment_analyses

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    snapshot = [{
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "uid": "22222222-2222-4222-8222-222222222222",
            "name": "worker-cancelled",
        },
        "spec": {"providerID": "test://worker-cancelled"},
    }]
    snapshot_raw = json.dumps(snapshot)
    audit_event = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": "assessment-cancel-event",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-08T00:30:00Z",
        "verb": "get",
        "user": {"username": "system:serviceaccount:default:observer"},
        "objectRef": {
            "apiGroup": "",
            "apiVersion": "v1",
            "resource": "pods",
            "namespace": "default",
            "name": "example",
        },
        "responseStatus": {"code": 200},
    }
    audit_raw = json.dumps([audit_event])
    output: list[str] = []
    answers = iter([
        "5", "11", "cluster-prod",
        "2026-12-08T00:00:00Z", "2026-12-08T01:00:00Z",
        "2", snapshot_raw, ".end",
        "2", snapshot_raw, ".end",
        "2", audit_raw, ".end",
        "operator", "NO",
        "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert list_kubernetes_assessment_analyses(engagement.engagement_id) == []
    assert any("assessment cancelled" in line for line in output)


def test_workspace_keeps_created_project_active_when_context_persistence_fails(
    monkeypatch,
) -> None:
    from vre.application.context import WorkspaceContextService
    from vre.storage import list_projects

    def fail_save(_self, _context) -> None:
        raise PermissionError("config directory is read-only")

    monkeypatch.setattr(WorkspaceContextService, "save", fail_save)
    output: list[str] = []
    answers = iter(["1", "n", "Project survives config failure", "", "0", "0"])

    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any(
        item.name == "Project survives config failure"
        for item in list_projects()
    )
    assert any("selection remains active for this session" in line for line in output)
    assert any("Created project: Project survives config failure" in line for line in output)


def test_tool_catalog_checks_local_adapter_availability(monkeypatch) -> None:
    from vre.tools.adapter import ToolAvailability
    from vre.tools.nmap import NmapAdapter

    calls: list[bool] = []

    async def detect(self):
        calls.append(True)
        return ToolAvailability(
            tool_id="nmap",
            available=True,
            executable_path="/usr/bin/nmap",
            version="7.99",
            version_supported=None,
            reason="Executable and version detected.",
        )

    monkeypatch.setattr(NmapAdapter, "detect", detect)
    output: list[str] = []
    answers = iter(["3", "nmap", "1", "c", "", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert calls == [True]
    assert any("Local tool status: AVAILABLE" in line for line in output)
    assert any("Version: 7.99" in line for line in output)
    assert any("Executable: /usr/bin/nmap" in line for line in output)
    assert any(
        "Compatibility: version requirement could not be verified." in line
        for line in output
    )

def test_assets_workspace_reports_dns_httpx_discrepancy_as_review_evidence() -> None:
    from datetime import UTC, datetime

    from vre.storage import add_asset_observation

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    observed_at = datetime(2026, 12, 13, 4, 0, tzinfo=UTC)
    add_asset_observation(
        engagement.engagement_id,
        "domain",
        "example.test",
        source="dnsx",
        source_ref="dnsx-evidence.jsonl",
        observed_at=observed_at,
        details={"record_types": {"A": ["192.0.2.10"], "AAAA": []}},
    )
    add_asset_observation(
        engagement.engagement_id,
        "url",
        "https://example.test/",
        source="httpx",
        source_ref="httpx-evidence.jsonl",
        observed_at=observed_at,
        details={"host_ip": "192.0.2.11", "status_code": 200},
    )
    output: list[str] = []
    answers = iter(["5", "15", "", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("DISCREPANCY" in line for line in output)
    assert any("CDN, geo-DNS, split-horizon" in line for line in output)
    assert any("dnsx-evidence.jsonl" in line for line in output)
    assert any("httpx-evidence.jsonl" in line for line in output)
    assert any("not a vulnerability" in line for line in output)

def test_finding_details_show_only_exact_network_service_asset_matches() -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import add_asset_observation, save_report

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "tcp://192.0.2.10:8443",
        source="nmap",
        source_ref="nmap-report.xml",
        details={"port": 8443, "protocol": "tcp", "state": "open"},
    )
    add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "tcp://192.0.2.10:443",
        source="nmap",
        source_ref="nmap-report.xml",
        details={"port": 443, "protocol": "tcp", "state": "open"},
    )
    save_report(
        ResearchReport(
            parser="nuclei_json",
            engagement_id=engagement.engagement_id,
            services=[],
            findings=[
                Finding(
                    source="nuclei",
                    title="Test finding on exact endpoint",
                    host="192.0.2.10",
                    port=8443,
                    matched_at="https://192.0.2.10:8443/",
                )
            ],
        )
    )
    output: list[str] = []
    answers = iter(["8", "2", "1", "", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("Exact network service asset matches:" in line for line in output)
    assert any("tcp://192.0.2.10:8443" in line for line in output)
    assert not any("tcp://192.0.2.10:443" in line for line in output)


def test_workspace_attack_graph_shows_evidence_context_without_claiming_edges():
    _workspace_with_active_engagement(scope_mode="unscoped")
    # Keep the inventory empty: the workspace must still render a useful,
    # explicit empty state for an engagement with no graph evidence.
    output: list[str] = []
    answers = iter(["19", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    assert any("Attack Graph — evidence-derived Engagement projection" in line for line in output)
    assert any("No Engagement assets." in line for line in output)
    assert any("No asset-to-asset relationships." in line for line in output)
    assert any("No persisted Finding-to-service links." in line for line in output)
    assert any("No operator-authored path claims." in line for line in output)
    assert any("do not prove reachability or exploitation" in line for line in output)




def test_task_manager_hands_off_ready_web_core_plan_through_scope(monkeypatch) -> None:
    from vre.core.operations import build_operation_plan
    from vre.storage import (
        get_task,
        list_scope_decisions,
        list_tasks,
        save_core_operation_plan,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    operation_plan = build_operation_plan(
        engagement=engagement.model_dump(mode="json"),
        operation_id="web.endpoint_inventory",
        entry_point="web_url",
        inputs={"base_url": "https://app.example.test"},
    )
    assert operation_plan["status"] == "ready_for_analysis"
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={
            "origin": "follow_up_planner",
            "planner_action_id": "cwe-follow-up-1",
            "cwe_id": "CWE-89",
            "finding_ids": [],
            "asset_key": "app.example.test",
            "operator_inputs": {"base_url": "https://app.example.test"},
        },
        plan=operation_plan,
        created_by="planner@example.test",
    )

    output: list[str] = []
    answers = iter([
        "6", "8", "1", "operator@example.test", "2", "1",
        "CREATE TASK", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = get_task(tasks[0].task_id)
    assert task is not None
    from vre.storage import create_task_from_core_operation_plan

    duplicate = create_task_from_core_operation_plan(
        engagement.engagement_id,
        saved["plan_id"],
        created_by="operator@example.test",
        third_party=False,
        approval_required=False,
    )
    assert duplicate.task_id == task.task_id
    assert len(list_scope_decisions(engagement.engagement_id)) == 1
    assert task.tool_id == "httpx"
    assert task.task_type == "web_endpoint_inventory"
    assert task.target == "https://app.example.test/"
    assert task.action == "low_impact_discovery"
    assert task.status.value == "awaiting_operator"
    assert task.scope_decision_id is not None
    assert task.input["aptt_core_operation"] == {
        "plan_id": saved["plan_id"],
        "plan_sha256": saved["plan_sha256"],
        "operation_id": "web.endpoint_inventory",
        "entry_point": "web_url",
    }
    decisions = list_scope_decisions(engagement.engagement_id)
    assert len(decisions) == 1
    assert decisions[0]["decision"].allowed is True
    assert any("Task created from Core plan:" in line for line in output)
    assert any(
        "Worker adapter: httpx · status: awaiting_operator" in line
        for line in output
    )
    assert any("not executed automatically" in line for line in output)


def test_task_manager_hands_off_ready_network_core_plan_to_nmap() -> None:
    from vre.core.operations import build_operation_plan
    from vre.storage import (
        create_task_from_core_operation_plan,
        get_task,
        list_scope_decisions,
        list_tasks,
        save_core_operation_plan,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    operation_plan = build_operation_plan(
        engagement=engagement.model_dump(mode="json"),
        operation_id="network.service_inventory",
        entry_point="network_target",
        inputs={"target": "192.0.2.10"},
    )
    assert operation_plan["status"] == "ready_for_analysis"
    assert operation_plan["execution_gate"]["action_category"] == "active_scanning"
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={"operator_inputs": {"target": "192.0.2.10"}},
        plan=operation_plan,
        created_by="planner@example.test",
    )

    output: list[str] = []
    answers = iter([
        "6", "8", "1", "operator@example.test", "2", "1",
        "CREATE TASK", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = get_task(tasks[0].task_id)
    assert task is not None
    assert task.tool_id == "nmap"
    assert task.task_type == "network_discovery"
    assert task.target == "192.0.2.10"
    assert task.action == "active_scanning"
    assert task.input["profile"] == "quick_tcp"
    assert task.status.value == "awaiting_operator"
    assert task.input["aptt_core_operation"] == {
        "plan_id": saved["plan_id"],
        "plan_sha256": saved["plan_sha256"],
        "operation_id": "network.service_inventory",
        "entry_point": "network_target",
    }
    duplicate = create_task_from_core_operation_plan(
        engagement.engagement_id,
        saved["plan_id"],
        created_by="operator@example.test",
        third_party=False,
        approval_required=False,
    )
    assert duplicate.task_id == task.task_id
    assert len(list_scope_decisions(engagement.engagement_id)) == 1
    assert any("Worker adapter: nmap · status: awaiting_operator" in line for line in output)
    assert any("not executed automatically" in line for line in output)


def test_task_manager_hands_off_ready_subdomain_core_plan_to_subfinder() -> None:
    from vre.core.operations import build_operation_plan
    from vre.storage import (
        create_task_from_core_operation_plan,
        get_task,
        list_scope_decisions,
        list_tasks,
        save_core_operation_plan,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    operation_plan = build_operation_plan(
        engagement=engagement.model_dump(mode="json"),
        operation_id="network.subdomain_enumeration",
        entry_point="domain",
        inputs={"domain": "example.test"},
    )
    assert operation_plan["status"] == "ready_for_analysis"
    assert operation_plan["execution_gate"]["action_category"] == "passive_collection"
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={"operator_inputs": {"domain": "example.test"}},
        plan=operation_plan,
        created_by="planner@example.test",
    )

    output: list[str] = []
    answers = iter([
        "6", "8", "1", "operator@example.test", "2", "1",
        "CREATE TASK", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = get_task(tasks[0].task_id)
    assert task is not None
    assert task.tool_id == "subfinder"
    assert task.task_type == "subdomain_enumeration"
    assert task.target == "example.test"
    assert task.action == "passive_collection"
    assert task.status.value == "awaiting_operator"
    assert task.input["aptt_core_operation"] == {
        "plan_id": saved["plan_id"],
        "plan_sha256": saved["plan_sha256"],
        "operation_id": "network.subdomain_enumeration",
        "entry_point": "domain",
    }
    duplicate = create_task_from_core_operation_plan(
        engagement.engagement_id,
        saved["plan_id"],
        created_by="operator@example.test",
        third_party=False,
        approval_required=False,
    )
    assert duplicate.task_id == task.task_id
    assert len(list_scope_decisions(engagement.engagement_id)) == 1
    assert any(
        "Worker adapter: subfinder · status: awaiting_operator" in line
        for line in output
    )
    assert any("not executed automatically" in line for line in output)


def test_core_plan_task_handoff_rejects_unimplemented_operations() -> None:
    from vre.core.operations import build_operation_plan
    from vre.storage import (
        create_task_from_core_operation_plan,
        save_core_operation_plan,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    operation_plan = build_operation_plan(
        engagement=engagement.model_dump(mode="json"),
        operation_id="source.sbom_import",
        entry_point="sbom",
        inputs={"source_ref": "artifact://sbom.json"},
    )
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={"operator_inputs": {"source_ref": "artifact://sbom.json"}},
        plan=operation_plan,
        created_by="planner@example.test",
    )

    with pytest.raises(ValueError, match="No executable Worker adapter"):
        create_task_from_core_operation_plan(
            engagement.engagement_id,
            saved["plan_id"],
            created_by="operator@example.test",
            third_party=False,
        )


def test_task_manager_hands_off_ready_web_core_plan_to_nuclei() -> None:
    from vre.core.operations import build_operation_plan
    from vre.storage import (
        create_task_from_core_operation_plan,
        get_task,
        list_scope_decisions,
        list_tasks,
        save_core_operation_plan,
    )

    engagement = _workspace_with_active_engagement(
        impact="active", scope_mode="unscoped"
    )
    operation_plan = build_operation_plan(
        engagement=engagement.model_dump(mode="json"),
        operation_id="web.vulnerability_scan",
        entry_point="web_url",
        inputs={"base_url": "https://App.Example.test/path"},
    )
    assert operation_plan["status"] == "ready_for_analysis"
    assert operation_plan["execution_gate"]["action_category"] == "active_scanning"
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={"operator_inputs": {"base_url": "https://App.Example.test/path"}},
        plan=operation_plan,
        created_by="planner@example.test",
    )

    output: list[str] = []
    answers = iter([
        "6", "8", "1", "operator@example.test", "2", "1",
        "CREATE TASK", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = get_task(tasks[0].task_id)
    assert task is not None
    assert task.tool_id == "nuclei"
    assert task.task_type == "web_vulnerability_scan"
    assert task.target == "https://app.example.test/path"
    assert task.action == "active_scanning"
    assert task.status.value == "awaiting_operator"
    assert task.input["aptt_core_operation"] == {
        "plan_id": saved["plan_id"],
        "plan_sha256": saved["plan_sha256"],
        "operation_id": "web.vulnerability_scan",
        "entry_point": "web_url",
    }
    duplicate = create_task_from_core_operation_plan(
        engagement.engagement_id,
        saved["plan_id"],
        created_by="operator@example.test",
        third_party=False,
        approval_required=False,
    )
    assert duplicate.task_id == task.task_id
    decisions = list_scope_decisions(engagement.engagement_id)
    assert len(decisions) == 1
    assert decisions[0]["decision"].allowed is True
    assert any(
        "Worker adapter: nuclei · status: awaiting_operator" in line for line in output
    )
    assert any("not executed automatically" in line for line in output)


def test_task_manager_hands_off_ready_dns_core_plan_to_dnsx() -> None:
    from vre.core.operations import build_operation_plan
    from vre.storage import (
        create_task_from_core_operation_plan,
        get_task,
        list_scope_decisions,
        list_tasks,
        save_core_operation_plan,
    )

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    operation_plan = build_operation_plan(
        engagement=engagement.model_dump(mode="json"),
        operation_id="network.dns_resolution",
        entry_point="domain",
        inputs={"domain": "Example.COM."},
    )
    assert operation_plan["status"] == "ready_for_analysis"
    assert operation_plan["execution_gate"]["action_category"] == "low_impact_discovery"
    saved = save_core_operation_plan(
        engagement.engagement_id,
        request={"operator_inputs": {"domain": "Example.COM."}},
        plan=operation_plan,
        created_by="planner@example.test",
    )

    output: list[str] = []
    answers = iter([
        "6", "8", "1", "operator@example.test", "2", "1",
        "CREATE TASK", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers), output_fn=output.append,
    )

    tasks = list_tasks(engagement.engagement_id)
    assert len(tasks) == 1
    task = get_task(tasks[0].task_id)
    assert task is not None
    assert task.tool_id == "dnsx"
    assert task.task_type == "dns_resolution"
    assert task.target == "example.com"
    assert task.action == "low_impact_discovery"
    assert task.status.value == "awaiting_operator"
    assert task.input["aptt_core_operation"] == {
        "plan_id": saved["plan_id"],
        "plan_sha256": saved["plan_sha256"],
        "operation_id": "network.dns_resolution",
        "entry_point": "domain",
    }
    duplicate = create_task_from_core_operation_plan(
        engagement.engagement_id,
        saved["plan_id"],
        created_by="operator@example.test",
        third_party=False,
        approval_required=False,
    )
    assert duplicate.task_id == task.task_id
    decisions = list_scope_decisions(engagement.engagement_id)
    assert len(decisions) == 1
    assert decisions[0]["decision"].allowed is True
    assert any("Worker adapter: dnsx · status: awaiting_operator" in line for line in output)
    assert any("not executed automatically" in line for line in output)


def test_workspace_discovers_from_entry_point_and_saves_advisory_core_plan() -> None:
    from vre.storage import list_core_operation_plans, list_tasks

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    output: list[str] = []
    answers = iter([
        "11", "8", "1", "1", "192.0.2.10", "0", "0",
    ])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    plans = list_core_operation_plans(engagement.engagement_id)
    assert len(plans) == 1
    assert plans[0]["operation_id"] == "network.service_inventory"
    assert plans[0]["request"]["origin"] == "assessment_discovery"
    assert plans[0]["request"]["entry_point_type"] == "ip_address"
    assert plans[0]["request"]["inputs"]["target"] == "192.0.2.10"
    assert list_tasks(engagement.engagement_id) == []
    assert any("Discovery candidates:" in line for line in output)
    assert any("Saved Discovery plan:" in line for line in output)
    assert any("no Task is created" in line for line in output)


def test_workspace_classifies_asset_observations_without_mutating_inventory() -> None:
    from vre.storage import add_asset_observation, list_asset_observations, list_assets

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    asset, observation = add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.44",
        source="nmap_xml",
        source_ref="report:classification-test",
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
    )
    output: list[str] = []
    answers = iter(["5", "16", "1", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    result_lines = "\n".join(output)
    assert "Classification: classified" in result_lines
    assert "platform: linux" in result_lines
    assert "technology: nginx" in result_lines
    assert "report:classification-test" in result_lines
    assert "read-only projection" in result_lines
    assert [item.observation_id for item in list_asset_observations(
        asset.asset_id, engagement.engagement_id
    )] == [observation.observation_id]
    assert list_assets(engagement.engagement_id)[0]["observation_count"] == 1


def test_workspace_attack_surface_map_shows_evidence_and_domain_workflows() -> None:
    from vre.storage import add_asset_observation, list_tasks

    engagement = _workspace_with_active_engagement(scope_mode="unscoped")
    add_asset_observation(
        engagement.engagement_id,
        "ip_address",
        "192.0.2.77",
        source="nmap_xml",
        source_ref="report:surface-map",
        confidence="high",
        details={"services": [{"service": "https", "port": 443, "protocol": "tcp"}]},
    )
    output: list[str] = []
    answers = iter(["5", "17", "", "0", "0"])
    run_interactive_workspace(
        input_fn=lambda _prompt: next(answers),
        output_fn=output.append,
    )

    rendered = "\n".join(output)
    assert "Attack Surface Map: 1 assets" in rendered
    assert "network: 1 assets" in rendered
    assert "Domain workflow candidates:" in rendered
    assert "Coverage: partial" in rendered
    assert "network: partial" in rendered
    assert "Core Planner" in rendered
    assert list_tasks(engagement.engagement_id) == []
