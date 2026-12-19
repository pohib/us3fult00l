"""Regression tests for deployment-aware Worker handoff guides."""

from vre.application.worker_handoff import worker_handoff_guide_lines


def test_native_worker_handoff_guide_contains_stage_and_task_manager_commands():
    lines = worker_handoff_guide_lines(
        "external_reconnaissance",
        "engagement-123",
        "12345678-1234-5678-1234-567812345678",
        "nmap",
        "awaiting_operator",
        database_url="postgresql://aptt@127.0.0.1:5432/aptt",
        include_tui=True,
    )
    rendered = "\n".join(lines)
    assert "WORKER HANDOFF GUIDE // external_reconnaissance" in rendered
    assert "task start 12345678" in rendered
    assert "aptt worker --engagement-id engagement-123" in rendered
    assert "task artifacts 12345678" in rendered
    assert "TUI Task Manager" in rendered


def test_compose_worker_handoff_guide_uses_persistent_worker_service():
    lines = worker_handoff_guide_lines(
        "external_reconnaissance",
        "engagement-compose",
        "12345678-1234-5678-1234-567812345678",
        "nmap",
        "queued",
        database_url="postgresql+psycopg://aptt:secret@postgres:5432/aptt",
    )
    rendered = "\n".join(lines)
    assert "Docker Compose" in rendered
    assert "docker compose logs -f worker" in rendered
    assert "docker compose up -d worker" in rendered
    assert "docker compose run --rm worker aptt worker --once" in rendered
    assert "aptt worker --engagement-id" not in rendered


def test_approval_state_shows_approval_command_without_adding_a_policy():
    lines = worker_handoff_guide_lines(
        "vulnerability_research",
        "engagement-456",
        "abcdef12-1234-5678-1234-567812345678",
        "nuclei",
        "awaiting_approval",
        database_url="",
    )
    assert "Approve the Task: task approve abcdef12" in lines


def test_task_reference_shortens_uuid_but_keeps_human_readable_ids():
    from vre.application.worker_handoff import task_reference

    assert task_reference("12345678-1234-5678-1234-567812345678") == "12345678"
    assert task_reference("planner-task-1") == "planner-task-1"

def test_task_error_diagnostics_are_tool_aware_and_do_not_raise_global_timeouts():
    from vre.application.worker_handoff import diagnose_task_error

    timeout = diagnose_task_error("nmap", "ExecutionTimedOut: Process exceeded 60 seconds.")
    rendered = "\\n".join(timeout)
    assert "partial stdout/stderr" in rendered
    assert "narrow ports" in rendered
    assert "globally increase every timeout" in rendered

    privileges = diagnose_task_error("nmap", "Operation not permitted")
    assert any("packet privileges" in item for item in privileges)

    missing = diagnose_task_error("nuclei", "Executable 'nuclei' was not found on PATH.")
    assert any("aptt tools status" in item for item in missing)

    assert diagnose_task_error("nmap", None) == []



def test_task_error_diagnostics_parse_nmap_stderr_without_task_error_text():
    from vre.application.worker_handoff import diagnose_task_error

    recommendations = diagnose_task_error(
        "nmap",
        "Process exited with status 1.",
        stderr=(
            "WARNING: Host seems down. If it is really up, but blocking our "
            "ping probes, try -Pn"
        ),
    )
    rendered = "\n".join(recommendations)
    assert "verify routing" in rendered
    assert "discovery response filtering" in rendered

    dns = diagnose_task_error(
        "nmap",
        None,
        stderr="Failed to resolve target: Temporary failure in name resolution",
    )
    assert any("DNS resolution failed" in item for item in dns)
