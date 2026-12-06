from __future__ import annotations

import httpx
import pytest

from vre.gui.client import ApiClient, ApiClientError


def test_gui_api_client_sends_bearer_token_and_decodes_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/health"
        assert request.headers["Authorization"] == "Bearer gui-test-token"
        return httpx.Response(200, json={"status": "ok"})

    client = ApiClient(
        "http://127.0.0.1:8765/",
        "gui-test-token",
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.get("/health") == {"status": "ok"}
    finally:
        client.close()


def test_gui_api_client_reports_api_error_details() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": "Invalid bearer token"})

    client = ApiClient(
        "http://aptt.test",
        "bad-token",
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ApiClientError, match="Invalid bearer token"):
            client.get("/health")
    finally:
        client.close()


def test_gui_api_client_rejects_non_json_success_response() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    client = ApiClient(
        "http://aptt.test",
        "token",
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ApiClientError, match="non-JSON"):
            client.get("/health")
    finally:
        client.close()



def test_gui_recommendation_rows_expose_engagement_lifecycle_fields() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    rows = MainWindow._extract_rows(
        "recommendations",
        {
            "recommendations": [
                {
                    "recommendation_id": "rec-1",
                    "status": "completed",
                    "occurrence_count": 3,
                    "recommendation": {
                        "objective": "Identify service version",
                        "priority": "high",
                    },
                }
            ]
        },
    )

    assert rows == [
        {
            "objective": "Identify service version",
            "priority": "high",
            "recommendation_id": "rec-1",
            "status": "completed",
            "occurrence_count": 3,
        }
    ]
    assert ("Recommendation ID", "recommendation_id") in MainWindow._columns(
        "recommendations", rows
    )



def test_gui_project_and_engagement_tables_expose_lifecycle_identifiers() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    project_columns = MainWindow._columns(
        "projects", [{"name": "Demo", "status": "active", "project_id": "project-1"}]
    )
    engagement_columns = MainWindow._columns(
        "engagements",
        [
            {
                "name": "Assessment",
                "status": "active",
                "operating_mode": "manual",
                "scope_mode": "scoped",
                "engagement_id": "engagement-1",
            }
        ],
    )

    assert ("Project ID", "project_id") in project_columns
    assert ("Engagement ID", "engagement_id") in engagement_columns


def test_gui_engagement_setup_payload_preserves_independent_modes() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    payload = MainWindow._engagement_payload(
        name="  Perimeter review  ",
        objective="  Validate exposed services  ",
        assessment_profile="gray_box",
        operating_mode="assisted",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )

    assert payload == {
        "name": "Perimeter review",
        "objective": "Validate exposed services",
        "assessment_profile": "gray_box",
        "operating_mode": "assisted",
        "scope_mode": "unscoped",
        "execution_impact_profile": "active",
    }


def test_gui_scope_history_rows_expose_policy_version_and_constraints() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    rows = MainWindow._extract_rows(
        "scope",
        {
            "history": [
                {
                    "created_by": "operator",
                    "change_reason": "Initial perimeter definition",
                    "created_at": "2026-12-04T10:00:00Z",
                    "policy": {
                        "version": 2,
                        "mode": "explicit",
                        "inclusions": [{"kind": "cidr", "value": "192.168.1.0/24"}],
                        "exclusions": [],
                        "permitted_actions": ["low_impact_discovery"],
                    },
                }
            ]
        },
    )

    assert rows[0]["version"] == 2
    assert rows[0]["created_by"] == "operator"
    assert rows[0]["inclusions"] == [
        {"kind": "cidr", "value": "192.168.1.0/24"}
    ]
    assert ("Version", "version") in MainWindow._columns("scope", rows)


def test_gui_scope_rule_parser_requires_explicit_supported_rule_kind() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    assert MainWindow._parse_scope_rules(
        "# approved targets\nip:192.168.1.10\ncidr:10.20.0.0/16"
    ) == [
        {"kind": "ip", "value": "192.168.1.10"},
        {"kind": "cidr", "value": "10.20.0.0/16"},
    ]
    with pytest.raises(ValueError, match="kind:value"):
        MainWindow._parse_scope_rules("192.168.1.10")


def test_gui_scope_decision_rows_expose_execution_boundary_evidence() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    rows = MainWindow._extract_rows(
        "scope_decisions",
        {
            "decisions": [
                {
                    "created_at": "2026-12-04T10:00:00Z",
                    "created_by": "operator",
                    "task_id": "task-1",
                    "request": {
                        "target": "192.168.1.10",
                        "action": "active_scanning",
                    },
                    "decision": {
                        "decision_id": "decision-1",
                        "allowed": False,
                        "policy_version": 2,
                        "scope_mode": "scoped",
                        "reason": "Target excluded by policy",
                        "action": "active_scanning",
                    },
                }
            ]
        },
    )

    assert rows[0]["target"] == "192.168.1.10"
    assert rows[0]["allowed"] is False
    assert rows[0]["reason"] == "Target excluded by policy"
    assert ("Decision ID", "decision_id") in MainWindow._columns(
        "scope_decisions", rows
    )


def test_gui_workspace_constructs_all_initial_navigation_pages(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")

    expected_pages = {
        "dashboard",
        "projects",
        "engagements",
        "scope",
        "scope_decisions",
        "evidence",
        "assets",
        "findings",
        "recommendations",
        "core_planner",
        "tasks",
        "reports",
        "timeline",
        "tools",
    }
    assert expected_pages.issubset(window._pages)
    assert expected_pages - {"dashboard", "core_planner"} <= set(window._tables)
    assert "core_planner" not in window._tables
    for _label, page_id in MainWindow._NAVIGATION:
        button = getattr(window, f"_nav_{page_id}")
        assert not button.icon().isNull()

    window.navigate("scope_decisions")
    assert window.current_page == "scope_decisions"
    window.close()
    assert application is not None



def test_gui_core_planner_loads_registry_and_accepts_arbitrary_operation(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    requests = []
    monkeypatch.setattr(
        MainWindow, "_request",
        lambda *args, **kwargs: requests.append((args, kwargs)),
    )
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window._core_operations_received({
        "operations": [{
            "operation_id": "kubernetes.rbac_path_review",
            "title": "Kubernetes RBAC and audit-path review",
            "domain": "kubernetes",
            "phase": "internal_reconnaissance",
            "entry_points": ["kubernetes_cluster", "kubernetes_inventory"],
            "prerequisites": [{
                "kind": "evidence",
                "key": "kubernetes.audit_events",
                "description": "Audit events for the assessment window.",
            }],
        }]
    })
    window.engagement_id = "00000000-0000-0000-0000-000000000001"
    window.navigate("core_planner")

    assert window.core_operation_combo.currentData()["operation_id"] == (
        "kubernetes.rbac_path_review"
    )
    assert window.core_entry_point_input.text() == "kubernetes_cluster"
    assert "kubernetes.audit_events" in window.core_operation_help.text()
    assert window.core_plan_button.text() == "Evaluate selected operation"
    assert window.core_evidence_sources_json is not None
    window.core_evidence_sources_json.setPlainText(
        '[{"source_type":"kubernetes_assessment_analysis","source_id":"analysis-gui"}]'
    )
    window._evaluate_core_operation()
    assert requests[-1][1]["payload"]["evidence_sources"][0]["source_id"] == (
        "analysis-gui"
    )
    window.close()
    assert application is not None

def test_gui_evidence_rows_expose_download_provenance_fields() -> None:
    pytest.importorskip("PySide6")
    from vre.gui.window import MainWindow

    rows = MainWindow._extract_rows(
        "evidence",
        {
            "artifacts": [
                {
                    "task_id": "task-1",
                    "artifact_id": "artifact-1",
                    "name": "nmap-output.xml",
                    "media_type": "application/xml",
                    "size_bytes": 128,
                    "sha256": "a" * 64,
                    "created_at": "2026-12-04T10:00:00Z",
                    "created_by": "worker-1",
                }
            ]
        },
    )

    assert rows[0]["artifact_id"] == "artifact-1"
    assert rows[0]["sha256"] == "a" * 64
    assert ("Task ID", "task_id") in MainWindow._columns("evidence", rows)
    assert ("SHA-256", "sha256") in MainWindow._columns("evidence", rows)


def test_gui_api_client_downloads_artifact_bytes_and_hash(tmp_path) -> None:
    import hashlib

    content = b'{"evidence": true}'
    digest = hashlib.sha256(content).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/tasks/task-1/artifacts/artifact-1"
        return httpx.Response(
            200,
            content=content,
            headers={
                "Content-Type": "application/json",
                "X-Content-SHA256": digest,
            },
        )

    client = ApiClient(
        "http://aptt.test",
        "gui-token",
        transport=httpx.MockTransport(handler),
    )
    destination = tmp_path / "evidence.json"
    try:
        result = client.download_to_file(
            "/v1/tasks/task-1/artifacts/artifact-1", str(destination)
        )
    finally:
        client.close()

    assert destination.read_bytes() == content
    assert result == {
        "path": str(destination),
        "size_bytes": len(content),
        "sha256": digest,
    }


def test_gui_api_client_rejects_artifact_hash_mismatch(tmp_path) -> None:
    from vre.gui.client import ApiClientError

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b"tampered",
            headers={"X-Content-SHA256": "0" * 64},
        )

    client = ApiClient(
        "http://aptt.test",
        "gui-token",
        transport=httpx.MockTransport(handler),
    )
    destination = tmp_path / "must-not-exist.bin"
    try:
        with pytest.raises(ApiClientError, match="SHA-256"):
            client.download_to_file(
                "/v1/tasks/task-1/artifacts/artifact-1", str(destination)
            )
    finally:
        client.close()

    assert not destination.exists()


@pytest.mark.parametrize(
    ("width", "height"),
    [(1440, 900), (1024, 768), (800, 600)],
)
def test_gui_main_window_controls_stay_inside_viewport(
    monkeypatch, width: int, height: int
) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QWidget

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    screen = window.screen()
    if screen is not None:
        available = screen.availableGeometry()
        assert window.width() <= available.width()
        assert window.height() <= available.height()
    window.show()
    window.resize(width, height)
    application.processEvents()

    root = window.centralWidget()
    assert root is not None
    root_rect = root.rect()
    sidebar = root.findChild(QWidget, "sidebar")
    assert sidebar is not None
    assert sidebar.geometry().left() >= root_rect.left()
    assert sidebar.geometry().right() <= root_rect.right()
    assert sidebar.geometry().bottom() <= root_rect.bottom()

    assert window.navigation_scroll.geometry().right() <= sidebar.width()
    assert window.navigation_scroll.geometry().bottom() <= sidebar.height()
    for control in (
        window.project_combo,
        window.engagement_combo,
        window.connection_label,
        window.refresh_button,
        window.page_title,
        window.page_subtitle,
    ):
        assert control.geometry().left() >= 0
        assert control.geometry().right() <= control.parentWidget().width()

    selector_controls = (
        window.project_combo,
        window.engagement_combo,
        window.connection_label,
        window.refresh_button,
    )
    for index, first in enumerate(selector_controls):
        for second in selector_controls[index + 1 :]:
            assert not first.geometry().intersects(second.geometry())
    if height <= 600:
        assert window.navigation_scroll.verticalScrollBar().maximum() > 0

    window.navigate("evidence")
    window._render(
        "evidence",
        [
            {
                "task_id": "task-" + "1" * 36,
                "artifact_id": "artifact-" + "2" * 36,
                "name": "very-long-evidence-filename-" + "x" * 100 + ".json",
                "media_type": "application/json",
                "size_bytes": 4096,
                "sha256": "a" * 64,
                "created_at": "2026-12-04T10:00:00Z",
                "created_by": "desktop-layout-regression-test",
            }
        ],
    )
    application.processEvents()
    table = window._tables["evidence"]
    assert table.horizontalScrollBar().maximum() > 0
    assert table.width() > 0
    assert table.height() > 0
    assert table.geometry().right() <= window._pages["evidence"].width()
    assert table.geometry().bottom() <= window._pages["evidence"].height()

    window.close()
    application.processEvents()


def test_gui_scope_policy_dialog_scrolls_instead_of_clipping_fields(
    monkeypatch,
) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QDialog, QDialogButtonBox, QScrollArea

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    captured: dict[str, QDialog] = {}

    def reject_and_capture(dialog: QDialog) -> QDialog.DialogCode:
        captured["dialog"] = dialog
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(QDialog, "exec", reject_and_capture)
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.engagement_id = "engagement-layout-test"
    window._engagement_scope_modes[window.engagement_id] = "scoped"
    window._create_scope_policy_dialog()

    dialog = captured["dialog"]
    screen = dialog.screen()
    if screen is not None:
        available = screen.availableGeometry()
        assert dialog.width() <= available.width()
        assert dialog.height() <= available.height()
    dialog.resize(560, 440)
    dialog.show()
    application.processEvents()

    scroll = dialog.findChild(QScrollArea)
    buttons = dialog.findChild(QDialogButtonBox)
    assert scroll is not None
    assert buttons is not None
    assert scroll.geometry().top() >= 0
    assert scroll.geometry().bottom() < buttons.geometry().top()
    assert buttons.geometry().bottom() <= dialog.height()
    assert scroll.widget() is not None
    if scroll.widget().sizeHint().height() > scroll.viewport().height():
        assert scroll.verticalScrollBar().maximum() > 0
    else:
        assert scroll.verticalScrollBar().maximum() == 0
    assert scroll.verticalScrollBar().maximum() > 0

    dialog.close()
    window.close()
    application.processEvents()



def test_gui_engagement_setup_dialog_keeps_all_controls_reachable(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import (
        QApplication,
        QComboBox,
        QDialog,
        QDialogButtonBox,
        QLineEdit,
        QScrollArea,
        QTextEdit,
    )

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    captured: dict[str, QDialog] = {}

    def reject_and_capture(dialog: QDialog) -> QDialog.DialogCode:
        captured["dialog"] = dialog
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(QDialog, "exec", reject_and_capture)
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.project_id = "project-layout-test"
    window._create_engagement_dialog()

    dialog = captured["dialog"]
    dialog.resize(560, 440)
    dialog.show()
    application.processEvents()

    scroll = dialog.findChild(QScrollArea)
    buttons = dialog.findChild(QDialogButtonBox)
    name = dialog.findChild(QLineEdit, "engagementName")
    objective = dialog.findChild(QTextEdit, "engagementObjective")
    profile = dialog.findChild(QComboBox, "engagementProfile")
    operating_mode = dialog.findChild(QComboBox, "engagementOperatingMode")
    scope_mode = dialog.findChild(QComboBox, "engagementScopeMode")
    impact = dialog.findChild(QComboBox, "engagementImpactProfile")

    assert scroll is not None and buttons is not None
    assert name is not None and objective is not None
    assert profile is not None and operating_mode is not None
    assert scope_mode is not None and impact is not None
    assert scroll.widget() is not None
    content_height = scroll.widget().sizeHint().height()
    if content_height > scroll.viewport().height():
        assert scroll.verticalScrollBar().maximum() > 0
    else:
        assert scroll.verticalScrollBar().maximum() == 0
        assert max(
            name.geometry().bottom(),
            objective.geometry().bottom(),
            profile.geometry().bottom(),
            operating_mode.geometry().bottom(),
            scope_mode.geometry().bottom(),
            impact.geometry().bottom(),
        ) <= scroll.widget().height()
    assert scroll.geometry().bottom() < buttons.geometry().top()
    assert buttons.geometry().bottom() <= dialog.height()
    assert profile.findData("black_box") >= 0
    assert profile.findData("gray_box") >= 0
    assert profile.findData("white_box") >= 0
    assert profile.findData("mixed") >= 0
    assert operating_mode.findData("manual") >= 0
    assert operating_mode.findData("assisted") >= 0
    assert operating_mode.findData("automated") >= 0
    assert scope_mode.findData("scoped") >= 0
    assert scope_mode.findData("unscoped") >= 0
    assert impact.findData("passive") >= 0
    assert impact.findData("intrusive") >= 0

    dialog.close()
    window.close()
    application.processEvents()



def test_gui_engagement_details_loads_configuration_and_scope_history(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QPlainTextEdit, QTableWidgetItem

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.navigate("engagements")
    table = window._tables["engagements"]
    table.setColumnCount(5)
    table.setRowCount(1)
    table.setItem(0, 4, QTableWidgetItem("engagement-detail-123"))
    table.setCurrentCell(0, 4)
    calls = []

    def request(method, path, callback, **_kwargs):
        calls.append((method, path, callback))

    monkeypatch.setattr(window, "_request", request)
    window.show_selected_details()

    assert [path for _method, path, _callback in calls] == [
        "/v1/engagements/engagement-detail-123",
        "/v1/engagements/engagement-detail-123/scope/history",
    ]
    calls[0][2]({
        "engagement_id": "engagement-detail-123",
        "name": "Windows internal assessment",
        "assessment_profile": "gray_box",
        "operating_mode": "assisted",
        "scope_mode": "unscoped",
        "execution_impact_profile": "active",
    })
    calls[1][2]({
        "history": [{
            "version": 1,
            "created_by": "desktop-user",
            "change_reason": "Initial technical boundaries",
            "policy": {"mode": "explicit", "inclusions": [{"kind": "ip", "value": "192.0.2.10"}]},
        }]
    })

    dialog = window._active_engagement_dialog
    assert dialog is not None
    screen = dialog.screen()
    if screen is not None:
        available = screen.availableGeometry()
        assert dialog.width() <= available.width()
        assert dialog.height() <= available.height()
    assert not window.details_button.isHidden()
    configuration = dialog.findChild(
        QPlainTextEdit, "engagementConfigurationView"
    )
    scope_history = dialog.findChild(
        QPlainTextEdit, "engagementScopeHistoryView"
    )
    assert configuration is not None and "assisted" in configuration.toPlainText()
    assert "unscoped" in configuration.toPlainText()
    assert scope_history is not None
    assert "Initial technical boundaries" in scope_history.toPlainText()
    assert "192.0.2.10" in scope_history.toPlainText()

    dialog.close()
    window.close()
    application.processEvents()


def test_gui_task_details_loads_state_events_and_artifacts(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QPlainTextEdit, QTableWidget

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.navigate("tasks")
    table = window._tables["tasks"]
    table.setColumnCount(5)
    table.setRowCount(1)
    from PySide6.QtWidgets import QTableWidgetItem

    table.setItem(0, 4, QTableWidgetItem("task-123"))
    table.setCurrentCell(0, 4)
    calls = []

    def request(method, path, callback, **_kwargs):
        calls.append((method, path, callback))

    monkeypatch.setattr(window, "_request", request)
    window.show_selected_task_details()

    assert [path for _method, path, _callback in calls] == [
        "/v1/tasks/task-123",
        "/v1/tasks/task-123/events",
        "/v1/tasks/task-123/artifacts",
    ]
    calls[0][2]({"task_id": "task-123", "status": "succeeded"})
    calls[1][2]({
        "events": [{
            "created_at": "2026-12-04T10:00:00Z",
            "event_type": "completed",
            "actor": "worker",
            "payload": {"summary": "Task completed"},
        }]
    })
    calls[2][2]({
        "artifacts": [{
            "artifact_id": "artifact-1",
            "name": "scan.xml",
            "media_type": "application/xml",
            "size_bytes": 100,
            "sha256": "a" * 64,
            "created_at": "2026-12-04T10:00:00Z",
        }]
    })
    dialog = window._active_task_dialog
    assert dialog is not None
    screen = dialog.screen()
    if screen is not None:
        available = screen.availableGeometry()
        assert dialog.width() <= available.width()
        assert dialog.height() <= available.height()
    assert not window.details_button.isHidden()
    details = dialog.findChild(QPlainTextEdit, "taskDetailsView")
    events = dialog.findChild(QPlainTextEdit, "taskEventsView")
    artifacts = dialog.findChild(QTableWidget, "taskArtifactsTable")
    assert details is not None and '"succeeded"' in details.toPlainText()
    assert events is not None and "Task completed" in events.toPlainText()
    assert artifacts is not None and artifacts.rowCount() == 1
    dialog.close()
    window.close()
    assert application is not None


def test_task_details_exposes_only_valid_lifecycle_actions(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QPushButton, QTableWidgetItem

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.navigate("tasks")
    table = window._tables["tasks"]
    table.setColumnCount(5)
    table.setRowCount(1)
    table.setItem(0, 4, QTableWidgetItem("task-approval"))
    table.setCurrentCell(0, 4)
    calls = []

    def request(method, path, callback, **kwargs):
        calls.append((method, path, callback, kwargs))

    monkeypatch.setattr(window, "_request", request)
    window.show_selected_task_details()
    calls[0][2]({
        "task_id": "task-approval",
        "status": "awaiting_approval",
        "attempt": 0,
    })

    dialog = window._active_task_dialog
    assert dialog is not None
    approve = dialog.findChild(QPushButton, "taskAction_approve")
    retry = dialog.findChild(QPushButton, "taskAction_retry")
    cancel = dialog.findChild(QPushButton, "taskAction_cancel")
    start = dialog.findChild(QPushButton, "taskAction_operator_start")
    assert approve is not None and approve.isVisible()
    assert cancel is not None and cancel.isVisible()
    assert retry is not None and retry.isHidden()
    assert start is not None and start.isHidden()

    approve.click()
    assert calls[-1][0:2] == (
        "POST",
        "/v1/tasks/task-approval/transition",
    )
    assert calls[-1][3]["payload"] == {
        "action": "approve",
        "actor": "desktop-user",
    }
    calls[-1][2]({"task_id": "task-approval", "status": "queued"})
    assert [entry[1] for entry in calls[-3:]] == [
        "/v1/tasks/task-approval",
        "/v1/tasks/task-approval/events",
        "/v1/tasks/task-approval/artifacts",
    ]

    calls[-3][2]({
        "task_id": "task-approval",
        "status": "failed",
        "attempt": 25,
    })
    assert approve.isHidden()
    assert retry.isVisible()
    assert cancel.isVisible()
    dialog.close()
    window.close()
    assert application is not None


def test_gui_asset_details_loads_identity_and_observation_history(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QPlainTextEdit, QTableWidget, QTableWidgetItem

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.engagement_id = "engagement-123"
    window.navigate("assets")
    table = window._tables["assets"]
    table.setColumnCount(6)
    table.setRowCount(1)
    table.setItem(0, 5, QTableWidgetItem("asset-123"))
    table.setCurrentCell(0, 5)
    calls = []

    def request(method, path, callback, **_kwargs):
        calls.append((method, path, callback))

    monkeypatch.setattr(window, "_request", request)
    window.show_selected_details()

    assert [path for _method, path, _callback in calls] == [
        "/v1/engagements/engagement-123/assets/asset-123",
        "/v1/engagements/engagement-123/assets/asset-123/observations",
    ]
    calls[0][2]({
        "asset": {"asset_id": "asset-123", "canonical_value": "192.0.2.10"},
        "observation_count": 1,
    })
    calls[1][2]({
        "observations": [{
            "observed_at": "2026-12-04T10:00:00Z",
            "source": "nmap",
            "confidence": "high",
            "details": {"port": 443},
            "created_by": "worker",
        }]
    })
    dialog = window._active_asset_dialog
    assert dialog is not None
    identity = dialog.findChild(QPlainTextEdit, "assetIdentityView")
    observations = dialog.findChild(QTableWidget, "assetObservationsTable")
    assert identity is not None and "192.0.2.10" in identity.toPlainText()
    assert observations is not None and observations.rowCount() == 1
    assert not window.details_button.isHidden()
    dialog.close()
    window.close()
    assert application is not None


@pytest.mark.parametrize("page_id", ["assets", "tasks", "findings"])
def test_gui_details_action_fits_compact_window(monkeypatch, page_id: str) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.show()
    window.resize(800, 600)
    window.navigate(page_id)
    application.processEvents()

    assert not window.details_button.isHidden()
    parent = window.details_button.parentWidget()
    assert parent is not None
    assert window.details_button.geometry().left() >= 0
    assert window.details_button.geometry().right() <= parent.width()
    if not window.create_button.isHidden():
        assert window.create_button.geometry().right() <= parent.width()
    window.close()


def test_gui_finding_details_loads_record_and_analyst_history(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication, QPlainTextEdit, QTableWidget, QTableWidgetItem

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.engagement_id = "engagement-456"
    window.navigate("findings")
    table = window._tables["findings"]
    table.setColumnCount(6)
    table.setRowCount(1)
    table.setItem(0, 5, QTableWidgetItem("finding-456"))
    table.setCurrentCell(0, 5)
    calls = []

    def request(method, path, callback, **_kwargs):
        calls.append((method, path, callback))

    monkeypatch.setattr(window, "_request", request)
    window.show_selected_details()
    assert [path for _method, path, _callback in calls] == [
        "/v1/engagements/engagement-456/findings",
        "/v1/engagements/engagement-456/findings/finding-456/events",
    ]
    calls[0][2]({
        "findings": [{
            "finding_id": "finding-456",
            "status": "confirmed",
            "finding": {"title": "Exposed service", "severity": "medium"},
        }]
    })
    calls[1][2]({
        "events": [{
            "created_at": "2026-12-04T10:00:00Z",
            "to_status": "confirmed",
            "actor": "analyst",
            "note": "Validated manually",
        }]
    })
    dialog = window._active_finding_dialog
    assert dialog is not None
    record = dialog.findChild(QPlainTextEdit, "findingRecordView")
    events = dialog.findChild(QTableWidget, "findingEventsTable")
    assert record is not None and "Exposed service" in record.toPlainText()
    assert events is not None and events.rowCount() == 1
    dialog.close()
    window.close()
    assert application is not None


def test_gui_knowledge_base_is_separate_offline_sidebar_workspace(monkeypatch) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication

    from vre.gui.window import MainWindow

    application = QApplication.instance() or QApplication([])
    monkeypatch.setattr(MainWindow, "_request", lambda *_args, **_kwargs: None)
    window = MainWindow(base_url="http://127.0.0.1:8765", token="test-token")
    window.resize(800, 600)
    window.show()
    window.navigate("knowledge_base")
    application.processEvents()

    assert window.current_page == "knowledge_base"
    assert window.page_title.text() == "Knowledge Base"
    assert not window.create_button.isVisible()
    assert not window.status_button.isVisible()
    assert not window.download_button.isVisible()
    assert window.kb_tree.topLevelItemCount() > 0
    assert window.kb_tree.findItems(
        "00-KB-Core", Qt.MatchFlag.MatchExactly
    )

    core_item = window.kb_tree.findItems(
        "00-KB-Core", Qt.MatchFlag.MatchExactly
    )[0]
    article_item = next(
        core_item.child(index)
        for index in range(core_item.childCount())
        if core_item.child(index).data(0, Qt.ItemDataRole.UserRole)
        == "00-KB-Core/COMMAND-GENERATION.md"
    )
    window._knowledge_base_item_selected(article_item, 0)
    assert "Deterministic command and follow-up generation" in (
        window.kb_reader.toPlainText()
    )
    assert "NIST SP 800-115" in window.kb_reader.toPlainText()

    window.kb_search_input.setText("CISA KEV")
    window._search_knowledge_base()
    application.processEvents()
    assert window.kb_tree.topLevelItemCount() > 0
    assert any(
        "SEARCH-PROTOCOL" in window.kb_tree.topLevelItem(index).data(
            0, Qt.ItemDataRole.UserRole
        )
        for index in range(window.kb_tree.topLevelItemCount())
    )

    assert window.kb_tree.geometry().width() > 0
    assert window.kb_reader.geometry().width() > 0
    window.close()
    application.processEvents()
