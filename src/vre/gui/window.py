"""APTT workspace window backed exclusively by the HTTP API."""

from __future__ import annotations

import json
from collections.abc import Callable
from contextlib import ExitStack
from functools import partial
from typing import Any
from uuid import uuid4

from PySide6.QtCore import QDateTime, QObject, QRunnable, QSize, Qt, QThreadPool, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QAbstractScrollArea,
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from vre.gui.client import ApiClient
from vre.gui.icons import resolve_ui_icon


class _WorkerSignals(QObject):
    finished = Signal(object)
    failed = Signal(str)


class _ApiWorker(QRunnable):
    def __init__(self, operation: Callable[[], Any]) -> None:
        super().__init__()
        self.operation = operation
        self.signals = _WorkerSignals()

    def run(self) -> None:
        try:
            self.signals.finished.emit(self.operation())
        except Exception as exc:
            self.signals.failed.emit(str(exc))


class MainWindow(QMainWindow):
    """Desktop workspace for projects, engagements, findings, and evidence."""

    _NAVIGATION = (
        ("Dashboard", "dashboard"),
        ("Projects", "projects"),
        ("Engagements", "engagements"),
        ("Scope", "scope"),
        ("Scope decisions", "scope_decisions"),
        ("Evidence", "evidence"),
        ("Assets", "assets"),
        ("Findings", "findings"),
        ("Recommendations", "recommendations"),
        ("Core Planner", "core_planner"),
        ("Tasks", "tasks"),
        ("Reports", "reports"),
        ("Timeline", "timeline"),
        ("Tools", "tools"),
        ("Knowledge Base", "knowledge_base"),
    )

    def __init__(self, *, base_url: str, token: str) -> None:
        super().__init__()
        self._icon_resources = ExitStack()
        self.setWindowTitle("APTT — Automated Penetration Testing Toolkit")
        screen = self.screen()
        available = screen.availableGeometry() if screen is not None else None
        if available is None:
            self.resize(1440, 900)
        else:
            self.resize(
                min(1440, available.width()),
                min(900, available.height()),
            )
        self.api = ApiClient(base_url, token)
        self.pool = QThreadPool.globalInstance()
        self.current_page = "dashboard"
        self.project_id: str | None = None
        self.engagement_id: str | None = None
        self._engagement_scope_modes: dict[str, str] = {}
        self._workers: set[_ApiWorker] = set()
        self._error_dialogs: set[QMessageBox] = set()
        self._tables: dict[str, QTableWidget] = {}
        self._pages: dict[str, QWidget] = {}

        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(220)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(16, 22, 16, 18)
        brand = QLabel("APTT")
        brand.setObjectName("brand")
        sidebar_layout.addWidget(brand)
        subtitle = QLabel("ASSESSMENT WORKSPACE")
        subtitle.setObjectName("sidebarSubtitle")
        sidebar_layout.addWidget(subtitle)
        sidebar_layout.addSpacing(12)
        self.navigation_scroll = QScrollArea()
        self.navigation_scroll.setObjectName("navigationScroll")
        self.navigation_scroll.setWidgetResizable(True)
        self.navigation_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        navigation_content = QWidget()
        navigation_layout = QVBoxLayout(navigation_content)
        navigation_layout.setContentsMargins(0, 0, 0, 0)
        navigation_layout.setSpacing(3)
        for label, page_id in self._NAVIGATION:
            if page_id == "knowledge_base":
                separator = QFrame()
                separator.setFrameShape(QFrame.Shape.HLine)
                separator.setObjectName("navigationSeparator")
                navigation_layout.addSpacing(10)
                navigation_layout.addWidget(separator)
                navigation_layout.addSpacing(6)
            button = QPushButton(label)
            button.setObjectName("navButton")
            button.setCheckable(True)
            button.setMinimumHeight(36)
            icon_path = resolve_ui_icon(page_id, self._icon_resources)
            if icon_path:
                button.setIcon(QIcon(icon_path))
                button.setIconSize(QSize(18, 18))
            button.clicked.connect(
                lambda _checked=False, selected=page_id: self.navigate(selected)
            )
            navigation_layout.addWidget(button)
            setattr(self, f"_nav_{page_id}", button)
        navigation_layout.addStretch(1)
        navigation_layout.activate()
        self.navigation_scroll.setWidget(navigation_content)
        # Preserve the full navigation stack so short viewports scroll instead
        # of letting the resizable scroll-area child collapse its items.
        navigation_content_height = len(self._NAVIGATION) * 36
        navigation_content.setMinimumHeight(
            navigation_content_height
            + navigation_layout.spacing() * max(navigation_layout.count() - 1, 0)
            + 24
        )
        sidebar_layout.addWidget(self.navigation_scroll, 1)
        footer = QLabel("Core + API · PostgreSQL")
        footer.setWordWrap(True)
        sidebar_layout.addWidget(footer)
        root_layout.addWidget(sidebar)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(26, 22, 26, 24)
        content_layout.setSpacing(16)

        header = QVBoxLayout()
        heading_row = QHBoxLayout()
        title_box = QVBoxLayout()
        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("pageTitle")
        self.page_subtitle = QLabel("Projects, engagements and assessment evidence")
        self.page_subtitle.setObjectName("pageSubtitle")
        self.page_subtitle.setWordWrap(True)
        title_box.addWidget(self.page_title)
        title_box.addWidget(self.page_subtitle)
        heading_row.addLayout(title_box)
        heading_row.addStretch(1)
        header.addLayout(heading_row)

        selector_row = QHBoxLayout()
        selector_row.setSpacing(8)
        self.project_combo = QComboBox()
        self.project_combo.setMinimumWidth(120)
        self.project_combo.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        self.project_combo.setPlaceholderText("Select project")
        self.project_combo.currentIndexChanged.connect(self._project_changed)
        self.engagement_combo = QComboBox()
        self.engagement_combo.setMinimumWidth(140)
        self.engagement_combo.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        self.engagement_combo.setPlaceholderText("Select engagement")
        self.engagement_combo.currentIndexChanged.connect(self._engagement_changed)
        self.connection_label = QLabel("Connecting…")
        self.connection_label.setObjectName("connectionStatus")
        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)
        selector_row.addWidget(self.project_combo, 1)
        selector_row.addWidget(self.engagement_combo, 1)
        selector_row.addWidget(self.connection_label)
        selector_row.addWidget(self.refresh_button)
        header.addLayout(selector_row)
        content_layout.addLayout(header)

        self.action_bar = QHBoxLayout()
        self.action_label = QLabel("Workspace")
        self.action_label.setObjectName("sectionTitle")
        self.action_bar.addWidget(self.action_label)
        self.action_bar.addStretch(1)
        self.create_button = QPushButton("New…")
        self.create_button.clicked.connect(self.create_current_item)
        self.status_button = QPushButton("Update status")
        self.status_button.clicked.connect(self.update_selected_item)
        self.details_button = QPushButton("Details")
        self.details_button.clicked.connect(self.show_selected_details)
        self.details_button.setVisible(False)
        self.download_button = QPushButton("Download selected")
        self.download_button.clicked.connect(self.download_selected_evidence)
        self.action_bar.addWidget(self.details_button)
        self.action_bar.addWidget(self.download_button)
        self.action_bar.addWidget(self.status_button)
        self.action_bar.addWidget(self.create_button)
        content_layout.addLayout(self.action_bar)

        self.stack = QStackedWidget()
        for _label, page_id in self._NAVIGATION:
            page = QWidget()
            page_layout = QVBoxLayout(page)
            page_layout.setContentsMargins(0, 0, 0, 0)
            if page_id == "dashboard":
                dashboard = QLabel(
                    "Select a project and engagement to review assets, findings, "
                    "tasks, reports and the assessment timeline."
                )
                dashboard.setWordWrap(True)
                dashboard.setObjectName("dashboardIntro")
                page_layout.addWidget(dashboard)
                page_layout.addStretch(1)
            elif page_id == "knowledge_base":
                self._build_knowledge_base_page(page_layout)
            elif page_id == "core_planner":
                self._build_core_planner_page(page_layout)
            else:
                table = QTableWidget()
                table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
                table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
                table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
                table.setAlternatingRowColors(True)
                table.horizontalHeader().setStretchLastSection(True)
                table.verticalHeader().setVisible(False)
                if page_id == "tasks":
                    table.cellDoubleClicked.connect(
                        lambda _row, _column: self.show_selected_task_details()
                    )
                page_layout.addWidget(table)
                self._tables[page_id] = table
            self._pages[page_id] = page
            self.stack.addWidget(page)
        content_layout.addWidget(self.stack, 1)
        root_layout.addWidget(content, 1)
        self.setCentralWidget(root)
        self.setStyleSheet(self._stylesheet())

        self.navigate("dashboard")
        self._request("GET", "/health", self._health_loaded)

    @staticmethod
    def _fit_dialog_to_screen(
        dialog: QDialog, *, preferred_width: int, preferred_height: int
    ) -> None:
        screen = dialog.screen()
        if screen is None:
            dialog.resize(preferred_width, preferred_height)
            return
        available = screen.availableGeometry()
        width = max(360, min(preferred_width, available.width() - 32))
        height = max(300, min(preferred_height, available.height() - 48))
        dialog.setMinimumSize(min(520, width), min(420, height))
        dialog.resize(width, height)

    @staticmethod
    def _stylesheet() -> str:
        return """
        QMainWindow, QWidget { background: #101722; color: #e8edf5; font-size: 13px; }
        #sidebar { background: #0b111a; border-right: 1px solid #253246; }
        #brand { color: #f5f8ff; font-size: 27px; font-weight: 800; letter-spacing: 2px; }
        #sidebarSubtitle { color: #8293aa; font-size: 9px; letter-spacing: 1px; }
        #navButton {
            text-align: left; padding: 10px 12px; border: 0;
            border-radius: 7px; color: #aab8ca;
        }
        #navButton:hover { background: #1b293b; color: #ffffff; }
        #navButton:checked { background: #203d60; color: #ffffff; font-weight: 600; }
        #pageTitle { font-size: 24px; font-weight: 700; color: #f6f8fc; }
        #pageSubtitle { color: #8293aa; }
        #sectionTitle { color: #cbd6e5; font-size: 15px; font-weight: 600; }
        #connectionStatus { color: #8bd3a7; padding: 0 8px; }
        #dashboardIntro { color: #aab8ca; font-size: 16px; padding: 32px; }
        QPushButton {
            background: #203d60; color: #f5f8ff; border: 1px solid #31577f;
            border-radius: 6px; padding: 8px 13px;
        }
        QPushButton:hover { background: #2a527d; }
        QPushButton:disabled { color: #718096; background: #1a2533; border-color: #29374a; }
        QComboBox {
            background: #172333; border: 1px solid #31445c;
            border-radius: 6px; padding: 7px 9px;
        }
        QTableWidget {
            background: #141e2b; alternate-background-color: #182536;
            gridline-color: #29384b; border: 1px solid #29384b;
            border-radius: 8px;
        }
        QHeaderView::section {
            background: #1d2b3d; color: #b8c6d8; padding: 9px;
            border: 0; font-weight: 600;
        }
        QTableWidget::item { padding: 7px; }
        QTableWidget::item:selected { background: #284c73; }
        QLineEdit, QInputDialog, QTextEdit { background: #172333; color: #e8edf5; }
        QMessageBox { background: #101722; }
        """

    def _request(
        self,
        method: str,
        path: str,
        callback: Callable[[Any], None],
        *,
        payload: dict[str, object] | None = None,
        params: dict[str, object] | None = None,
    ) -> None:
        operation: Callable[[], Any]
        if method == "GET":
            operation = partial(self.api.get, path, params=params)
        elif method == "POST":
            operation = partial(self.api.post, path, payload or {})
        elif method == "PUT":
            operation = partial(self.api.put, path, payload or {})
        else:
            operation = partial(self.api.delete, path)
        worker = _ApiWorker(operation)
        self._workers.add(worker)

        def completed(result: Any) -> None:
            self._workers.discard(worker)
            callback(result)

        def failed(message: str) -> None:
            self._workers.discard(worker)
            self.connection_label.setText("API error")
            self.connection_label.setToolTip(message)
            # Never open a modal dialog from an asynchronous worker callback:
            # queued failures can otherwise nest modal event loops indefinitely.
            dialog = QMessageBox(self)
            dialog.setIcon(QMessageBox.Icon.Warning)
            dialog.setWindowTitle("APTT API")
            dialog.setText(message)
            dialog.setStandardButtons(QMessageBox.StandardButton.Ok)
            dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            self._error_dialogs.add(dialog)
            dialog.finished.connect(
                lambda _result, current=dialog: self._error_dialogs.discard(current)
            )
            dialog.open()

        worker.signals.finished.connect(completed)
        worker.signals.failed.connect(failed)
        self.pool.start(worker)

    def _health_loaded(self, result: Any) -> None:
        self.connection_label.setText(
            "API connected" if isinstance(result, dict) else "API response received"
        )
        self.load_projects()

    def load_projects(self) -> None:
        self._request("GET", "/v1/projects", self._projects_loaded)

    def _projects_loaded(self, result: dict[str, Any]) -> None:
        projects = result.get("projects", [])
        selected = self.project_id
        self.project_combo.blockSignals(True)
        self.project_combo.clear()
        for project in projects:
            self.project_combo.addItem(
                f"{project.get('name', 'Project')} · {project.get('status', '')}",
                project.get("project_id"),
            )
        index = self.project_combo.findData(selected) if selected else -1
        self.project_combo.setCurrentIndex(index if index >= 0 else (0 if projects else -1))
        self.project_combo.blockSignals(False)
        self.project_id = self.project_combo.currentData()
        self.load_engagements()

    def load_engagements(self) -> None:
        if not self.project_id:
            self.engagement_combo.clear()
            self.engagement_id = None
            self.load_current_page()
            return
        path = f"/v1/projects/{self.project_id}/engagements"
        self._request("GET", path, self._engagements_loaded)

    def _engagements_loaded(self, result: dict[str, Any]) -> None:
        engagements = result.get("engagements", [])
        self._engagement_scope_modes = {
            str(item.get("engagement_id")): str(item.get("scope_mode", "scoped"))
            for item in engagements
            if item.get("engagement_id")
        }
        selected = self.engagement_id
        self.engagement_combo.blockSignals(True)
        self.engagement_combo.clear()
        for engagement in engagements:
            self.engagement_combo.addItem(
                f"{engagement.get('name', 'Engagement')} · {engagement.get('status', '')}",
                engagement.get("engagement_id"),
            )
        index = self.engagement_combo.findData(selected) if selected else -1
        self.engagement_combo.setCurrentIndex(
            index if index >= 0 else (0 if engagements else -1)
        )
        self.engagement_combo.blockSignals(False)
        self.engagement_id = self.engagement_combo.currentData()
        self.load_current_page()

    def _project_changed(self, _index: int) -> None:
        self.project_id = self.project_combo.currentData()
        self.engagement_id = None
        self.load_engagements()

    def _engagement_changed(self, _index: int) -> None:
        self.engagement_id = self.engagement_combo.currentData()
        self.load_current_page()

    def navigate(self, page_id: str) -> None:
        self.current_page = page_id
        self.page_title.setText(dict((page, label) for label, page in self._NAVIGATION)[page_id])
        self.stack.setCurrentWidget(self._pages[page_id])
        for _label, nav_id in self._NAVIGATION:
            button = getattr(self, f"_nav_{nav_id}")
            button.setChecked(nav_id == page_id)
        self.create_button.setVisible(
            page_id in {"projects", "engagements", "scope", "assets", "tasks"}
        )
        self.status_button.setVisible(
            page_id
            in {
                "projects", "engagements", "findings", "recommendations", "tasks",
                "tools",
            }
        )
        self.download_button.setVisible(page_id == "evidence")
        self.details_button.setVisible(page_id in {"engagements", "tasks", "assets", "findings"})
        action_labels = {
            "projects": "Archive project",
            "engagements": "Update lifecycle",
            "findings": "Update status",
            "recommendations": "Update status",
            "tasks": "Task action",
            "assets": "Asset details",
            "tools": "Configure options",
        }
        self.status_button.setText(action_labels.get(page_id, "Update"))
        self.action_label.setText(
            "Assessment overview" if page_id == "dashboard" else self.page_title.text()
        )
        self.load_current_page()

    def _build_core_planner_page(self, page_layout: QVBoxLayout) -> None:
        """Build a guided operation selector backed by the shared Core API."""
        scroll = QScrollArea()
        scroll.setObjectName("corePlannerScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setSizeAdjustPolicy(QAbstractScrollArea.SizeAdjustPolicy.AdjustIgnored)
        scroll.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        content = QWidget()
        core_layout = QVBoxLayout(content)
        core_layout.setContentsMargins(0, 0, 0, 0)
        scroll.setWidget(content)
        page_layout.addWidget(scroll, 1)
        page_layout = core_layout

        intro = QLabel(
            "Choose any registered operation and an explicit entry point. "
            "The planner evaluates only that operation's prerequisites; it does not "
            "create tasks or execute tools."
        )
        intro.setWordWrap(True)
        page_layout.addWidget(intro)

        form = QFormLayout()
        self.core_operation_combo = QComboBox()
        self.core_operation_combo.currentIndexChanged.connect(
            self._core_operation_changed
        )
        self.core_entry_point_input = QLineEdit()
        self.core_entry_point_input.setPlaceholderText("e.g. kubernetes_inventory")
        self.core_inputs_json = QPlainTextEdit()
        self.core_inputs_json.setPlaceholderText('{"cluster_id": "cluster-a"}')
        self.core_inputs_json.setMaximumHeight(110)
        self.core_evidence_json = QPlainTextEdit()
        self.core_evidence_json.setPlaceholderText(
            '["kubernetes.inventory", "kubernetes.audit_events"]'
        )
        self.core_evidence_json.setMaximumHeight(90)
        self.core_evidence_sources_json = QPlainTextEdit()
        self.core_evidence_sources_json.setPlaceholderText(
            '[{"source_type": "kubernetes_assessment_analysis", "source_id": "..."}]'
        )
        self.core_evidence_sources_json.setMaximumHeight(90)
        form.addRow("Unverified evidence labels (JSON)", self.core_evidence_json)
        form.addRow("Canonical evidence sources (JSON)", self.core_evidence_sources_json)
        form.addRow("Operation", self.core_operation_combo)
        form.addRow("Entry point", self.core_entry_point_input)
        form.addRow("Operator inputs (JSON)", self.core_inputs_json)
        page_layout.addLayout(form)

        self.core_operation_help = QLabel(
            "Select an operation to inspect its accepted entry points and prerequisites."
        )
        self.core_operation_help.setWordWrap(True)
        page_layout.addWidget(self.core_operation_help)
        self.core_plan_button = QPushButton("Evaluate selected operation")
        self.core_plan_button.clicked.connect(self._evaluate_core_operation)
        page_layout.addWidget(self.core_plan_button)
        self.core_plan_output = QPlainTextEdit()
        self.core_plan_output.setReadOnly(True)
        self.core_plan_output.setPlaceholderText("The deterministic plan will appear here.")
        page_layout.addWidget(self.core_plan_output, 1)

        review_group = QGroupBox("Task Results and Evidence Review")
        review_layout = QVBoxLayout(review_group)
        review_form = QFormLayout()
        self.core_review_plan_id = QLineEdit()
        self.core_review_plan_id.setPlaceholderText("Automatically filled after planning")
        self.core_review_artifact_id = QLineEdit()
        self.core_review_artifact_id.setPlaceholderText("Artifact ID from Task Results")
        self.core_review_decision = QComboBox()
        self.core_review_decision.addItem("Accept", "accepted")
        self.core_review_decision.addItem("Reject", "rejected")
        self.core_review_category = QComboBox()
        self.core_review_actor = QLineEdit("operator")
        self.core_review_rationale = QLineEdit()
        self.core_review_rationale.setPlaceholderText("Why this artifact is accepted or rejected")
        review_form.addRow("Plan ID", self.core_review_plan_id)
        review_form.addRow("Artifact ID", self.core_review_artifact_id)
        review_form.addRow("Decision", self.core_review_decision)
        review_form.addRow("Evidence category", self.core_review_category)
        review_form.addRow("Reviewer", self.core_review_actor)
        review_form.addRow("Rationale", self.core_review_rationale)
        review_layout.addLayout(review_form)

        review_actions = QHBoxLayout()
        self.core_load_results_button = QPushButton("Load Task Results")
        self.core_load_results_button.clicked.connect(self._load_core_task_results)
        self.core_load_reviews_button = QPushButton("Review History")
        self.core_load_reviews_button.clicked.connect(self._load_core_artifact_reviews)
        self.core_submit_review_button = QPushButton("Submit Review")
        self.core_submit_review_button.clicked.connect(self._submit_core_artifact_review)
        review_actions.addWidget(self.core_load_results_button)
        review_actions.addWidget(self.core_load_reviews_button)
        review_actions.addWidget(self.core_submit_review_button)
        review_layout.addLayout(review_actions)

        self.core_task_results_output = QPlainTextEdit()
        self.core_task_results_output.setReadOnly(True)
        self.core_task_results_output.setMaximumHeight(180)
        self.core_task_results_output.setPlaceholderText(
            "Task results and artifact IDs for the selected plan will appear here."
        )
        self.core_review_history_output = QPlainTextEdit()
        self.core_review_history_output.setReadOnly(True)
        self.core_review_history_output.setMaximumHeight(150)
        self.core_review_history_output.setPlaceholderText(
            "Append-only operator review history will appear here."
        )
        review_layout.addWidget(self.core_task_results_output)
        review_layout.addWidget(self.core_review_history_output)
        page_layout.addWidget(review_group)
        self._core_operations_loaded = False

    def _load_core_operations(self) -> None:
        if self._core_operations_loaded:
            return
        self._core_operations_loaded = True
        self._request(
            "GET",
            "/v1/core/operations",
            self._core_operations_received,
        )

    def _core_operations_received(self, result: dict[str, Any]) -> None:
        self.core_operation_combo.clear()
        for item in result.get("operations", []):
            self.core_operation_combo.addItem(
                f"{item.get('title', item.get('operation_id'))} "
                f"({item.get('operation_id')})",
                item,
            )
        if self.core_operation_combo.count() == 0:
            self.core_operation_help.setText(
                "The API returned no registered Core operations."
            )
            return
        self._core_operation_changed(self.core_operation_combo.currentIndex())

    def _core_operation_changed(self, index: int) -> None:
        operation = self.core_operation_combo.itemData(index)
        if not isinstance(operation, dict):
            return
        entry_points = operation.get("entry_points", [])
        if entry_points:
            self.core_entry_point_input.setText(str(entry_points[0]))
        prerequisites = operation.get("prerequisites", [])
        lines = [
            f"Phase: {operation.get('phase', 'unknown')}",
            f"Domain: {operation.get('domain', 'unknown')}",
            "Prerequisites:",
        ]
        lines.extend(
            f"• {item.get('kind')}: {item.get('key')} — {item.get('description')}"
            for item in prerequisites
        )
        self.core_operation_help.setText("\n".join(lines))
        current_category = self.core_review_category.currentData()
        self.core_review_category.clear()
        for category in operation.get("expected_evidence", []):
            self.core_review_category.addItem(str(category), str(category))
        if current_category:
            index = self.core_review_category.findData(current_category)
            if index >= 0:
                self.core_review_category.setCurrentIndex(index)

    def _evaluate_core_operation(self) -> None:
        if not self.engagement_id:
            QMessageBox.information(
                self,
                "Core Planner",
                "Select an active engagement before evaluating an operation.",
            )
            return
        operation = self.core_operation_combo.currentData()
        if not isinstance(operation, dict):
            QMessageBox.information(
                self, "Core Planner", "Select a registered operation first."
            )
            return
        try:
            inputs = json.loads(self.core_inputs_json.toPlainText() or "{}")
            evidence = json.loads(self.core_evidence_json.toPlainText() or "[]")
            evidence_sources = json.loads(
                self.core_evidence_sources_json.toPlainText() or "[]"
            )
            if not isinstance(inputs, dict):
                raise ValueError("Operator inputs must be a JSON object.")
            if not isinstance(evidence, list) or any(
                not isinstance(item, str) for item in evidence
            ):
                raise ValueError("Evidence labels must be a JSON string list.")
            if not isinstance(evidence_sources, list) or any(
                not isinstance(item, dict) for item in evidence_sources
            ):
                raise ValueError("Canonical evidence sources must be a JSON object list.")
        except (ValueError, json.JSONDecodeError) as exc:
            QMessageBox.warning(self, "Core Planner input", str(exc))
            return
        self.core_plan_output.setPlainText("Evaluating selected operation…")
        self._request(
            "POST",
            f"/v1/engagements/{self.engagement_id}/operation-plan",
            self._core_plan_received,
            payload={
                "operation_id": operation["operation_id"],
                "entry_point": self.core_entry_point_input.text().strip(),
                "inputs": inputs,
                "evidence": evidence,
                "evidence_sources": evidence_sources,
            },
        )

    def _core_plan_received(self, result: dict[str, Any]) -> None:
        self.core_plan_output.setPlainText(
            json.dumps(result, ensure_ascii=False, indent=2)
        )
        plan_id = result.get("plan_id")
        if isinstance(plan_id, str):
            self.core_review_plan_id.setText(plan_id)

    def _core_review_context(self) -> tuple[str, str] | None:
        if not self.engagement_id:
            QMessageBox.information(
                self, "Core Evidence Review", "Select an active engagement first."
            )
            return None
        plan_id = self.core_review_plan_id.text().strip()
        if not plan_id:
            QMessageBox.information(
                self, "Core Evidence Review", "Evaluate or enter a Core plan ID first."
            )
            return None
        return self.engagement_id, plan_id

    def _load_core_task_results(self) -> None:
        context = self._core_review_context()
        if context is None:
            return
        engagement_id, plan_id = context
        self._request(
            "GET",
            f"/v1/engagements/{engagement_id}/operation-plans/{plan_id}/task-results",
            lambda result: self.core_task_results_output.setPlainText(
                json.dumps(result, ensure_ascii=False, indent=2)
            ),
        )

    def _load_core_artifact_reviews(self) -> None:
        context = self._core_review_context()
        if context is None:
            return
        engagement_id, plan_id = context
        self._request(
            "GET",
            f"/v1/engagements/{engagement_id}/operation-plans/{plan_id}/artifact-reviews",
            lambda result: self.core_review_history_output.setPlainText(
                json.dumps(result, ensure_ascii=False, indent=2)
            ),
        )

    def _submit_core_artifact_review(self) -> None:
        context = self._core_review_context()
        if context is None:
            return
        engagement_id, plan_id = context
        artifact_id = self.core_review_artifact_id.text().strip()
        actor = self.core_review_actor.text().strip()
        rationale = self.core_review_rationale.text().strip()
        decision = str(self.core_review_decision.currentData())
        category = self.core_review_category.currentData()
        if not artifact_id or not actor or not rationale:
            QMessageBox.warning(
                self,
                "Core Evidence Review",
                "Artifact ID, reviewer and rationale are required.",
            )
            return
        if decision == "accepted" and not category:
            QMessageBox.warning(
                self,
                "Core Evidence Review",
                "Choose an operation-declared evidence category before accepting.",
            )
            return
        self._request(
            "POST",
            (
                f"/v1/engagements/{engagement_id}/operation-plans/{plan_id}/"
                f"artifacts/{artifact_id}/review"
            ),
            self._core_artifact_review_submitted,
            payload={
                "decision": decision,
                "evidence_category": category if decision == "accepted" else None,
                "actor": actor,
                "rationale": rationale,
            },
        )

    def _core_artifact_review_submitted(self, result: dict[str, Any]) -> None:
        self.core_review_history_output.setPlainText(
            json.dumps(result, ensure_ascii=False, indent=2)
        )
        self._load_core_task_results()
        self._load_core_artifact_reviews()

    def _build_knowledge_base_page(self, page_layout: QVBoxLayout) -> None:
        """Create a local/offline KB browser independent of project and API state."""
        from PySide6.QtWidgets import QLineEdit

        toolbar = QHBoxLayout()
        self.kb_search_input = QLineEdit()
        self.kb_search_input.setObjectName("knowledgeBaseSearch")
        self.kb_search_input.setPlaceholderText("Search articles, CVE/CWE IDs, tools, topics…")
        self.kb_search_input.returnPressed.connect(self._search_knowledge_base)
        search_button = QPushButton("Search")
        search_button.clicked.connect(self._search_knowledge_base)
        reset_button = QPushButton("Categories")
        reset_button.clicked.connect(self._load_knowledge_base)
        toolbar.addWidget(self.kb_search_input, 1)
        toolbar.addWidget(search_button)
        toolbar.addWidget(reset_button)
        page_layout.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.kb_tree = QTreeWidget()
        self.kb_tree.setObjectName("knowledgeBaseTree")
        self.kb_tree.setHeaderHidden(True)
        self.kb_tree.setMinimumWidth(220)
        self.kb_tree.itemClicked.connect(self._knowledge_base_item_selected)
        self.kb_reader = QPlainTextEdit()
        self.kb_reader.setObjectName("knowledgeBaseReader")
        self.kb_reader.setReadOnly(True)
        self.kb_reader.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
        splitter.addWidget(self.kb_tree)
        splitter.addWidget(self.kb_reader)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        page_layout.addWidget(splitter, 1)
        self.kb_status = QLabel("Knowledge Base is loaded locally.")
        self.kb_status.setObjectName("knowledgeBaseStatus")
        self.kb_status.setWordWrap(True)
        page_layout.addWidget(self.kb_status)
        self._knowledge_base = None

    def _load_knowledge_base(self) -> None:
        from vre.knowledge_base import KnowledgeBase, KnowledgeBaseError

        try:
            self._knowledge_base = KnowledgeBase()
            self.kb_tree.clear()
            category_items: dict[str, QTreeWidgetItem] = {}
            for category in self._knowledge_base.categories():
                item = QTreeWidgetItem([category["name"]])
                item.setData(0, Qt.ItemDataRole.UserRole, category["path"] + "/README.md")
                self.kb_tree.addTopLevelItem(item)
                category_items[category["name"]] = item

            for article in self._knowledge_base.articles():
                parts = article.path.split("/")
                if len(parts) < 2 or parts[-1] in {"README.md", "KB-INDEX.md"}:
                    continue
                parent = category_items.get(parts[0])
                if parent is None:
                    continue
                for part in parts[1:-1]:
                    child = next(
                        (
                            parent.child(index)
                            for index in range(parent.childCount())
                            if parent.child(index).text(0) == part
                            and parent.child(index).data(0, Qt.ItemDataRole.UserRole) is None
                        ),
                        None,
                    )
                    if child is None:
                        child = QTreeWidgetItem([part])
                        parent.addChild(child)
                    parent = child
                article_item = QTreeWidgetItem([article.title])
                article_item.setData(0, Qt.ItemDataRole.UserRole, article.path)
                parent.addChild(article_item)
            self.kb_tree.expandToDepth(0)
            self.kb_status.setText(
                f"{len(self._knowledge_base.articles())} Markdown documents · offline"
            )
        except KnowledgeBaseError as exc:
            self._knowledge_base = None
            self.kb_tree.clear()
            self.kb_status.setText(str(exc))
            self.kb_reader.setPlainText(str(exc))

    def _search_knowledge_base(self) -> None:
        from vre.knowledge_base import KnowledgeBaseError

        if self._knowledge_base is None:
            self._load_knowledge_base()
        if self._knowledge_base is None:
            return
        query = self.kb_search_input.text().strip()
        if not query:
            self._load_knowledge_base()
            return
        try:
            results = self._knowledge_base.search(query, limit=100)
        except KnowledgeBaseError as exc:
            self.kb_status.setText(str(exc))
            return
        self.kb_tree.clear()
        for result in results:
            item = QTreeWidgetItem([
                f"{result['title']}  [{result['status']}]"
            ])
            item.setData(0, Qt.ItemDataRole.UserRole, result["path"])
            item.setToolTip(0, result["snippet"])
            self.kb_tree.addTopLevelItem(item)
        self.kb_status.setText(f"{len(results)} matching articles")
        if not results:
            self.kb_reader.setPlainText("No matching knowledge-base articles.")

    def _knowledge_base_item_selected(
        self, item: QTreeWidgetItem, _column: int
    ) -> None:
        from vre.knowledge_base import KnowledgeBaseError

        if self._knowledge_base is None:
            return
        identifier = item.data(0, Qt.ItemDataRole.UserRole)
        if not identifier:
            return
        try:
            article = self._knowledge_base.show(str(identifier))
        except KnowledgeBaseError as exc:
            self.kb_status.setText(str(exc))
            return
        sources = self._knowledge_base.sources(str(identifier))
        source_lines = [
            (
                f"- {source.get('title', 'Untitled')} — "
                f"{source.get('publisher', 'Unknown publisher')} — "
                f"{source.get('url', '')}"
            )
            for source in sources
        ]
        header = (
            f"{article.title}\n"
            f"KB ID: {article.kb_id or 'index'}\n"
            f"Category: {article.category}\n"
            f"Status: {article.status}\n"
            f"Tags: {', '.join(article.tags)}\n"
            f"Path: {article.path}\n"
        )
        self.kb_reader.setPlainText(
            header + "\n" + article.content
            + ("\n\nSOURCES\n" + "\n".join(source_lines) if source_lines else "")
        )
        self.kb_status.setText(f"Opened {article.path}")

    def refresh(self) -> None:
        self.load_projects()

    def load_current_page(self) -> None:
        if self.current_page == "dashboard":
            return
        if self.current_page == "knowledge_base":
            self._load_knowledge_base()
            return
        if self.current_page == "core_planner":
            self._load_core_operations()
            return
        if self.current_page == "projects":
            self._request(
                "GET",
                "/v1/projects",
                lambda result: self._render("projects", result.get("projects", [])),
            )
            return
        if self.current_page == "engagements":
            if self.project_id:
                self._request(
                    "GET",
                    f"/v1/projects/{self.project_id}/engagements",
                    lambda result: self._render("engagements", result.get("engagements", [])),
                )
            return
        if not self.engagement_id and self.current_page not in {"tools"}:
            self._render(self.current_page, [])
            return
        paths = {
            "scope": f"/v1/engagements/{self.engagement_id}/scope/history",
            "scope_decisions": f"/v1/engagements/{self.engagement_id}/scope/decisions",
            "evidence": f"/v1/engagements/{self.engagement_id}/artifacts",
            "assets": f"/v1/engagements/{self.engagement_id}/assets",
            "findings": f"/v1/engagements/{self.engagement_id}/findings",
            "recommendations": (
                f"/v1/engagements/{self.engagement_id}/recommendations"
            ),
            "tasks": f"/v1/engagements/{self.engagement_id}/tasks",
            "reports": "/v1/reports",
            "timeline": f"/v1/engagements/{self.engagement_id}/timeline",
            "tools": "/v1/tools/capabilities",
        }
        path = paths.get(self.current_page)
        if path is None:
            return
        params = (
            {"engagement_id": self.engagement_id}
            if self.current_page == "reports" and self.engagement_id
            else None
        )
        page_id = self.current_page
        self._request(
            "GET",
            path,
            lambda result: self._render(
                page_id, self._extract_rows(page_id, result)
            ),
            params=params,
        )

    @staticmethod
    def _extract_rows(page_id: str, result: dict[str, Any]) -> list[dict[str, Any]]:
        keys = {
            "scope": "history",
            "scope_decisions": "decisions",
            "evidence": "artifacts",
            "assets": "assets",
            "findings": "findings",
            "recommendations": "recommendations",
            "tasks": "tasks",
            "reports": "reports",
            "timeline": "events",
            "tools": "tools",
        }
        rows = result.get(keys[page_id], [])
        if page_id == "scope_decisions":
            return [
                {
                    **item.get("decision", {}),
                    "created_at": item.get("created_at"),
                    "created_by": item.get("created_by"),
                    "task_id": item.get("task_id"),
                    "target": item.get("request", {}).get("target"),
                    "requested_action": item.get("request", {}).get("action"),
                }
                for item in rows
            ]
        if page_id == "scope":
            return [
                {
                    **item.get("policy", {}),
                    "created_by": item.get("created_by"),
                    "change_reason": item.get("change_reason"),
                    "created_at": item.get("created_at"),
                }
                for item in rows
            ]
        if page_id == "assets":
            return [
                {
                    **item.get("asset", {}),
                    "first_seen": item.get("first_seen"),
                    "last_seen": item.get("last_seen"),
                    "observation_count": item.get("observation_count"),
                }
                for item in rows
            ]
        if page_id == "findings":
            return [
                {
                    **item.get("finding", {}),
                    "finding_id": item.get("finding_id"),
                    "status": item.get("status"),
                    "occurrence_count": item.get("occurrence_count"),
                    "last_seen": item.get("last_seen"),
                }
                for item in rows
            ]
        if page_id == "recommendations":
            return [
                {
                    **item.get("recommendation", {}),
                    "recommendation_id": item.get("recommendation_id"),
                    "status": item.get("status"),
                    "occurrence_count": item.get("occurrence_count"),
                    "priority": item.get("recommendation", {}).get("priority"),
                }
                for item in rows
            ]
        return rows

    def _render(self, page_id: str, rows: list[dict[str, Any]]) -> None:
        table = self._tables.get(page_id)
        if table is None:
            return
        if not rows:
            table.clear()
            table.setRowCount(0)
            table.setColumnCount(0)
            return
        columns = self._columns(page_id, rows)
        table.clear()
        table.setColumnCount(len(columns))
        table.setHorizontalHeaderLabels([label for label, _key in columns])
        table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            for column_index, (_label, key) in enumerate(columns):
                value: Any = row
                for part in key.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if isinstance(value, (dict, list)):
                    text = json.dumps(value, ensure_ascii=False)
                else:
                    text = "" if value is None else str(value)
                table.setItem(row_index, column_index, QTableWidgetItem(text))
        table.resizeColumnsToContents()
        table.horizontalHeader().setStretchLastSection(True)

    @staticmethod
    def _columns(
        page_id: str, rows: list[dict[str, Any]]
    ) -> list[tuple[str, str]]:
        definitions = {
            "projects": [
                ("Name", "name"), ("Status", "status"), ("Project ID", "project_id")
            ],
            "engagements": [
                ("Name", "name"), ("Status", "status"), ("Mode", "operating_mode"),
                ("Scope", "scope_mode"), ("Engagement ID", "engagement_id")
            ],
            "evidence": [
                ("Task ID", "task_id"), ("Artifact ID", "artifact_id"),
                ("Name", "name"), ("Type", "media_type"),
                ("Size (bytes)", "size_bytes"), ("SHA-256", "sha256"),
                ("Created at", "created_at"), ("Created by", "created_by"),
            ],
            "scope_decisions": [
                ("Allowed", "allowed"), ("Target", "target"),
                ("Action", "action"), ("Reason", "reason"),
                ("Policy version", "policy_version"), ("Scope mode", "scope_mode"),
                ("Created at", "created_at"), ("Actor", "created_by"),
                ("Task ID", "task_id"), ("Decision ID", "decision_id"),
            ],
            "scope": [
                ("Version", "version"), ("Policy mode", "mode"),
                ("Inclusions", "inclusions"), ("Exclusions", "exclusions"),
                ("Permitted actions", "permitted_actions"),
                ("Valid from", "valid_from"), ("Valid until", "valid_until"),
                ("Created by", "created_by"), ("Change reason", "change_reason"),
            ],
            "assets": [
                ("Type", "asset_type"), ("Asset", "canonical_value"),
                ("Display name", "display_name"), ("Observations", "observation_count"),
                ("Last seen", "last_seen"), ("Asset ID", "asset_id")
            ],
            "findings": [
                ("Status", "status"), ("Severity", "severity"), ("Title", "title"),
                ("Host", "host"), ("Port", "port"), ("Finding ID", "finding_id"),
                ("Occurrences", "occurrence_count")
            ],
            "recommendations": [
                ("Status", "status"), ("Priority", "priority"),
                ("Objective", "objective"), ("Target", "target"),
                ("Occurrences", "occurrence_count"),
                ("KB articles", "knowledge_base_refs"),
                ("Recommendation ID", "recommendation_id")
            ],
            "tasks": [
                ("Type", "task_type"), ("Target", "target"), ("Tool", "tool_id"),
                ("Status", "status"), ("Task ID", "task_id")
            ],
            "reports": [
                ("Created", "created_at"), ("Parser", "parser"),
                ("Services", "service_count"), ("Findings", "finding_count"),
                ("CVEs", "vulnerability_count"), ("Report ID", "id")
            ],
            "timeline": [
                ("When", "occurred_at"), ("Event", "event_type"),
                ("Summary", "summary"), ("Actor", "actor"),
                ("Entity", "entity_id")
            ],
            "tools": [
                ("Tool", "display_name"), ("ID", "tool_id"),
                ("Maturity", "integration_level"), ("Domains", "domains"),
                ("Adapter", "execution_adapter")
            ],
        }
        configured = definitions.get(page_id, [])
        if configured and any(
            key.split(".")[0] in row for _label, key in configured for row in rows
        ):
            return configured
        return [(key.replace("_", " ").title(), key) for key in rows[0]]

    @staticmethod
    def _engagement_payload(
        *,
        name: str,
        objective: str,
        assessment_profile: str,
        operating_mode: str,
        scope_mode: str,
        execution_impact_profile: str,
    ) -> dict[str, str]:
        """Build the API payload from the explicit engagement setup choices."""
        return {
            "name": name.strip(),
            "objective": objective.strip(),
            "assessment_profile": assessment_profile,
            "operating_mode": operating_mode,
            "scope_mode": scope_mode,
            "execution_impact_profile": execution_impact_profile,
        }

    def _create_project_dialog(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Create project")
        dialog.setMinimumWidth(440)
        layout = QFormLayout(dialog)
        name = QLineEdit()
        name.setPlaceholderText("e.g. Corporate infrastructure assessment")
        description = QTextEdit()
        description.setPlaceholderText("Purpose, environment and project notes")
        description.setFixedHeight(100)
        layout.addRow("Project name", name)
        layout.addRow("Description", description)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if not name.text().strip():
            QMessageBox.information(self, "Create project", "Enter a project name.")
            return
        self._request(
            "POST",
            "/v1/projects",
            lambda _result: self.load_projects(),
            payload={
                "name": name.text().strip(),
                "description": description.toPlainText().strip() or None,
            },
        )

    def _create_engagement_dialog(self) -> None:
        if not self.project_id:
            QMessageBox.information(
                self, "Create engagement", "Select or create a project first."
            )
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("New assessment engagement")
        self._fit_dialog_to_screen(
            dialog, preferred_width=680, preferred_height=700
        )
        dialog_layout = QVBoxLayout(dialog)
        scroll = QScrollArea(dialog)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        form_content = QWidget()
        layout = QFormLayout(form_content)
        layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        scroll.setWidget(form_content)
        dialog_layout.addWidget(scroll, 1)

        name = QLineEdit()
        name.setObjectName("engagementName")
        name.setPlaceholderText("e.g. External perimeter assessment")
        objective = QTextEdit()
        objective.setObjectName("engagementObjective")
        objective.setPlaceholderText(
            "What should be assessed and what outcomes are expected?"
        )
        objective.setFixedHeight(90)

        profile = QComboBox()
        profile.setObjectName("engagementProfile")
        profile.addItem("Black box — no internal knowledge", "black_box")
        profile.addItem("Gray box — limited internal knowledge", "gray_box")
        profile.addItem("White box — full internal knowledge", "white_box")
        profile.addItem("Mixed — different knowledge levels", "mixed")

        mode = QComboBox()
        mode.setObjectName("engagementOperatingMode")
        mode.addItem("Manual — operator starts each task", "manual")
        mode.addItem("Assisted — tasks require approval", "assisted")
        mode.addItem("Automated — policy-controlled dispatch", "automated")

        scope_mode = QComboBox()
        scope_mode.setObjectName("engagementScopeMode")
        scope_mode.addItem("Scoped — enforce configured target boundaries", "scoped")
        scope_mode.addItem("Unscoped — no Scope allowlist boundary", "unscoped")

        impact = QComboBox()
        impact.setObjectName("engagementImpactProfile")
        impact.addItem("Passive", "passive")
        impact.addItem("Low impact", "low_impact")
        impact.addItem("Active", "active")
        impact.addItem("Intrusive", "intrusive")

        layout.addRow("Engagement name", name)
        layout.addRow("Objective", objective)
        layout.addRow("Assessment profile", profile)
        layout.addRow("Operating mode", mode)
        layout.addRow("Scope mode", scope_mode)
        layout.addRow("Execution impact ceiling", impact)

        hint = QLabel(
            "Scope mode is a technical target boundary, not a legal authorization. "
            "Scoped engagements need a separately configured Scope policy before "
            "targeted tasks can run. Unscoped skips only Scope allowlist matching; "
            "execution-impact limits and task controls still apply."
        )
        hint.setWordWrap(True)
        hint.setObjectName("pageSubtitle")
        layout.addRow(hint)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        dialog_layout.addWidget(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if not name.text().strip():
            QMessageBox.information(
                self, "Create engagement", "Enter an engagement name."
            )
            return

        payload = self._engagement_payload(
            name=name.text(),
            objective=objective.toPlainText(),
            assessment_profile=str(profile.currentData()),
            operating_mode=str(mode.currentData()),
            scope_mode=str(scope_mode.currentData()),
            execution_impact_profile=str(impact.currentData()),
        )
        self._request(
            "POST",
            f"/v1/projects/{self.project_id}/engagements",
            lambda result: self._engagement_created(result),
            payload=payload,
        )

    def _engagement_created(self, result: dict[str, Any]) -> None:
        self.engagement_id = result.get("engagement_id")
        self.load_engagements()

    @staticmethod
    def _parse_scope_rules(value: str) -> list[dict[str, str]]:
        """Parse one target rule per line using the explicit kind:value format."""
        rules: list[dict[str, str]] = []
        for line_number, raw_line in enumerate(value.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            kind, separator, target = line.partition(":")
            if not separator or kind not in {"ip", "cidr", "hostname", "domain"}:
                raise ValueError(
                    f"Scope rule line {line_number} must use kind:value "
                    "(ip, cidr, hostname, or domain)."
                )
            if not target.strip():
                raise ValueError(f"Scope rule line {line_number} has no target.")
            rules.append({"kind": kind, "value": target.strip()})
        return rules

    def _create_scope_policy_dialog(self) -> None:
        if not self.engagement_id:
            return
        if self._engagement_scope_modes.get(self.engagement_id, "scoped") != "scoped":
            QMessageBox.information(
                self,
                "Scope Manager",
                "This Engagement is Unscoped. Scope target allowlists are not "
                "applied in that mode. Create a Scoped Engagement to configure "
                "and enforce an allowlist.",
            )
            return

        dialog = QDialog(self)
        dialog.setWindowTitle("Create Scope policy version")
        self._fit_dialog_to_screen(
            dialog, preferred_width=700, preferred_height=680
        )
        dialog_layout = QVBoxLayout(dialog)
        scroll = QScrollArea(dialog)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        form_content = QWidget()
        layout = QFormLayout(form_content)
        layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        scroll.setWidget(form_content)
        dialog_layout.addWidget(scroll, 1)

        policy_mode = QComboBox()
        policy_mode.addItem("Explicit target allowlist", "explicit")
        policy_mode.addItem("Unrestricted targets (recorded reason)", "unrestricted_targets")
        inclusions = QPlainTextEdit()
        inclusions.setPlaceholderText(
            "One target per line, for example:\n"
            "ip:192.168.1.10\n"
            "cidr:10.20.0.0/16\n"
            "domain:example.test"
        )
        inclusions.setFixedHeight(105)
        exclusions = QPlainTextEdit()
        exclusions.setPlaceholderText(
            "Optional exclusions, one target per line:\n"
            "ip:192.168.1.15\n"
            "cidr:10.20.4.0/24"
        )
        exclusions.setFixedHeight(85)
        unrestricted_reason = QLineEdit()
        unrestricted_reason.setPlaceholderText(
            "Required only for unrestricted target policy"
        )

        action_values = (
            "passive_collection",
            "low_impact_discovery",
            "active_scanning",
            "authenticated_checks",
            "diagnostic_validation",
            "exploit_execution",
            "post_access_research",
            "persistence_validation",
            "lateral_movement_validation",
            "cleanup",
        )
        action_labels = {
            "passive_collection": "Passive collection",
            "low_impact_discovery": "Low-impact discovery",
            "active_scanning": "Active scanning",
            "authenticated_checks": "Authenticated checks",
            "diagnostic_validation": "Diagnostic validation",
            "exploit_execution": "Exploit execution",
            "post_access_research": "Post-access research",
            "persistence_validation": "Persistence validation",
            "lateral_movement_validation": "Lateral movement validation",
            "cleanup": "Cleanup",
        }
        action_checks: dict[str, QCheckBox] = {}
        action_container = QWidget()
        action_layout = QVBoxLayout(action_container)
        action_layout.setContentsMargins(0, 0, 0, 0)
        for action in action_values:
            check = QCheckBox(action_labels[action])
            action_checks[action] = check
            action_layout.addWidget(check)

        valid_from = QDateTimeEdit(QDateTime.currentDateTimeUtc())
        valid_from.setDisplayFormat("yyyy-MM-dd HH:mm 'UTC'")
        valid_from.setTimeSpec(Qt.TimeSpec.UTC)
        valid_from.setCalendarPopup(True)
        valid_until = QDateTimeEdit(QDateTime.currentDateTimeUtc().addDays(30))
        valid_until.setDisplayFormat("yyyy-MM-dd HH:mm 'UTC'")
        valid_until.setTimeSpec(Qt.TimeSpec.UTC)
        valid_until.setCalendarPopup(True)
        change_reason = QLineEdit()
        change_reason.setPlaceholderText("Why is this Scope policy being created?")
        actor = QLineEdit("desktop-user")

        layout.addRow("Policy type", policy_mode)
        layout.addRow("Included targets", inclusions)
        layout.addRow("Excluded targets", exclusions)
        layout.addRow("Unrestricted reason", unrestricted_reason)
        layout.addRow("Permitted action categories", action_container)
        layout.addRow("Valid from", valid_from)
        layout.addRow("Valid until", valid_until)
        layout.addRow("Change reason", change_reason)
        layout.addRow("Recorded actor", actor)
        note = QLabel(
            "Rules are technical target boundaries. They do not represent legal "
            "authorization. Action categories are separately constrained by the "
            "Engagement execution-impact ceiling and task controls."
        )
        note.setWordWrap(True)
        note.setObjectName("pageSubtitle")
        layout.addRow(note)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        dialog_layout.addWidget(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        try:
            inclusion_rules = self._parse_scope_rules(inclusions.toPlainText())
            exclusion_rules = self._parse_scope_rules(exclusions.toPlainText())
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Scope rules", str(exc))
            return
        selected_actions = [
            action for action, check in action_checks.items() if check.isChecked()
        ]
        if not selected_actions:
            QMessageBox.information(
                self, "Scope policy", "Select at least one permitted action category."
            )
            return
        if policy_mode.currentData() == "explicit" and not inclusion_rules:
            QMessageBox.information(
                self, "Scope policy", "Explicit policy requires at least one inclusion."
            )
            return
        if valid_until.dateTime() <= valid_from.dateTime():
            QMessageBox.information(
                self, "Scope policy", "Valid-until must be later than valid-from."
            )
            return
        if not change_reason.text().strip() or not actor.text().strip():
            QMessageBox.information(
                self, "Scope policy", "Change reason and recorded actor are required."
            )
            return

        payload: dict[str, object] = {
            "mode": str(policy_mode.currentData()),
            "inclusions": inclusion_rules,
            "exclusions": exclusion_rules,
            "permitted_actions": selected_actions,
            "valid_from": valid_from.dateTime().toString(Qt.DateFormat.ISODate),
            "valid_until": valid_until.dateTime().toString(Qt.DateFormat.ISODate),
            "created_by": actor.text().strip(),
            "change_reason": change_reason.text().strip(),
        }
        if policy_mode.currentData() == "unrestricted_targets":
            if not unrestricted_reason.text().strip():
                QMessageBox.information(
                    self,
                    "Scope policy",
                    "An unrestricted target policy requires a recorded reason.",
                )
                return
            payload["unrestricted_reason"] = unrestricted_reason.text().strip()

        self._request(
            "POST",
            f"/v1/engagements/{self.engagement_id}/scope",
            lambda _result: self.load_current_page(),
            payload=payload,
        )

    def create_current_item(self) -> None:
        if self.current_page == "projects":
            self._create_project_dialog()
        elif self.current_page == "scope":
            self._create_scope_policy_dialog()
        elif self.current_page == "engagements":
            self._create_engagement_dialog()
        elif self.current_page == "assets" and self.engagement_id:
            asset_type, accepted = QInputDialog.getItem(
                self,
                "Add asset",
                "Asset type:",
                [
                    "ip_address", "hostname", "domain", "network",
                    "url", "application", "cloud_resource", "device",
                ],
                0,
                False,
            )
            if not accepted:
                return
            value, value_accepted = QInputDialog.getText(
                self, "Add asset", "Asset value:"
            )
            if not value_accepted or not value.strip():
                return
            self._request(
                "POST",
                f"/v1/engagements/{self.engagement_id}/assets",
                lambda _result: self.load_current_page(),
                payload={
                    "asset_type": asset_type,
                    "value": value.strip(),
                    "source": "gui_manual",
                    "created_by": "desktop-user",
                },
            )
        elif self.current_page == "tasks" and self.engagement_id:
            task_type, accepted = QInputDialog.getText(
                self, "New task", "Task type:", text="network_discovery"
            )
            if not accepted or not task_type.strip():
                return
            target, accepted = QInputDialog.getText(
                self, "New task", "Target (IP or hostname):"
            )
            if not accepted or not target.strip():
                return
            action, accepted = QInputDialog.getItem(
                self,
                "New task",
                "Action category:",
                [
                    "passive_collection", "low_impact_discovery", "active_scanning",
                    "authenticated_checks", "diagnostic_validation",
                ],
                2,
                False,
            )
            if not accepted:
                return
            tool_id, accepted = QInputDialog.getText(
                self, "New task", "Tool ID:", text="nmap"
            )
            if not accepted or not tool_id.strip():
                return
            self._request(
                "POST",
                f"/v1/engagements/{self.engagement_id}/tasks",
                lambda _result: self.load_current_page(),
                payload={
                    "task_type": task_type.strip(),
                    "target": target.strip(),
                    "action": action,
                    "tool_id": tool_id.strip(),
                    "idempotency_key": str(uuid4()),
                    "created_by": "desktop-user",
                    "input_data": {"profile": "quick_tcp", "enrich": True},
                },
            )

    def _download_request(
        self, path: str, destination: str, callback: Callable[[Any], None]
    ) -> None:
        worker = _ApiWorker(
            partial(self.api.download_to_file, path, destination)
        )
        self._workers.add(worker)

        def completed(result: Any) -> None:
            self._workers.discard(worker)
            callback(result)

        def failed(message: str) -> None:
            self._workers.discard(worker)
            self.connection_label.setText("API error")
            QMessageBox.warning(self, "Evidence download", message)

        worker.signals.finished.connect(completed)
        worker.signals.failed.connect(failed)
        self.pool.start(worker)



    def show_selected_details(self) -> None:
        """Open the detail workspace for the selected task or asset."""
        if self.current_page == "engagements":
            self.show_selected_engagement_details()
        elif self.current_page == "tasks":
            self.show_selected_task_details()
        elif self.current_page == "assets":
            self.show_selected_asset_details()
        elif self.current_page == "findings":
            self.show_selected_finding_details()



    def show_selected_engagement_details(self) -> None:
        """Show persisted engagement setup and versioned Scope policy history."""
        if self.current_page != "engagements":
            return
        table = self._tables["engagements"]
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(
                self, "Engagement details", "Select an engagement first."
            )
            return
        engagement_item = table.item(row, 4)
        if engagement_item is None or not engagement_item.text():
            return
        engagement_id = engagement_item.text()
        active_dialog = getattr(self, "_active_engagement_dialog", None)
        if active_dialog is not None:
            active_dialog.close()

        dialog = QDialog(self)
        dialog.setWindowTitle("Engagement details")
        self._fit_dialog_to_screen(dialog, preferred_width=900, preferred_height=680)
        layout = QVBoxLayout(dialog)
        heading = QLabel("Engagement " + engagement_id)
        heading.setWordWrap(True)
        heading.setObjectName("pageSubtitle")
        layout.addWidget(heading)

        tabs = QTabWidget()
        configuration_view = QPlainTextEdit()
        configuration_view.setObjectName("engagementConfigurationView")
        configuration_view.setReadOnly(True)
        scope_history_view = QPlainTextEdit()
        scope_history_view.setObjectName("engagementScopeHistoryView")
        scope_history_view.setReadOnly(True)
        tabs.addTab(configuration_view, "Assessment configuration")
        tabs.addTab(scope_history_view, "Scope policy history")
        layout.addWidget(tabs, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        self._active_engagement_dialog = dialog
        dialog.finished.connect(
            lambda _result: setattr(self, "_active_engagement_dialog", None)
        )
        dialog.show()

        def show_configuration(result: dict[str, Any]) -> None:
            configuration_view.setPlainText(
                json.dumps(result, ensure_ascii=False, indent=2)
            )

        def show_scope_history(result: dict[str, Any]) -> None:
            history = result.get("history", [])
            scope_history_view.setPlainText(
                json.dumps(history, ensure_ascii=False, indent=2)
                if history else "No Scope policy versions have been configured."
            )

        self._request(
            "GET",
            f"/v1/engagements/{engagement_id}",
            show_configuration,
        )
        self._request(
            "GET",
            f"/v1/engagements/{engagement_id}/scope/history",
            show_scope_history,
        )

    def show_selected_finding_details(self) -> None:
        """Show one engagement finding and its append-only analyst event history."""
        if self.current_page != "findings" or not self.engagement_id:
            return
        table = self._tables["findings"]
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Finding details", "Select a finding first.")
            return
        finding_item = table.item(row, 5)
        if finding_item is None or not finding_item.text():
            return
        finding_id = finding_item.text()
        active_dialog = getattr(self, "_active_finding_dialog", None)
        if active_dialog is not None:
            active_dialog.close()

        dialog = QDialog(self)
        dialog.setWindowTitle("Finding details")
        self._fit_dialog_to_screen(dialog, preferred_width=960, preferred_height=700)
        layout = QVBoxLayout(dialog)
        heading = QLabel("Finding " + finding_id)
        heading.setWordWrap(True)
        heading.setObjectName("pageSubtitle")
        layout.addWidget(heading)

        tabs = QTabWidget()
        finding_view = QPlainTextEdit()
        finding_view.setObjectName("findingRecordView")
        finding_view.setReadOnly(True)
        events_table = QTableWidget()
        events_table.setObjectName("findingEventsTable")
        events_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        events_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        events_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        tabs.addTab(finding_view, "Finding record")
        tabs.addTab(events_table, "Analyst history")
        layout.addWidget(tabs, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        self._active_finding_dialog = dialog
        dialog.finished.connect(
            lambda _result: setattr(self, "_active_finding_dialog", None)
        )
        dialog.show()

        def show_findings(result: dict[str, Any]) -> None:
            finding = next(
                (
                    item for item in result.get("findings", [])
                    if item.get("finding_id") == finding_id
                ),
                None,
            )
            finding_view.setPlainText(
                json.dumps(finding, ensure_ascii=False, indent=2)
                if finding is not None else "Finding is no longer present in this engagement."
            )

        def show_events(result: dict[str, Any]) -> None:
            events = result.get("events", [])
            columns = (
                ("When", "created_at"),
                ("Status", "to_status"),
                ("Actor", "actor"),
                ("Note", "note"),
            )
            events_table.setColumnCount(len(columns))
            events_table.setHorizontalHeaderLabels(
                [label for label, _key in columns]
            )
            events_table.setRowCount(len(events))
            for event_row, event in enumerate(events):
                for column, (_label, key) in enumerate(columns):
                    value = event.get(key)
                    events_table.setItem(
                        event_row,
                        column,
                        QTableWidgetItem("" if value is None else str(value)),
                    )
            events_table.resizeColumnsToContents()
            events_table.horizontalHeader().setStretchLastSection(True)

        self._request(
            "GET",
            f"/v1/engagements/{self.engagement_id}/findings",
            show_findings,
        )
        self._request(
            "GET",
            f"/v1/engagements/{self.engagement_id}/findings/{finding_id}/events",
            show_events,
        )

    def show_selected_asset_details(self) -> None:
        """Show one engagement-linked asset and its append-only observation history."""
        if self.current_page != "assets" or not self.engagement_id:
            return
        table = self._tables["assets"]
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Asset details", "Select an asset first.")
            return
        asset_item = table.item(row, 5)
        if asset_item is None or not asset_item.text():
            return
        asset_id = asset_item.text()
        active_dialog = getattr(self, "_active_asset_dialog", None)
        if active_dialog is not None:
            active_dialog.close()

        dialog = QDialog(self)
        dialog.setWindowTitle("Asset details")
        self._fit_dialog_to_screen(dialog, preferred_width=960, preferred_height=700)
        layout = QVBoxLayout(dialog)
        heading = QLabel("Asset " + asset_id)
        heading.setWordWrap(True)
        heading.setObjectName("pageSubtitle")
        layout.addWidget(heading)

        tabs = QTabWidget()
        identity_view = QPlainTextEdit()
        identity_view.setObjectName("assetIdentityView")
        identity_view.setReadOnly(True)
        observations_table = QTableWidget()
        observations_table.setObjectName("assetObservationsTable")
        observations_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        observations_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        observations_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        tabs.addTab(identity_view, "Asset identity")
        tabs.addTab(observations_table, "Observation history")
        layout.addWidget(tabs, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        self._active_asset_dialog = dialog
        dialog.finished.connect(
            lambda _result: setattr(self, "_active_asset_dialog", None)
        )
        dialog.show()

        def show_asset(result: dict[str, Any]) -> None:
            identity_view.setPlainText(
                json.dumps(result, ensure_ascii=False, indent=2)
            )

        def show_observations(result: dict[str, Any]) -> None:
            observations = result.get("observations", [])
            columns = (
                ("Observed at", "observed_at"),
                ("Source", "source"),
                ("Source reference", "source_ref"),
                ("Confidence", "confidence"),
                ("Details", "details"),
                ("Created at", "created_at"),
                ("Created by", "created_by"),
            )
            observations_table.setColumnCount(len(columns))
            observations_table.setHorizontalHeaderLabels(
                [label for label, _key in columns]
            )
            observations_table.setRowCount(len(observations))
            for observation_row, observation in enumerate(observations):
                for column, (_label, key) in enumerate(columns):
                    value = observation.get(key)
                    if isinstance(value, (dict, list)):
                        value = json.dumps(value, ensure_ascii=False)
                    observations_table.setItem(
                        observation_row,
                        column,
                        QTableWidgetItem("" if value is None else str(value)),
                    )
            observations_table.resizeColumnsToContents()
            observations_table.horizontalHeader().setStretchLastSection(True)

        self._request(
            "GET",
            f"/v1/engagements/{self.engagement_id}/assets/{asset_id}",
            show_asset,
        )
        self._request(
            "GET",
            f"/v1/engagements/{self.engagement_id}/assets/{asset_id}/observations",
            show_observations,
        )

    def show_selected_task_details(self) -> None:
        """Open an asynchronous task detail view with lifecycle and artifact history."""
        if self.current_page != "tasks":
            return
        table = self._tables["tasks"]
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(self, "Task details", "Select a task first.")
            return
        task_item = table.item(row, 4)
        if task_item is None or not task_item.text():
            return
        task_id = task_item.text()

        active_dialog = getattr(self, "_active_task_dialog", None)
        if active_dialog is not None:
            active_dialog.close()

        dialog = QDialog(self)
        dialog.setWindowTitle("Task details")
        self._fit_dialog_to_screen(
            dialog, preferred_width=960, preferred_height=720
        )
        layout = QVBoxLayout(dialog)
        heading = QLabel(f"Task {task_id}")
        heading.setWordWrap(True)
        heading.setObjectName("pageSubtitle")
        layout.addWidget(heading)

        tabs = QTabWidget()
        details_view = QPlainTextEdit()
        details_view.setObjectName("taskDetailsView")
        details_view.setReadOnly(True)
        details_view.setPlaceholderText("Loading task state…")
        events_view = QPlainTextEdit()
        events_view.setObjectName("taskEventsView")
        events_view.setReadOnly(True)
        events_view.setPlaceholderText("Loading lifecycle events…")
        artifacts_table = QTableWidget()
        artifacts_table.setObjectName("taskArtifactsTable")
        artifacts_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        artifacts_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        artifacts_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        tabs.addTab(details_view, "Task state")
        tabs.addTab(events_view, "Lifecycle events")
        tabs.addTab(artifacts_table, "Artifacts")
        layout.addWidget(tabs, 1)

        task_status = QLabel("Loading task status…")
        task_status.setObjectName("taskStatusLabel")
        layout.addWidget(task_status)
        task_actions = QHBoxLayout()
        action_buttons: dict[str, QPushButton] = {}
        for action, label in (
            ("operator_start", "Start"),
            ("approve", "Approve"),
            ("retry", "Retry"),
            ("cancel", "Cancel"),
        ):
            action_button = QPushButton(label)
            action_button.setObjectName(f"taskAction_{action}")
            action_button.setVisible(False)
            action_button.clicked.connect(
                lambda _checked=False, selected_action=action: perform_action(
                    selected_action
                )
            )
            task_actions.addWidget(action_button)
            action_buttons[action] = action_button
        task_actions.addStretch(1)
        refresh_button = QPushButton("Refresh details")
        refresh_button.clicked.connect(lambda: load_details())
        task_actions.addWidget(refresh_button)
        layout.addLayout(task_actions)

        hint = QLabel(
            "Artifacts are immutable task evidence. Use the Evidence workspace to "
            "download and verify their stored SHA-256 hashes."
        )
        hint.setWordWrap(True)
        hint.setObjectName("pageSubtitle")
        layout.addWidget(hint)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)

        self._active_task_dialog = dialog
        dialog.finished.connect(
            lambda _result: setattr(self, "_active_task_dialog", None)
        )
        dialog.show()

        def update_task_actions(task: dict[str, Any]) -> None:
            status = str(task.get("status", "unknown"))
            attempt = int(task.get("attempt", 0))
            task_status.setText(
                f"Status: {status} · Attempt: {attempt}"
            )
            allowed_actions = {
                "awaiting_operator": {"operator_start", "cancel"},
                "awaiting_approval": {"approve", "cancel"},
                "queued": {"cancel"},
                "running": {"cancel"},
                "failed": {"retry", "cancel"},
                "blocked": {"retry", "cancel"},
            }.get(status, set())
            for action, button in action_buttons.items():
                button.setVisible(action in allowed_actions)

        def show_task(result: dict[str, Any]) -> None:
            details_view.setPlainText(
                json.dumps(result, ensure_ascii=False, indent=2)
            )
            update_task_actions(result)

        def load_details() -> None:
            self._request("GET", f"/v1/tasks/{task_id}", show_task)
            self._request("GET", f"/v1/tasks/{task_id}/events", show_events)
            self._request("GET", f"/v1/tasks/{task_id}/artifacts", show_artifacts)

        def perform_action(action: str) -> None:
            for button in action_buttons.values():
                button.setEnabled(False)
            self._request(
                "POST",
                f"/v1/tasks/{task_id}/transition",
                lambda _result: load_details(),
                payload={"action": action, "actor": "desktop-user"},
            )

        def show_events(result: dict[str, Any]) -> None:
            events = result.get("events", [])
            events_view.setPlainText(
                "\\n".join(
                    " | ".join(
                        str(value)
                        for value in (
                            item.get("created_at"),
                            item.get("event_type"),
                            item.get("actor"),
                            json.dumps(item.get("payload", {}), ensure_ascii=False),
                        )
                        if value
                    )
                    for item in events
                ) or "No lifecycle events recorded."
            )

        def show_artifacts(result: dict[str, Any]) -> None:
            artifacts = result.get("artifacts", [])
            columns = (
                ("Artifact ID", "artifact_id"),
                ("Name", "name"),
                ("Type", "media_type"),
                ("Size", "size_bytes"),
                ("SHA-256", "sha256"),
                ("Created at", "created_at"),
            )
            artifacts_table.setColumnCount(len(columns))
            artifacts_table.setHorizontalHeaderLabels(
                [label for label, _key in columns]
            )
            artifacts_table.setRowCount(len(artifacts))
            for artifact_row, artifact in enumerate(artifacts):
                for column, (_label, key) in enumerate(columns):
                    value = artifact.get(key)
                    artifacts_table.setItem(
                        artifact_row,
                        column,
                        QTableWidgetItem("" if value is None else str(value)),
                    )
            artifacts_table.resizeColumnsToContents()
            artifacts_table.horizontalHeader().setStretchLastSection(True)

        load_details()

    def download_selected_evidence(self) -> None:
        if self.current_page != "evidence" or not self.engagement_id:
            return
        table = self._tables["evidence"]
        row = table.currentRow()
        if row < 0:
            QMessageBox.information(
                self, "Evidence", "Select an artifact to download first."
            )
            return
        task_item = table.item(row, 0)
        artifact_item = table.item(row, 1)
        name_item = table.item(row, 2)
        if (
            task_item is None
            or artifact_item is None
            or name_item is None
            or not task_item.text()
            or not artifact_item.text()
        ):
            return
        destination, _selected_filter = QFileDialog.getSaveFileName(
            self, "Save evidence artifact", name_item.text()
        )
        if not destination:
            return
        path = (
            f"/v1/tasks/{task_item.text()}/artifacts/{artifact_item.text()}"
        )
        self._download_request(
            path,
            destination,
            lambda result: QMessageBox.information(
                self,
                "Evidence downloaded",
                (
                    f"Saved: {result['path']}\n"
                    f"Size: {result['size_bytes']} bytes\n"
                    f"SHA-256: {result.get('sha256') or 'not supplied'}"
                ),
            ),
        )

    def configure_selected_tool(self) -> None:
        """Open the schema-driven editor for the selected shared tool profile."""
        table = self._tables.get("tools")
        row = table.currentRow() if table is not None else -1
        if row < 0 or table is None:
            QMessageBox.information(self, "Tool profile", "Select a tool first.")
            return
        tool_item = table.item(row, 1)
        if tool_item is None:
            return
        tool_id = tool_item.text().strip()
        self._request(
            "GET",
            f"/v1/tools/{tool_id}/profile",
            self._show_tool_profile_dialog,
        )

    def _show_tool_profile_dialog(self, payload: dict[str, object]) -> None:
        capability = payload.get("capability")
        if not isinstance(capability, dict):
            QMessageBox.warning(self, "Tool profile", "Tool capability data is unavailable.")
            return
        tool_id = str(capability.get("tool_id", ""))
        options = capability.get("options", [])
        if not tool_id or not isinstance(options, list):
            QMessageBox.warning(self, "Tool profile", "Tool option schema is invalid.")
            return

        dialog = QDialog(self)
        dialog.setWindowTitle(f"Configure {tool_id} — shared tool profile")
        dialog.resize(920, 760)
        root = QVBoxLayout(dialog)
        scroll = QScrollArea(dialog)
        scroll.setWidgetResizable(True)
        option_host = QWidget(scroll)
        form = QFormLayout(option_host)
        widgets: dict[str, tuple[QWidget, str]] = {}

        for option in options:
            if not isinstance(option, dict):
                continue
            key = str(option.get("key", "")).strip()
            if not key:
                continue
            value_type = str(option.get("value_type", "string"))
            description = str(option.get("description", ""))
            flag = str(option.get("flag", "")).strip()
            label = f"{key}  {flag}".strip()
            if value_type == "boolean":
                widget: QWidget = QComboBox()
                widget.addItem("Use adapter default", None)
                widget.addItem("Enabled", True)
                widget.addItem("Disabled", False)
            elif value_type == "enum":
                widget = QComboBox()
                widget.addItem("Use adapter default", None)
                for choice in option.get("choices", []):
                    widget.addItem(str(choice), choice)
            elif key == "additional_args":
                widget = QPlainTextEdit()
                widget.setMinimumHeight(90)
                widget.setPlaceholderText(
                    'JSON string array, e.g. ["--scan-delay", "250ms"]'
                )
            else:
                widget = QLineEdit()
                default = option.get("default")
                if default is not None:
                    widget.setPlaceholderText(f"Adapter default: {default}")
                if value_type == "integer":
                    minimum = option.get("minimum")
                    maximum = option.get("maximum")
                    if minimum is not None or maximum is not None:
                        widget.setToolTip(
                            f"Valid range: {minimum if minimum is not None else '−∞'}"
                            f" to {maximum if maximum is not None else '∞'}"
                        )
            widget.setToolTip(description)
            form.addRow(QLabel(label), widget)
            widgets[key] = (widget, value_type)

        if not widgets:
            form.addRow(QLabel("This tool has no configurable options."), QLabel(""))
        scroll.setWidget(option_host)
        root.addWidget(scroll, 1)

        preset_group = QGroupBox("Named presets", dialog)
        preset_layout = QVBoxLayout(preset_group)
        preset_row = QHBoxLayout()
        preset_select = QComboBox(preset_group)
        preset_name = QLineEdit(preset_group)
        preset_name.setPlaceholderText("New preset name")
        preset_row.addWidget(preset_select, 2)
        preset_row.addWidget(preset_name, 2)
        preset_layout.addLayout(preset_row)
        preset_buttons = QHBoxLayout()
        save_preset_button = QPushButton("Save preset", preset_group)
        activate_preset_button = QPushButton("Activate preset", preset_group)
        delete_preset_button = QPushButton("Delete preset", preset_group)
        preset_buttons.addWidget(save_preset_button)
        preset_buttons.addWidget(activate_preset_button)
        preset_buttons.addWidget(delete_preset_button)
        preset_layout.addLayout(preset_buttons)
        root.addWidget(preset_group)

        def collect_options() -> dict[str, object] | None:
            collected: dict[str, object] = {}
            for key, (widget, value_type) in widgets.items():
                if isinstance(widget, QComboBox):
                    value = widget.currentData()
                    if value is not None:
                        collected[key] = value
                elif isinstance(widget, QPlainTextEdit):
                    value = widget.toPlainText()
                    if value.strip():
                        collected[key] = value
                elif isinstance(widget, QLineEdit):
                    value = widget.text().strip()
                    if not value:
                        continue
                    if value_type == "integer":
                        try:
                            collected[key] = int(value)
                        except ValueError:
                            QMessageBox.warning(
                                dialog, "Tool profile", f"{key} must be an integer."
                            )
                            return None
                    else:
                        collected[key] = value
            return collected

        def apply_profile(values: object) -> None:
            if not isinstance(values, dict):
                return
            for key, (widget, _value_type) in widgets.items():
                value = values.get(key)
                if isinstance(widget, QComboBox):
                    index = widget.findData(value)
                    widget.setCurrentIndex(index if index >= 0 else 0)
                elif isinstance(widget, QPlainTextEdit):
                    widget.setPlainText(str(value) if value is not None else "")
                elif isinstance(widget, QLineEdit):
                    widget.setText(str(value) if value is not None else "")

        def reload_presets(values: object, selected: str | None = None) -> None:
            preset_select.clear()
            if isinstance(values, dict):
                for name in sorted(values):
                    preset_select.addItem(str(name), str(name))
            if selected:
                index = preset_select.findData(selected)
                if index >= 0:
                    preset_select.setCurrentIndex(index)

        apply_profile(payload.get("profile", {}))
        reload_presets(payload.get("presets", {}))

        def save_profile() -> None:
            values = collect_options()
            if values is None:
                return
            self._request(
                "PUT",
                f"/v1/tools/{tool_id}/profile",
                lambda _result: self.connection_label.setText(
                    f"Saved shared profile: {tool_id}"
                ),
                payload={"options": values},
            )

        def save_preset() -> None:
            name = preset_name.text().strip()
            values = collect_options()
            if not name or values is None:
                if not name:
                    QMessageBox.information(
                        dialog, "Named preset", "Enter a preset name first."
                    )
                return
            self._request(
                "POST",
                f"/v1/tools/{tool_id}/presets",
                lambda result: reload_presets(result.get("presets", {}), name),
                payload={"name": name, "options": values},
            )

        def activate_preset() -> None:
            name = preset_select.currentData()
            if not name:
                QMessageBox.information(
                    dialog, "Named preset", "Select a preset to activate."
                )
                return
            self._request(
                "POST",
                f"/v1/tools/{tool_id}/presets/{name}/activate",
                lambda result: apply_profile(result.get("profile", {})),
            )

        def delete_preset() -> None:
            name = preset_select.currentData()
            if not name:
                QMessageBox.information(
                    dialog, "Named preset", "Select a preset to delete."
                )
                return
            self._request(
                "DELETE",
                f"/v1/tools/{tool_id}/presets/{name}",
                lambda result: reload_presets(result.get("presets", {})),
            )

        save_profile_button = QPushButton("Save active profile", dialog)
        save_profile_button.clicked.connect(save_profile)
        save_preset_button.clicked.connect(save_preset)
        activate_preset_button.clicked.connect(activate_preset)
        delete_preset_button.clicked.connect(delete_preset)
        root.addWidget(save_profile_button)
        close_buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, dialog)
        close_buttons.rejected.connect(dialog.reject)
        root.addWidget(close_buttons)
        dialog.finished.connect(
            lambda _result: setattr(self, "_active_tool_dialog", None)
        )
        self._active_tool_dialog = dialog
        self._fit_dialog_to_screen(dialog)
        dialog.show()

    def update_selected_item(self) -> None:
        if self.current_page == "tools":
            self.configure_selected_tool()
            return
        if self.current_page == "projects":
            table = self._tables["projects"]
            row = table.currentRow()
            if row < 0:
                QMessageBox.information(self, "Projects", "Select a project first.")
                return
            project_id = table.item(row, 2)
            if project_id is None or not project_id.text():
                return
            answer = QMessageBox.question(
                self,
                "Archive project",
                "Archive this project? It must not contain active engagements.",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            self._request(
                "PUT",
                f"/v1/projects/{project_id.text()}/status",
                lambda _result: self.refresh(),
                payload={"status": "archived"},
            )
            return
        if self.current_page == "engagements":
            table = self._tables["engagements"]
            row = table.currentRow()
            if row < 0:
                QMessageBox.information(
                    self, "Engagements", "Select an engagement first."
                )
                return
            engagement_id = table.item(row, 4)
            if engagement_id is None or not engagement_id.text():
                return
            status, accepted = QInputDialog.getItem(
                self,
                "Engagement lifecycle",
                "New state:",
                ["closed", "archived"],
                0,
                False,
            )
            if not accepted:
                return
            self._request(
                "PUT",
                f"/v1/engagements/{engagement_id.text()}/status",
                lambda _result: self.load_engagements(),
                payload={"status": status},
            )
            return
        if not self.engagement_id:
            return
        if self.current_page == "findings":
            table = self._tables["findings"]
            row = table.currentRow()
            if row < 0:
                QMessageBox.information(self, "Findings", "Select a finding first.")
                return
            finding_id = table.item(row, 5)
            if finding_id is None:
                return
            status, accepted = QInputDialog.getItem(
                self,
                "Finding status",
                "New lifecycle state:",
                ["new", "confirmed", "false_positive", "accepted", "fixed"],
                1,
                False,
            )
            if not accepted:
                return
            note, _ = QInputDialog.getText(self, "Finding note", "Reason / note:")
            self._request(
                "PUT",
                f"/v1/engagements/{self.engagement_id}/findings/{finding_id.text()}/status",
                lambda _result: self.load_current_page(),
                payload={"status": status, "actor": "desktop-user", "note": note},
            )
            return
        if self.current_page == "recommendations":
            table = self._tables["recommendations"]
            row = table.currentRow()
            if row < 0:
                QMessageBox.information(
                    self, "Recommendations", "Select a recommendation first."
                )
                return
            recommendation_id = table.item(row, 5)
            if recommendation_id is None or not recommendation_id.text():
                return
            status, accepted = QInputDialog.getItem(
                self,
                "Recommendation status",
                "New lifecycle state:",
                ["suggested", "executed", "inconclusive", "completed"],
                0,
                False,
            )
            if not accepted:
                return
            self._request(
                "PUT",
                (
                    f"/v1/recommendations/{recommendation_id.text()}/status"
                    f"?engagement_id={self.engagement_id}"
                ),
                lambda _result: self.load_current_page(),
                payload={"status": status},
            )
            return
        if self.current_page == "tasks":
            table = self._tables["tasks"]
            row = table.currentRow()
            if row < 0:
                QMessageBox.information(self, "Tasks", "Select a task first.")
                return
            task_id = table.item(row, 4)
            status_item = table.item(row, 3)
            if task_id is None or status_item is None:
                return
            actions = {
                "awaiting_operator": ["operator_start", "cancel"],
                "awaiting_approval": ["approve", "cancel"],
                "queued": ["cancel"],
                "running": ["cancel"],
                "failed": ["retry", "cancel"],
                "blocked": ["retry", "cancel"],
            }.get(status_item.text(), [])
            if not actions:
                QMessageBox.information(
                    self, "Tasks", "No lifecycle action is available for this task."
                )
                return
            action, accepted = QInputDialog.getItem(
                self, "Task action", "Action:", actions, 0, False
            )
            if not accepted:
                return
            self._request(
                "POST",
                f"/v1/tasks/{task_id.text()}/transition",
                lambda _result: self.load_current_page(),
                payload={"action": action, "actor": "desktop-user"},
            )

    def closeEvent(self, event: Any) -> None:
        self.api.close()
        self._icon_resources.close()
        super().closeEvent(event)
