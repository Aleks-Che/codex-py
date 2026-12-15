"""Pure native PySide6 Automations & Triage Inbox panel widget."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)


def _is_item_acknowledged(item: dict[str, Any]) -> bool:
    """Return True if a triage inbox item dict represents an acknowledged/read entry."""
    if "acknowledged" in item:
        return bool(item["acknowledged"])
    status = str(item.get("status", "")).strip().lower()
    return status in {"acknowledged", "read", "resolved", "dismissed"}


def _extract_task_id(task: dict[str, Any]) -> str:
    raw = task.get("id") or task.get("task_id") or ""
    return str(raw)


def _extract_triage_id(item: dict[str, Any]) -> str:
    raw = item.get("id") or item.get("item_id") or ""
    return str(raw)


def _format_task_label(task: dict[str, Any]) -> str:
    name = str(task.get("name") or task.get("title") or _extract_task_id(task) or "Unnamed Task")
    schedule = str(task.get("schedule") or task.get("cron") or task.get("interval") or "").strip()
    enabled = task.get("enabled", True)
    prefix = "[ON]" if enabled else "[OFF]"
    if schedule:
        return f"{prefix} {name} ({schedule})"
    return f"{prefix} {name}"


def _format_triage_label(item: dict[str, Any]) -> str:
    acknowledged = _is_item_acknowledged(item)
    badge = "[ACK]" if acknowledged else "[NEW]"
    title = str(
        item.get("title")
        or item.get("summary")
        or item.get("message")
        or _extract_triage_id(item)
        or "Triage Item"
    )
    severity = str(item.get("severity") or "").strip()
    if severity:
        return f"{badge} [{severity.upper()}] {title}"
    return f"{badge} {title}"


class AutomationsTriageWidget(QWidget):
    """Native PySide6 panel showing scheduled automation tasks and the triage inbox."""

    run_task_requested = Signal(str)
    acknowledge_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("automationsTriagePanel")

        self._tasks: list[dict[str, Any]] = []
        self._triage_items: list[dict[str, Any]] = []

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Vertical, self)

        # --- Scheduled Tasks Section ---
        tasks_container = QWidget(splitter)
        tasks_layout = QVBoxLayout(tasks_container)
        tasks_layout.setContentsMargins(0, 0, 0, 0)
        tasks_layout.setSpacing(6)

        tasks_header = QHBoxLayout()
        tasks_header.setContentsMargins(0, 0, 0, 0)
        self._tasks_header_label = QLabel("Scheduled Tasks (0)", tasks_container)
        self._tasks_header_label.setObjectName("panelTitle")
        tasks_header.addWidget(self._tasks_header_label)
        tasks_header.addStretch(1)

        self._run_now_button = QPushButton("Run Now", tasks_container)
        self._run_now_button.setObjectName("runTaskButton")
        self._run_now_button.setEnabled(False)
        self._run_now_button.clicked.connect(self._on_run_now_clicked)
        tasks_header.addWidget(self._run_now_button)
        tasks_layout.addLayout(tasks_header)

        self._tasks_list = QListWidget(tasks_container)
        self._tasks_list.setObjectName("scheduledTasksList")
        self._tasks_list.currentItemChanged.connect(self._on_task_selection_changed)
        tasks_layout.addWidget(self._tasks_list, stretch=1)

        # --- Triage Inbox Section ---
        triage_container = QWidget(splitter)
        triage_layout = QVBoxLayout(triage_container)
        triage_layout.setContentsMargins(0, 0, 0, 0)
        triage_layout.setSpacing(6)

        triage_header = QHBoxLayout()
        triage_header.setContentsMargins(0, 0, 0, 0)
        self._triage_header_label = QLabel("Triage Inbox", triage_container)
        self._triage_header_label.setObjectName("panelTitle")
        triage_header.addWidget(self._triage_header_label)

        self._unread_badge_label = QLabel("0 unread", triage_container)
        self._unread_badge_label.setObjectName("triageUnreadBadge")
        self._unread_badge_label.setProperty("badge", True)
        triage_header.addWidget(self._unread_badge_label)

        triage_header.addStretch(1)

        self._acknowledge_button = QPushButton("Acknowledge", triage_container)
        self._acknowledge_button.setObjectName("acknowledgeTriageButton")
        self._acknowledge_button.setEnabled(False)
        self._acknowledge_button.clicked.connect(self._on_acknowledge_clicked)
        triage_header.addWidget(self._acknowledge_button)
        triage_layout.addLayout(triage_header)

        self._triage_list = QListWidget(triage_container)
        self._triage_list.setObjectName("triageInboxList")
        self._triage_list.currentItemChanged.connect(self._on_triage_selection_changed)
        triage_layout.addWidget(self._triage_list, stretch=1)

        splitter.addWidget(tasks_container)
        splitter.addWidget(triage_container)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)

        root_layout.addWidget(splitter, stretch=1)

    @property
    def tasks_list(self) -> QListWidget:
        return self._tasks_list

    @property
    def triage_list(self) -> QListWidget:
        return self._triage_list

    @property
    def run_now_button(self) -> QPushButton:
        return self._run_now_button

    @property
    def acknowledge_button(self) -> QPushButton:
        return self._acknowledge_button

    @property
    def unread_badge_label(self) -> QLabel:
        return self._unread_badge_label

    def unacknowledged_count(self) -> int:
        """Return the number of triage inbox items that have not been acknowledged."""
        return sum(1 for item in self._triage_items if not _is_item_acknowledged(item))

    def set_tasks(self, tasks: list[dict[str, Any]]) -> None:
        """Replace the displayed list of scheduled automation tasks."""
        previous_id = self._selected_task_id()
        self._tasks = [dict(task) for task in tasks]
        self._tasks_header_label.setText(f"Scheduled Tasks ({len(self._tasks)})")

        self._tasks_list.blockSignals(True)
        try:
            self._tasks_list.clear()
            restore_row: int | None = None
            for idx, task in enumerate(self._tasks):
                task_id = _extract_task_id(task)
                row_item = QListWidgetItem(_format_task_label(task))
                row_item.setData(Qt.ItemDataRole.UserRole, task_id)
                if task_id:
                    row_item.setToolTip(f"Task ID: {task_id}")
                self._tasks_list.addItem(row_item)
                if previous_id is not None and task_id == previous_id:
                    restore_row = idx
            if self._tasks:
                self._tasks_list.setCurrentRow(restore_row if restore_row is not None else 0)
        finally:
            self._tasks_list.blockSignals(False)

        self._sync_run_button()

    def set_triage_items(self, items: list[dict[str, Any]]) -> None:
        """Replace the displayed triage inbox items and refresh the unread badge count."""
        previous_id = self._selected_triage_id()
        self._triage_items = [dict(item) for item in items]
        unread = self.unacknowledged_count()
        self._unread_badge_label.setText(f"{unread} unread")

        self._triage_list.blockSignals(True)
        try:
            self._triage_list.clear()
            restore_row: int | None = None
            first_unread_row: int | None = None
            for idx, item in enumerate(self._triage_items):
                item_id = _extract_triage_id(item)
                acknowledged = _is_item_acknowledged(item)
                row_item = QListWidgetItem(_format_triage_label(item))
                row_item.setData(Qt.ItemDataRole.UserRole, item_id)
                row_item.setData(Qt.ItemDataRole.UserRole + 1, acknowledged)
                if item_id:
                    row_item.setToolTip(f"Triage Item ID: {item_id}")
                self._triage_list.addItem(row_item)
                if previous_id is not None and item_id == previous_id:
                    restore_row = idx
                if not acknowledged and first_unread_row is None:
                    first_unread_row = idx

            if self._triage_items:
                if restore_row is not None:
                    self._triage_list.setCurrentRow(restore_row)
                elif first_unread_row is not None:
                    self._triage_list.setCurrentRow(first_unread_row)
                else:
                    self._triage_list.setCurrentRow(0)
        finally:
            self._triage_list.blockSignals(False)

        self._sync_acknowledge_button()

    def _selected_task_id(self) -> str | None:
        current = self._tasks_list.currentItem()
        if current is None:
            return None
        task_id = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(task_id, str) and task_id:
            return task_id
        return None

    def _selected_triage_id(self) -> str | None:
        current = self._triage_list.currentItem()
        if current is None:
            return None
        item_id = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(item_id, str) and item_id:
            return item_id
        return None

    def _sync_run_button(self) -> None:
        self._run_now_button.setEnabled(self._selected_task_id() is not None)

    def _sync_acknowledge_button(self) -> None:
        current = self._triage_list.currentItem()
        if current is None:
            self._acknowledge_button.setEnabled(False)
            return
        item_id = current.data(Qt.ItemDataRole.UserRole)
        acknowledged = bool(current.data(Qt.ItemDataRole.UserRole + 1))
        self._acknowledge_button.setEnabled(
            isinstance(item_id, str) and bool(item_id) and not acknowledged
        )

    def _on_task_selection_changed(
        self,
        _current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        self._sync_run_button()

    def _on_triage_selection_changed(
        self,
        _current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        self._sync_acknowledge_button()

    def _on_run_now_clicked(self) -> None:
        task_id = self._selected_task_id()
        if task_id is not None:
            self.run_task_requested.emit(task_id)

    def _on_acknowledge_clicked(self) -> None:
        current = self._triage_list.currentItem()
        if current is None:
            return
        item_id = current.data(Qt.ItemDataRole.UserRole)
        acknowledged = bool(current.data(Qt.ItemDataRole.UserRole + 1))
        if isinstance(item_id, str) and item_id and not acknowledged:
            self.acknowledge_requested.emit(item_id)
