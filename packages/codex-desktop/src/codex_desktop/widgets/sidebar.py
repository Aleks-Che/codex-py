"""Left sidebar widget for projects (folders/workspaces) and parallel chats/threads."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from codex_desktop.state import ProjectWorkspace, ThreadRunState


def _extract_project_cwd(project: ProjectWorkspace) -> str:
    """Resolve the primary working directory from a ProjectWorkspace instance."""
    return project.primary_folder or str(Path.cwd())


def _extract_project_label(project: ProjectWorkspace, cwd: str) -> str:
    """Resolve a human-readable display label for a ProjectWorkspace."""
    label = project.name.strip() if project.name.strip() else Path(cwd).name or cwd
    if len(project.folders) > 1:
        return f"{label} ({len(project.folders)} folders)"
    return label


def _norm_path(path: str) -> str:
    return os.path.normcase(str(Path(path).expanduser().resolve(strict=False)))


def _status_badge(state: ThreadRunState) -> tuple[str, QColor]:
    """Return a status badge string and accent color for a thread run state."""
    if state == "running":
        return ("▶ running", QColor("#38bdf8"))
    if state == "needs_approval":
        return ("⚠ approval", QColor("#fbbf24"))
    if state == "error":
        return ("✖ error", QColor("#f87171"))
    return ("● idle", QColor("#94a3b8"))


class ProjectSidebarWidget(QWidget):
    """Sidebar displaying projects/workspaces, search filter, and live chats/threads."""

    project_added = Signal(str)
    project_selected = Signal(str)
    project_removed = Signal(str)
    thread_selected = Signal(str)
    new_thread_requested = Signal(str)
    search_changed = Signal(str)
    show_all_changed = Signal(bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("sidebar")
        self.setMinimumWidth(250)

        self._active_thread_id: str | None = None
        self._selected_project_cwd: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # Search bar
        self._search_input = QLineEdit(self)
        self._search_input.setObjectName("searchInput")
        self._search_input.setPlaceholderText("Search chats...")
        self._search_input.setClearButtonEnabled(True)
        self._search_input.textChanged.connect(self.search_changed.emit)
        layout.addWidget(self._search_input)

        # Projects section
        projects_header = QHBoxLayout()
        projects_header.setContentsMargins(0, 0, 0, 0)
        projects_header.setSpacing(4)
        projects_label = QLabel("Projects", self)
        projects_label.setObjectName("sectionTitle")
        projects_header.addWidget(projects_label)
        projects_header.addStretch(1)

        self._remove_project_btn = QPushButton("-", self)
        self._remove_project_btn.setObjectName("secondaryButton")
        self._remove_project_btn.setFixedWidth(26)
        self._remove_project_btn.setToolTip("Remove selected project from sidebar")
        self._remove_project_btn.clicked.connect(self._on_remove_project_clicked)
        projects_header.addWidget(self._remove_project_btn)

        self._open_folder_btn = QPushButton("+ Open Folder", self)
        self._open_folder_btn.setObjectName("secondaryButton")
        self._open_folder_btn.clicked.connect(self._on_open_folder_clicked)
        projects_header.addWidget(self._open_folder_btn)
        layout.addLayout(projects_header)

        self._projects_list = QListWidget(self)
        self._projects_list.setObjectName("projectsList")
        self._projects_list.setMaximumHeight(160)
        self._projects_list.currentItemChanged.connect(self._on_project_changed)
        layout.addWidget(self._projects_list)

        # Chats / Threads section
        threads_header = QHBoxLayout()
        threads_header.setContentsMargins(0, 0, 0, 0)
        threads_header.setSpacing(6)
        self._threads_label = QLabel("Chats (0)", self)
        self._threads_label.setObjectName("sectionTitle")
        threads_header.addWidget(self._threads_label)

        self._show_all_check = QCheckBox("All", self)
        self._show_all_check.setToolTip("Show chats from all projects")
        self._show_all_check.toggled.connect(self.show_all_changed.emit)
        threads_header.addWidget(self._show_all_check)

        threads_header.addStretch(1)

        self._new_thread_btn = QPushButton("+ New Chat", self)
        self._new_thread_btn.setProperty("role", "primary")
        self._new_thread_btn.clicked.connect(self._on_new_thread_clicked)
        threads_header.addWidget(self._new_thread_btn)
        layout.addLayout(threads_header)

        self._threads_list = QListWidget(self)
        self._threads_list.setObjectName("threadsList")
        self._threads_list.currentItemChanged.connect(self._on_thread_changed)
        layout.addWidget(self._threads_list, stretch=1)

    @property
    def search_input(self) -> QLineEdit:
        return self._search_input

    @property
    def projects_list(self) -> QListWidget:
        return self._projects_list

    @property
    def threads_list(self) -> QListWidget:
        return self._threads_list

    @property
    def open_folder_button(self) -> QPushButton:
        return self._open_folder_btn

    @property
    def remove_project_button(self) -> QPushButton:
        return self._remove_project_btn

    @property
    def new_thread_button(self) -> QPushButton:
        return self._new_thread_btn

    @property
    def show_all_chats(self) -> bool:
        return self._show_all_check.isChecked()

    def set_projects(self, projects: list[ProjectWorkspace]) -> None:
        """Populate the projects list while preserving the current selection if possible."""
        previous_cwd = self.selected_project_cwd()
        previous_norm = _norm_path(previous_cwd) if previous_cwd else None
        self._projects_list.blockSignals(True)
        try:
            self._projects_list.clear()
            selected_row = -1
            for idx, project in enumerate(projects):
                cwd = _extract_project_cwd(project)
                label = _extract_project_label(project, cwd)
                item = QListWidgetItem(f"📁 {label}")
                item.setData(Qt.ItemDataRole.UserRole, cwd)
                item.setToolTip(cwd)
                self._projects_list.addItem(item)
                if previous_norm is not None and _norm_path(cwd) == previous_norm:
                    selected_row = idx

            if selected_row >= 0:
                self._projects_list.setCurrentRow(selected_row)
                selected_item = self._projects_list.item(selected_row)
                val = (
                    selected_item.data(Qt.ItemDataRole.UserRole)
                    if selected_item is not None
                    else None
                )
                self._selected_project_cwd = val if isinstance(val, str) else previous_cwd
            elif self._projects_list.count() > 0:
                self._projects_list.setCurrentRow(0)
                first_item = self._projects_list.item(0)
                val = first_item.data(Qt.ItemDataRole.UserRole) if first_item is not None else None
                self._selected_project_cwd = val if isinstance(val, str) else None
            else:
                self._selected_project_cwd = None
            self._remove_project_btn.setEnabled(self._projects_list.count() > 0)
        finally:
            self._projects_list.blockSignals(False)

    def select_project(self, cwd: str) -> None:
        """Programmatically highlight a project by path without re-emitting selection."""
        target_norm = _norm_path(cwd)
        self._projects_list.blockSignals(True)
        try:
            for row in range(self._projects_list.count()):
                item = self._projects_list.item(row)
                if item is None:
                    continue
                val = item.data(Qt.ItemDataRole.UserRole)
                if isinstance(val, str) and _norm_path(val) == target_norm:
                    self._projects_list.setCurrentRow(row)
                    self._selected_project_cwd = val
                    break
        finally:
            self._projects_list.blockSignals(False)

    def set_threads(self, threads: list[tuple[str, str, ThreadRunState]]) -> None:
        """Update the chats/threads list with (thread_id, title, run_state) entries."""
        previous_id = self.selected_thread_id() or self._active_thread_id
        self._threads_label.setText(f"Chats ({len(threads)})")
        self._threads_list.blockSignals(True)
        try:
            self._threads_list.clear()
            selected_row = -1
            if not threads:
                empty_item = QListWidgetItem("No chats yet — click + New Chat")
                empty_item.setFlags(Qt.ItemFlag.NoItemFlags)
                empty_item.setForeground(QColor("#8B949E"))
                self._threads_list.addItem(empty_item)
                return

            for idx, (thread_id, title, state) in enumerate(threads):
                badge, color = _status_badge(state)
                display_title = title.strip() or "New chat"
                item = QListWidgetItem(f"{display_title}\n{badge}")
                item.setData(Qt.ItemDataRole.UserRole, thread_id)
                item.setForeground(color)
                item.setToolTip(f"{display_title} ({thread_id}) — {badge}")
                self._threads_list.addItem(item)
                if previous_id is not None and thread_id == previous_id:
                    selected_row = idx

            if selected_row >= 0:
                self._threads_list.setCurrentRow(selected_row)
                self._active_thread_id = previous_id
        finally:
            self._threads_list.blockSignals(False)

    def select_thread(self, thread_id: str) -> None:
        """Programmatically highlight a thread in the list without re-emitting selection."""
        self._active_thread_id = thread_id
        self._threads_list.blockSignals(True)
        try:
            for row in range(self._threads_list.count()):
                item = self._threads_list.item(row)
                if item is not None and item.data(Qt.ItemDataRole.UserRole) == thread_id:
                    self._threads_list.setCurrentRow(row)
                    break
        finally:
            self._threads_list.blockSignals(False)

    def selected_project_cwd(self) -> str | None:
        """Return the working directory of the currently selected project, if any."""
        current = self._projects_list.currentItem()
        if current is not None:
            val = current.data(Qt.ItemDataRole.UserRole)
            if isinstance(val, str) and val:
                return val
        return self._selected_project_cwd

    def selected_thread_id(self) -> str | None:
        """Return the ID of the currently selected thread, if any."""
        current = self._threads_list.currentItem()
        if current is None:
            return None
        val = current.data(Qt.ItemDataRole.UserRole)
        return val if isinstance(val, str) and val else None

    def _on_open_folder_clicked(self) -> None:
        start_dir = self.selected_project_cwd() or str(Path.cwd())
        folder = QFileDialog.getExistingDirectory(self, "Open Project Folder", start_dir)
        if folder:
            self.project_added.emit(folder)

    def _on_remove_project_clicked(self) -> None:
        cwd = self.selected_project_cwd()
        if cwd:
            self.project_removed.emit(cwd)

    def _on_new_thread_clicked(self) -> None:
        cwd = self.selected_project_cwd() or str(Path.cwd())
        self.new_thread_requested.emit(cwd)

    def _on_project_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            self._selected_project_cwd = None
            return
        val = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(val, str) and val:
            self._selected_project_cwd = val
            self.project_selected.emit(val)
        else:
            self._selected_project_cwd = None

    def _on_thread_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            return
        val = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(val, str) and val:
            self._active_thread_id = val
            self.thread_selected.emit(val)
