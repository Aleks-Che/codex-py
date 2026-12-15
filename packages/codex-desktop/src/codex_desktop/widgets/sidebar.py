"""Left sidebar widget for projects (multi-folder workspaces) and parallel chats/threads."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from codex_desktop.state import ProjectWorkspace, ThreadRunState
from codex_desktop.theme import THEME_PALETTES, ThemeName

_ROLE_PRIMARY_CWD = int(Qt.ItemDataRole.UserRole)
_ROLE_PROJECT_ID = int(Qt.ItemDataRole.UserRole) + 1


def _extract_project_cwd(project: ProjectWorkspace) -> str:
    """Resolve the primary working directory from a ProjectWorkspace instance."""
    return project.primary_folder or str(Path.cwd())


def _extract_project_label(project: ProjectWorkspace, cwd: str) -> str:
    """Resolve a human-readable display label for a ProjectWorkspace."""
    return project.name.strip() if project.name.strip() else Path(cwd).name or cwd


def _norm_path(path: str) -> str:
    return os.path.normcase(str(Path(path).expanduser().resolve(strict=False)))


def _status_badge(state: ThreadRunState, *, theme: ThemeName = "dark") -> tuple[str, QColor]:
    """Return a status badge string and theme-aware accent color for a thread run state."""
    palette = THEME_PALETTES[theme]
    if state == "running":
        return ("▶ running", QColor(palette.status_running_fg))
    if state == "needs_approval":
        return ("⚠ approval", QColor(palette.status_approval_fg))
    if state == "error":
        return ("✖ error", QColor(palette.status_error_fg))
    return ("● idle", QColor(palette.fg_muted))


class ProjectDialog(QDialog):
    """Native dialog to create or edit a project's display name and folder list."""

    def __init__(
        self,
        *,
        name: str = "",
        folders: list[str] | None = None,
        title: str = "Project Properties",
        start_dir: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(520, 340)
        self.setMinimumSize(420, 280)

        self._start_dir = start_dir or str(Path.cwd())
        self._folders: list[str] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        self.name_edit = QLineEdit(self)
        self.name_edit.setObjectName("projectNameEdit")
        self.name_edit.setPlaceholderText("Project name (defaults to primary folder name)")
        self.name_edit.setText(name)
        form.addRow("Project Name:", self.name_edit)
        root.addLayout(form)

        folders_label = QLabel("Folders (first folder is the primary workspace root):", self)
        folders_label.setProperty("secondary", True)
        root.addWidget(folders_label)

        self.folders_list = QListWidget(self)
        self.folders_list.setObjectName("projectFoldersList")
        self.folders_list.currentRowChanged.connect(self._refresh_buttons)
        root.addWidget(self.folders_list, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        self.add_folder_btn = QPushButton("+ Add Folder...", self)
        self.add_folder_btn.setObjectName("projectAddFolderBtn")
        self.add_folder_btn.clicked.connect(self._on_add_folder_clicked)
        btn_row.addWidget(self.add_folder_btn)

        self.set_primary_btn = QPushButton("Set Primary", self)
        self.set_primary_btn.setObjectName("projectSetPrimaryBtn")
        self.set_primary_btn.clicked.connect(self.set_selected_as_primary)
        btn_row.addWidget(self.set_primary_btn)

        self.remove_folder_btn = QPushButton("Remove Folder", self)
        self.remove_folder_btn.setObjectName("projectRemoveFolderBtn")
        self.remove_folder_btn.clicked.connect(self.remove_selected_folder)
        btn_row.addWidget(self.remove_folder_btn)
        btn_row.addStretch(1)
        root.addLayout(btn_row)

        self.button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        save_btn = self.button_box.button(QDialogButtonBox.StandardButton.Save)
        if save_btn is not None:
            save_btn.setProperty("role", "primary")
        self.button_box.accepted.connect(self.accept)
        self.button_box.rejected.connect(self.reject)
        root.addWidget(self.button_box)

        for folder in folders or []:
            self.add_folder(folder)
        self._refresh_buttons()

    def project_name(self) -> str:
        text = self.name_edit.text().strip()
        if text:
            return text
        if self._folders:
            return Path(self._folders[0]).name or self._folders[0]
        return "Project"

    def project_folders(self) -> list[str]:
        return list(self._folders)

    def add_folder(self, folder: str) -> bool:
        cleaned = folder.strip()
        if not cleaned:
            return False
        resolved = str(Path(cleaned).expanduser().resolve(strict=False))
        norm = _norm_path(resolved)
        if any(_norm_path(existing) == norm for existing in self._folders):
            return False
        self._folders.append(resolved)
        if not self.name_edit.text().strip():
            self.name_edit.setText(Path(resolved).name or resolved)
        self._render_folders(select_row=len(self._folders) - 1)
        return True

    def remove_selected_folder(self) -> bool:
        row = self.folders_list.currentRow()
        if row < 0 or row >= len(self._folders) or len(self._folders) <= 1:
            return False
        self._folders.pop(row)
        self._render_folders(select_row=min(row, len(self._folders) - 1))
        return True

    def set_selected_as_primary(self) -> bool:
        row = self.folders_list.currentRow()
        if row <= 0 or row >= len(self._folders):
            return False
        chosen = self._folders.pop(row)
        self._folders.insert(0, chosen)
        self._render_folders(select_row=0)
        return True

    def _render_folders(self, *, select_row: int = 0) -> None:
        self.folders_list.blockSignals(True)
        try:
            self.folders_list.clear()
            for idx, path in enumerate(self._folders):
                prefix = "[Primary] " if idx == 0 else "  + "
                item = QListWidgetItem(f"{prefix}{path}")
                item.setData(_ROLE_PRIMARY_CWD, path)
                item.setToolTip(path)
                self.folders_list.addItem(item)
            if 0 <= select_row < self.folders_list.count():
                self.folders_list.setCurrentRow(select_row)
        finally:
            self.folders_list.blockSignals(False)
        self._refresh_buttons()

    def _refresh_buttons(self) -> None:
        row = self.folders_list.currentRow()
        count = len(self._folders)
        self.set_primary_btn.setEnabled(row > 0)
        self.remove_folder_btn.setEnabled(count > 1 and 0 <= row < count)
        save_btn = self.button_box.button(QDialogButtonBox.StandardButton.Save)
        if save_btn is not None:
            save_btn.setEnabled(count > 0)

    def _on_add_folder_clicked(self) -> None:
        base_dir = self._folders[-1] if self._folders else self._start_dir
        chosen = QFileDialog.getExistingDirectory(self, "Select Project Folder", base_dir)
        if chosen:
            self.add_folder(chosen)


class ProjectSidebarWidget(QWidget):
    """Sidebar displaying named multi-folder projects, search filter, and parallel chats."""

    project_added = Signal(str)  # legacy single-folder signal (primary cwd)
    project_created = Signal(str, list)  # (name, folders)
    project_updated = Signal(str, str, list)  # (project_id, name, folders)
    project_folder_added = Signal(str, str)  # (project_id, folder)
    project_selected = Signal(str)  # primary cwd
    project_removed = Signal(str)  # primary cwd
    thread_selected = Signal(str)
    new_thread_requested = Signal(str)
    fork_thread_requested = Signal(str, bool)  # (thread_id, prefer_worktree)
    worktrees_requested = Signal(str)  # project_cwd
    search_changed = Signal(str)
    show_all_changed = Signal(bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("sidebar")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setMinimumWidth(260)

        self._theme: ThemeName = "dark"
        self._last_threads: list[tuple[str, str, ThreadRunState]] = []
        self._active_thread_id: str | None = None
        self._selected_project_cwd: str | None = None
        self._projects_by_id: dict[str, ProjectWorkspace] = {}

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

        # Projects section header
        projects_header = QHBoxLayout()
        projects_header.setContentsMargins(0, 0, 0, 0)
        projects_header.setSpacing(6)
        projects_label = QLabel("Projects", self)
        projects_label.setObjectName("sectionTitle")
        projects_header.addWidget(projects_label)
        projects_header.addStretch(1)

        self._open_folder_btn = QPushButton("+ Project", self)
        self._open_folder_btn.setObjectName("secondaryButton")
        self._open_folder_btn.setToolTip("Create a new project (choose name and folders)")
        self._open_folder_btn.clicked.connect(self._on_new_project_clicked)
        projects_header.addWidget(self._open_folder_btn)
        layout.addLayout(projects_header)

        self._projects_list = QListWidget(self)
        self._projects_list.setObjectName("projectsList")
        self._projects_list.setMaximumHeight(180)
        self._projects_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._projects_list.customContextMenuRequested.connect(self._on_project_context_menu)
        self._projects_list.itemDoubleClicked.connect(lambda _item: self._on_edit_project_clicked())
        self._projects_list.currentItemChanged.connect(self._on_project_changed)
        layout.addWidget(self._projects_list)

        # Explicit labeled project action bar (Edit / + Folder / Delete with confirmation)
        project_actions = QHBoxLayout()
        project_actions.setContentsMargins(0, 0, 0, 0)
        project_actions.setSpacing(4)

        self._edit_project_btn = QPushButton("Edit", self)
        self._edit_project_btn.setObjectName("projectActionButton")
        self._edit_project_btn.setToolTip("Rename project or manage its folders")
        self._edit_project_btn.clicked.connect(self._on_edit_project_clicked)
        project_actions.addWidget(self._edit_project_btn)

        self._add_folder_btn = QPushButton("+ Folder", self)
        self._add_folder_btn.setObjectName("projectActionButton")
        self._add_folder_btn.setToolTip("Add an additional folder to the selected project")
        self._add_folder_btn.clicked.connect(self._on_add_extra_folder_clicked)
        project_actions.addWidget(self._add_folder_btn)

        project_actions.addStretch(1)

        self._remove_project_btn = QPushButton("Delete", self)
        self._remove_project_btn.setObjectName("projectDeleteButton")
        self._remove_project_btn.setToolTip(
            "Remove selected project from sidebar (asks for confirmation; keeps files on disk)"
        )
        self._remove_project_btn.clicked.connect(self._on_remove_project_clicked)
        project_actions.addWidget(self._remove_project_btn)
        layout.addLayout(project_actions)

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
        self._threads_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._threads_list.customContextMenuRequested.connect(self._on_thread_context_menu)
        self._threads_list.currentItemChanged.connect(self._on_thread_changed)
        layout.addWidget(self._threads_list, stretch=1)

        # Compact action row for Fork Session & Git Worktrees
        thread_actions = QHBoxLayout()
        thread_actions.setContentsMargins(0, 0, 0, 0)
        thread_actions.setSpacing(4)

        self._fork_thread_btn = QPushButton("⑂ Fork", self)
        self._fork_thread_btn.setObjectName("projectActionButton")
        self._fork_thread_btn.setToolTip(
            "Fork selected chat (in current directory or a new Git worktree)"
        )
        self._fork_thread_btn.clicked.connect(self._on_fork_thread_clicked)
        thread_actions.addWidget(self._fork_thread_btn)

        self._worktrees_btn = QPushButton("⎇ Worktrees", self)
        self._worktrees_btn.setObjectName("projectActionButton")
        self._worktrees_btn.setToolTip(
            "Create, browse, apply-to-main, or delete isolated Git worktrees"
        )
        self._worktrees_btn.clicked.connect(self._on_worktrees_clicked)
        thread_actions.addWidget(self._worktrees_btn)

        thread_actions.addStretch(1)
        layout.addLayout(thread_actions)

        self._update_project_action_buttons()
        self._update_thread_action_buttons()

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
    def edit_project_button(self) -> QPushButton:
        return self._edit_project_btn

    @property
    def add_folder_button(self) -> QPushButton:
        return self._add_folder_btn

    @property
    def remove_project_button(self) -> QPushButton:
        return self._remove_project_btn

    @property
    def new_thread_button(self) -> QPushButton:
        return self._new_thread_btn

    @property
    def fork_thread_button(self) -> QPushButton:
        return self._fork_thread_btn

    @property
    def worktrees_button(self) -> QPushButton:
        return self._worktrees_btn

    @property
    def show_all_chats(self) -> bool:
        return self._show_all_check.isChecked()

    def selected_project(self) -> ProjectWorkspace | None:
        """Return the full ``ProjectWorkspace`` for the selected sidebar item, if any."""
        current = self._projects_list.currentItem()
        if current is None:
            return None
        proj_id = current.data(_ROLE_PROJECT_ID)
        if isinstance(proj_id, str):
            return self._projects_by_id.get(proj_id)
        return None

    def set_projects(self, projects: list[ProjectWorkspace]) -> None:
        """Populate the projects list while preserving the current selection if possible."""
        previous_proj = self.selected_project()
        previous_id = previous_proj.id if previous_proj is not None else None
        previous_cwd = self.selected_project_cwd()
        previous_norm = _norm_path(previous_cwd) if previous_cwd else None

        self._projects_by_id = {p.id: p for p in projects}
        self._projects_list.blockSignals(True)
        try:
            self._projects_list.clear()
            selected_row = -1
            for idx, project in enumerate(projects):
                cwd = _extract_project_cwd(project)
                name = _extract_project_label(project, cwd)
                extra_count = max(0, len(project.folders) - 1)
                folder_hint = Path(cwd).name or cwd
                subtitle = (
                    f"{folder_hint}  (+{extra_count} more)"
                    if extra_count > 0
                    else folder_hint
                )
                display_text = (
                    f"📁 {name}\n    {subtitle}"
                    if name != folder_hint or extra_count > 0
                    else f"📁 {name}"
                )
                item = QListWidgetItem(display_text)
                item.setData(_ROLE_PRIMARY_CWD, cwd)
                item.setData(_ROLE_PROJECT_ID, project.id)
                tooltip_lines = [f"Project: {name}", f"Primary: {cwd}"]
                for extra in project.folders[1:]:
                    tooltip_lines.append(f"Additional: {extra}")
                item.setToolTip("\n".join(tooltip_lines))
                self._projects_list.addItem(item)

                if (previous_id is not None and project.id == previous_id) or (
                    selected_row < 0
                    and previous_norm is not None
                    and _norm_path(cwd) == previous_norm
                ):
                    selected_row = idx

            if selected_row >= 0:
                self._projects_list.setCurrentRow(selected_row)
                selected_item = self._projects_list.item(selected_row)
                val = (
                    selected_item.data(_ROLE_PRIMARY_CWD)
                    if selected_item is not None
                    else None
                )
                self._selected_project_cwd = val if isinstance(val, str) else previous_cwd
            elif self._projects_list.count() > 0:
                self._projects_list.setCurrentRow(0)
                first_item = self._projects_list.item(0)
                val = first_item.data(_ROLE_PRIMARY_CWD) if first_item is not None else None
                self._selected_project_cwd = val if isinstance(val, str) else None
            else:
                self._selected_project_cwd = None
        finally:
            self._projects_list.blockSignals(False)
        self._update_project_action_buttons()

    def select_project(self, cwd_or_id: str) -> None:
        """Programmatically highlight a project by ID or path without re-emitting selection."""
        target_norm = _norm_path(cwd_or_id)
        self._projects_list.blockSignals(True)
        try:
            for row in range(self._projects_list.count()):
                item = self._projects_list.item(row)
                if item is None:
                    continue
                proj_id = item.data(_ROLE_PROJECT_ID)
                val = item.data(_ROLE_PRIMARY_CWD)
                if (isinstance(proj_id, str) and proj_id == cwd_or_id) or (
                    isinstance(val, str) and _norm_path(val) == target_norm
                ):
                    self._projects_list.setCurrentRow(row)
                    self._selected_project_cwd = val if isinstance(val, str) else None
                    break
        finally:
            self._projects_list.blockSignals(False)
        self._update_project_action_buttons()

    def set_theme_mode(self, theme: ThemeName) -> None:
        """Update sidebar status colors and re-render thread items for ``theme``."""
        self._theme = theme
        self.set_threads(self._last_threads)

    def set_threads(self, threads: list[tuple[str, str, ThreadRunState]]) -> None:
        """Update the chats/threads list with (thread_id, title, run_state) entries."""
        self._last_threads = list(threads)
        previous_id = self.selected_thread_id() or self._active_thread_id
        self._threads_label.setText(f"Chats ({len(threads)})")
        self._threads_list.blockSignals(True)
        try:
            self._threads_list.clear()
            selected_row = -1
            if not threads:
                empty_item = QListWidgetItem("No chats yet — click + New Chat")
                empty_item.setFlags(Qt.ItemFlag.NoItemFlags)
                empty_item.setForeground(QColor(THEME_PALETTES[self._theme].fg_muted))
                self._threads_list.addItem(empty_item)
                return

            for idx, (thread_id, title, state) in enumerate(threads):
                badge, color = _status_badge(state, theme=self._theme)
                display_title = title.strip() or "New chat"
                item = QListWidgetItem(f"{display_title}\n{badge}")
                item.setData(_ROLE_PRIMARY_CWD, thread_id)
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
        self._update_thread_action_buttons()

    def select_thread(self, thread_id: str) -> None:
        """Programmatically highlight a thread in the list without re-emitting selection."""
        self._active_thread_id = thread_id
        self._threads_list.blockSignals(True)
        try:
            for row in range(self._threads_list.count()):
                item = self._threads_list.item(row)
                if item is not None and item.data(_ROLE_PRIMARY_CWD) == thread_id:
                    self._threads_list.setCurrentRow(row)
                    break
        finally:
            self._threads_list.blockSignals(False)
        self._update_thread_action_buttons()

    def selected_project_cwd(self) -> str | None:
        """Return the working directory of the currently selected project, if any."""
        current = self._projects_list.currentItem()
        if current is not None:
            val = current.data(_ROLE_PRIMARY_CWD)
            if isinstance(val, str) and val:
                return val
        return self._selected_project_cwd

    def selected_thread_id(self) -> str | None:
        """Return the ID of the currently selected thread, if any."""
        current = self._threads_list.currentItem()
        if current is None:
            return None
        val = current.data(_ROLE_PRIMARY_CWD)
        return val if isinstance(val, str) and val else None

    def _update_project_action_buttons(self) -> None:
        has_selection = self.selected_project() is not None
        self._edit_project_btn.setEnabled(has_selection)
        self._add_folder_btn.setEnabled(has_selection)
        self._remove_project_btn.setEnabled(has_selection)

    def _on_new_project_clicked(self) -> None:
        start_dir = self.selected_project_cwd() or str(Path.cwd())
        folder = QFileDialog.getExistingDirectory(self, "Select Primary Project Folder", start_dir)
        if not folder:
            return
        dialog = ProjectDialog(
            name=Path(folder).name or folder,
            folders=[folder],
            title="New Project",
            start_dir=folder,
            parent=self,
        )
        if dialog.exec() == int(QDialog.DialogCode.Accepted):
            folders = dialog.project_folders()
            if folders:
                self.project_created.emit(dialog.project_name(), folders)

    def _on_edit_project_clicked(self) -> None:
        project = self.selected_project()
        if project is None:
            return
        dialog = ProjectDialog(
            name=project.name,
            folders=list(project.folders),
            title=f"Edit Project — {project.name}",
            start_dir=project.primary_folder or str(Path.cwd()),
            parent=self,
        )
        if dialog.exec() == int(QDialog.DialogCode.Accepted):
            folders = dialog.project_folders()
            if folders:
                self.project_updated.emit(project.id, dialog.project_name(), folders)

    def _on_add_extra_folder_clicked(self) -> None:
        project = self.selected_project()
        if project is None:
            return
        start_dir = project.primary_folder or str(Path.cwd())
        folder = QFileDialog.getExistingDirectory(
            self,
            f"Add Additional Folder to '{project.name}'",
            start_dir,
        )
        if folder:
            self.project_folder_added.emit(project.id, folder)

    def _on_remove_project_clicked(self) -> None:
        project = self.selected_project()
        if project is None:
            return
        answer = QMessageBox.question(
            self,
            "Remove Project",
            f"Remove project '{project.name}' from the sidebar?\n\n"
            "Your files and chat history on disk will NOT be deleted.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.project_removed.emit(project.primary_folder)

    def _on_project_context_menu(self, pos: QPoint) -> None:
        item = self._projects_list.itemAt(pos)
        if item is not None:
            self._projects_list.setCurrentItem(item)
        project = self.selected_project()
        if project is None:
            return
        menu = QMenu(self)
        edit_act = menu.addAction("Edit / Rename Project...")
        add_dir_act = menu.addAction("Add Additional Folder...")
        menu.addSeparator()
        del_act = menu.addAction("Delete Project...")

        chosen = menu.exec(self._projects_list.mapToGlobal(pos))
        if chosen == edit_act:
            self._on_edit_project_clicked()
        elif chosen == add_dir_act:
            self._on_add_extra_folder_clicked()
        elif chosen == del_act:
            self._on_remove_project_clicked()

    def _update_thread_action_buttons(self) -> None:
        has_thread = bool(self.selected_thread_id() or self._active_thread_id)
        self._fork_thread_btn.setEnabled(has_thread)
        self._worktrees_btn.setEnabled(self.selected_project_cwd() is not None)

    def _on_fork_thread_clicked(self) -> None:
        tid = self.selected_thread_id() or self._active_thread_id
        if tid:
            self.fork_thread_requested.emit(tid, False)

    def _on_worktrees_clicked(self) -> None:
        cwd = self.selected_project_cwd() or str(Path.cwd())
        self.worktrees_requested.emit(cwd)

    def _on_thread_context_menu(self, pos: QPoint) -> None:
        item = self._threads_list.itemAt(pos)
        if item is not None:
            self._threads_list.setCurrentItem(item)
        tid = self.selected_thread_id()
        if not tid:
            return
        menu = QMenu(self)
        fork_act = menu.addAction("⑂ Fork Chat...")
        fork_wt_act = menu.addAction("⎇ Fork into New Git Worktree...")
        chosen = menu.exec(self._threads_list.mapToGlobal(pos))
        if chosen == fork_act:
            self.fork_thread_requested.emit(tid, False)
        elif chosen == fork_wt_act:
            self.fork_thread_requested.emit(tid, True)

    def _on_new_thread_clicked(self) -> None:
        cwd = self.selected_project_cwd() or str(Path.cwd())
        self.new_thread_requested.emit(cwd)

    def _on_project_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        self._update_project_action_buttons()
        self._update_thread_action_buttons()
        if current is None:
            self._selected_project_cwd = None
            return
        val = current.data(_ROLE_PRIMARY_CWD)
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
        self._update_thread_action_buttons()
        if current is None:
            return
        val = current.data(_ROLE_PRIMARY_CWD)
        if isinstance(val, str) and val:
            self._active_thread_id = val
            self.thread_selected.emit(val)
