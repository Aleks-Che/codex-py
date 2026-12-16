"""Native PySide6 dialogs for Session Forking and Git Worktree management."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from codex_core import HandoffResult, WorktreeInfo
from codex_desktop.i18n import tr


class ForkSessionDialog(QDialog):
    """Codex-style dialog to fork a thread in the current checkout or a new Git worktree."""

    def __init__(
        self,
        *,
        default_title: str,
        is_git_repo: bool,
        prefer_worktree: bool = False,
        cutoff_label: str | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("fork_dialog.title"))
        self.resize(480, 310)
        self.setMinimumSize(400, 260)

        self._is_git_repo = is_git_repo

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        if cutoff_label:
            cutoff_info = QLabel(tr("fork_dialog.branching_point", label=cutoff_label), self)
            cutoff_info.setProperty("secondary", True)
            cutoff_info.setWordWrap(True)
            root.addWidget(cutoff_info)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        self.title_edit = QLineEdit(self)
        self.title_edit.setObjectName("forkTitleEdit")
        self.title_edit.setText(default_title)
        self.title_edit.setPlaceholderText(tr("fork_dialog.chat_title_placeholder"))
        form.addRow(tr("fork_dialog.chat_title_label"), self.title_edit)
        root.addLayout(form)

        checkout_group = QGroupBox(tr("fork_dialog.checkout_group"), self)
        checkout_layout = QVBoxLayout(checkout_group)
        checkout_layout.setSpacing(8)

        self.current_checkout_radio = QRadioButton(
            tr("fork_dialog.current_checkout_radio"), checkout_group
        )
        self.current_checkout_radio.setObjectName("forkCurrentCheckoutRadio")
        checkout_layout.addWidget(self.current_checkout_radio)

        self.new_worktree_radio = QRadioButton(
            tr("fork_dialog.new_worktree_radio"), checkout_group
        )
        self.new_worktree_radio.setObjectName("forkNewWorktreeRadio")
        self.new_worktree_radio.setEnabled(is_git_repo)
        checkout_layout.addWidget(self.new_worktree_radio)

        wt_form = QFormLayout()
        wt_form.setContentsMargins(20, 2, 0, 0)
        wt_form.setSpacing(6)
        self.base_ref_edit = QLineEdit("HEAD", checkout_group)
        self.base_ref_edit.setObjectName("forkBaseRefEdit")
        self.base_ref_edit.setPlaceholderText(tr("fork_dialog.base_ref_placeholder"))
        wt_form.addRow(tr("fork_dialog.base_ref_label"), self.base_ref_edit)

        self.worktree_name_edit = QLineEdit("", checkout_group)
        self.worktree_name_edit.setObjectName("forkWorktreeNameEdit")
        self.worktree_name_edit.setPlaceholderText(tr("fork_dialog.worktree_name_placeholder"))
        wt_form.addRow(tr("fork_dialog.worktree_name_label"), self.worktree_name_edit)
        checkout_layout.addLayout(wt_form)

        if not is_git_repo:
            note = QLabel(tr("fork_dialog.not_git_note"), checkout_group)
            note.setProperty("muted", True)
            note.setWordWrap(True)
            checkout_layout.addWidget(note)

        root.addWidget(checkout_group)

        self.button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        ok_btn = self.button_box.button(QDialogButtonBox.StandardButton.Ok)
        if ok_btn is not None:
            ok_btn.setText(tr("fork_dialog.ok_btn"))
            ok_btn.setProperty("role", "primary")
        cancel_btn = self.button_box.button(QDialogButtonBox.StandardButton.Cancel)
        if cancel_btn is not None:
            cancel_btn.setText(tr("common.cancel"))
        self.button_box.accepted.connect(self.accept)
        self.button_box.rejected.connect(self.reject)
        root.addWidget(self.button_box)

        self.current_checkout_radio.toggled.connect(self._sync_worktree_fields)
        self.new_worktree_radio.toggled.connect(self._sync_worktree_fields)

        if is_git_repo and prefer_worktree:
            self.new_worktree_radio.setChecked(True)
        else:
            self.current_checkout_radio.setChecked(True)
        self._sync_worktree_fields()

    def _sync_worktree_fields(self) -> None:
        enabled = self._is_git_repo and self.new_worktree_radio.isChecked()
        self.base_ref_edit.setEnabled(enabled)
        self.worktree_name_edit.setEnabled(enabled)

    def fork_title(self) -> str:
        return self.title_edit.text().strip()

    def use_new_worktree(self) -> bool:
        return self._is_git_repo and self.new_worktree_radio.isChecked()

    def base_ref(self) -> str:
        return self.base_ref_edit.text().strip() or "HEAD"

    def worktree_name(self) -> str | None:
        raw = self.worktree_name_edit.text().strip()
        return raw if raw else None


class WorktreesDialog(QDialog):
    """Manager dialog to create, open, apply-to-main, copy, or delete managed Git worktrees."""

    def __init__(
        self,
        *,
        repo_cwd: str,
        worktrees: list[WorktreeInfo],
        thread_titles: dict[str, str],
        on_create_worktree_chat: Callable[[str, str | None], Awaitable[None]],
        on_open_thread: Callable[[str], None],
        on_apply_to_main: Callable[[str], Awaitable[HandoffResult]],
        on_delete_worktree: Callable[[str, bool], Awaitable[bool]],
        on_refresh: Callable[[], Awaitable[list[WorktreeInfo]]],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("worktree_dialog.title", name=Path(repo_cwd).name or repo_cwd))
        self.resize(640, 420)
        self.setMinimumSize(520, 340)

        self._repo_cwd = repo_cwd
        self._worktrees: list[WorktreeInfo] = list(worktrees)
        self._thread_titles = dict(thread_titles)
        self._on_create_worktree_chat = on_create_worktree_chat
        self._on_open_thread = on_open_thread
        self._on_apply_to_main = on_apply_to_main
        self._on_delete_worktree = on_delete_worktree
        self._on_refresh = on_refresh
        self._tasks: set[asyncio.Task[object]] = set()

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 14, 14, 14)
        root.setSpacing(10)

        # Create new worktree strip
        create_group = QGroupBox(tr("worktree_dialog.create_group"), self)
        create_row = QHBoxLayout(create_group)
        create_row.setSpacing(8)

        create_row.addWidget(QLabel(tr("worktree_dialog.base_label"), create_group))
        self.base_ref_edit = QLineEdit("HEAD", create_group)
        self.base_ref_edit.setObjectName("worktreeBaseRefEdit")
        self.base_ref_edit.setMaximumWidth(130)
        create_row.addWidget(self.base_ref_edit)

        create_row.addWidget(QLabel(tr("worktree_dialog.name_label"), create_group))
        self.name_edit = QLineEdit("", create_group)
        self.name_edit.setObjectName("worktreeNameEdit")
        self.name_edit.setPlaceholderText(tr("worktree_dialog.name_placeholder"))
        create_row.addWidget(self.name_edit, stretch=1)

        self.create_btn = QPushButton(tr("worktree_dialog.create_btn"), create_group)
        self.create_btn.setObjectName("createWorktreeBtn")
        self.create_btn.setProperty("role", "primary")
        self.create_btn.clicked.connect(self._handle_create_clicked)
        create_row.addWidget(self.create_btn)
        root.addWidget(create_group)

        # Existing managed worktrees list
        list_label = QLabel(tr("worktree_dialog.list_label"), self)
        list_label.setProperty("secondary", True)
        root.addWidget(list_label)

        self.worktrees_list = QListWidget(self)
        self.worktrees_list.setObjectName("worktreesList")
        self.worktrees_list.currentRowChanged.connect(self._update_action_buttons)
        root.addWidget(self.worktrees_list, stretch=1)

        self.status_label = QLabel("", self)
        self.status_label.setProperty("muted", True)
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        # Action row
        actions_row = QHBoxLayout()
        actions_row.setSpacing(6)

        self.open_chat_btn = QPushButton(tr("worktree_dialog.open_chat_btn"), self)
        self.open_chat_btn.clicked.connect(self._handle_open_chat_clicked)
        actions_row.addWidget(self.open_chat_btn)

        self.apply_btn = QPushButton(tr("worktree_dialog.apply_btn"), self)
        self.apply_btn.setToolTip(tr("worktree_dialog.apply_tooltip"))
        self.apply_btn.clicked.connect(self._handle_apply_clicked)
        actions_row.addWidget(self.apply_btn)

        self.copy_path_btn = QPushButton(tr("worktree_dialog.copy_path_btn"), self)
        self.copy_path_btn.clicked.connect(self._handle_copy_path_clicked)
        actions_row.addWidget(self.copy_path_btn)

        self.delete_btn = QPushButton(tr("worktree_dialog.delete_btn"), self)
        self.delete_btn.setProperty("role", "danger")
        self.delete_btn.clicked.connect(self._handle_delete_clicked)
        actions_row.addWidget(self.delete_btn)

        actions_row.addStretch(1)

        close_btn = QPushButton(tr("worktree_dialog.close_btn"), self)
        close_btn.clicked.connect(self.accept)
        actions_row.addWidget(close_btn)
        root.addLayout(actions_row)

        self._render_list()

    def _schedule(self, coro: Awaitable[object]) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(self._run_coro(coro))
            return
        task: asyncio.Task[object] = loop.create_task(self._run_coro(coro))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    @staticmethod
    async def _run_coro(coro: Awaitable[object]) -> object:
        return await coro

    def _selected_worktree(self) -> WorktreeInfo | None:
        row = self.worktrees_list.currentRow()
        if 0 <= row < len(self._worktrees):
            return self._worktrees[row]
        return None

    def _render_list(self) -> None:
        self.worktrees_list.blockSignals(True)
        try:
            self.worktrees_list.clear()
            if not self._worktrees:
                empty = QListWidgetItem(tr("worktree_dialog.empty_list"))
                empty.setFlags(Qt.ItemFlag.NoItemFlags)
                self.worktrees_list.addItem(empty)
            else:
                for wt in self._worktrees:
                    owner = wt.owner_thread_id
                    owner_title = (
                        self._thread_titles.get(owner, owner)
                        if owner
                        else tr("worktree_dialog.unbound")
                    )
                    short_sha = wt.head_sha[:8] if wt.head_sha else "HEAD"
                    label = tr(
                        "worktree_dialog.item_label",
                        id=wt.id,
                        base_ref=wt.base_ref,
                        sha=short_sha,
                        owner=owner_title,
                        path=wt.path,
                    )
                    item = QListWidgetItem(label)
                    item.setToolTip(str(wt.path))
                    self.worktrees_list.addItem(item)
                self.worktrees_list.setCurrentRow(0)
        finally:
            self.worktrees_list.blockSignals(False)
        self._update_action_buttons()

    def _update_action_buttons(self) -> None:
        wt = self._selected_worktree()
        has_wt = wt is not None
        self.open_chat_btn.setEnabled(wt is not None and bool(wt.owner_thread_id))
        self.apply_btn.setEnabled(has_wt)
        self.copy_path_btn.setEnabled(has_wt)
        self.delete_btn.setEnabled(has_wt)

    def _handle_create_clicked(self) -> None:
        base_ref = self.base_ref_edit.text().strip() or "HEAD"
        name = self.name_edit.text().strip() or None
        self.create_btn.setEnabled(False)
        self.status_label.setText(tr("worktree_dialog.status.creating", base_ref=base_ref))

        async def _do_create() -> None:
            try:
                await self._on_create_worktree_chat(base_ref, name)
                self.accept()
            except Exception as exc:
                self.status_label.setText(tr("common.error_detail", error=exc))
            finally:
                self.create_btn.setEnabled(True)

        self._schedule(_do_create())

    def _handle_open_chat_clicked(self) -> None:
        wt = self._selected_worktree()
        if wt is not None and wt.owner_thread_id:
            self._on_open_thread(wt.owner_thread_id)
            self.accept()

    def _handle_copy_path_clicked(self) -> None:
        wt = self._selected_worktree()
        if wt is None:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(str(wt.path))
            self.status_label.setText(tr("worktree_dialog.status.copied_path", path=wt.path))

    def _handle_apply_clicked(self) -> None:
        wt = self._selected_worktree()
        if wt is None:
            return
        self.apply_btn.setEnabled(False)
        self.status_label.setText(tr("worktree_dialog.status.applying", id=wt.id))

        async def _do_apply() -> None:
            try:
                res = await self._on_apply_to_main(str(wt.path))
                if res.applied:
                    if res.changed_files:
                        files_preview = ", ".join(res.changed_files[:6])
                        self.status_label.setText(
                            tr(
                                "worktree_dialog.status.applied",
                                count=len(res.changed_files),
                                files=files_preview,
                            )
                        )
                    else:
                        self.status_label.setText(tr("worktree_dialog.status.no_changes"))
                else:
                    detail = res.conflict_error or tr("worktree_dialog.status.patch_failed")
                    self.status_label.setText(
                        tr("worktree_dialog.status.conflict", detail=detail)
                    )
            except Exception as exc:
                self.status_label.setText(tr("worktree_dialog.status.apply_failed", error=exc))
            finally:
                self._update_action_buttons()

        self._schedule(_do_apply())

    def _handle_delete_clicked(self) -> None:
        wt = self._selected_worktree()
        if wt is None:
            return
        answer = QMessageBox.question(
            self,
            tr("worktree_dialog.delete_confirm.title"),
            tr("worktree_dialog.delete_confirm.body", id=wt.id),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        self.delete_btn.setEnabled(False)

        async def _do_delete() -> None:
            try:
                try:
                    await self._on_delete_worktree(str(wt.path), False)
                except Exception as first_exc:
                    force_ans = QMessageBox.question(
                        self,
                        tr("worktree_dialog.force_delete.title"),
                        tr("worktree_dialog.force_delete.body", id=wt.id, error=first_exc),
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No,
                    )
                    if force_ans != QMessageBox.StandardButton.Yes:
                        self.status_label.setText(tr("worktree_dialog.status.delete_cancelled"))
                        return
                    await self._on_delete_worktree(str(wt.path), True)
                self._worktrees = await self._on_refresh()
                self._render_list()
                self.status_label.setText(tr("worktree_dialog.status.deleted", id=wt.id))
            except Exception as exc:
                self.status_label.setText(tr("worktree_dialog.status.delete_failed", error=exc))
            finally:
                self._update_action_buttons()

        self._schedule(_do_delete())
