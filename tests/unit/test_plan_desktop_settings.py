"""Offscreen Qt & backend unit tests for Sandbox Disk Access and Session Retention settings."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

# Force offscreen QPA plugin BEFORE importing PySide6 so tests run reliably headless.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    SqliteThreadIndex,
    load_config,
    save_user_config,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import set_language, tr
from codex_desktop.widgets.settings_dialog import SettingsDialog
from codex_desktop.window import CodexMainWindow
from codex_protocol import CodexConfig


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-plan-settings-test"])


def test_default_retention_is_unchecked_and_roundtrip_keeps_disabled(tmp_path: Path) -> None:
    """Default config keeps auto-prune unchecked and saving never accidentally enables it."""
    app = _ensure_qapp()
    dialog = SettingsDialog(CodexConfig(), cwd=tmp_path)
    try:
        assert dialog.retention_enabled_checkbox.isChecked() is False
        assert dialog.retention_days_spin.isEnabled() is False
        assert dialog.max_retained_sessions_spin.isEnabled() is False
        assert dialog.retention_archived_only_checkbox.isEnabled() is False
        assert dialog.prune_now_button.isEnabled() is False

        # Even if user edits an unrelated field and saves, retention MUST stay None/None.
        dialog.context_window_spin.setValue(200_000)
        app.processEvents()
        result = dialog.result_config()
        assert result.session_retention_days is None
        assert result.max_retained_sessions is None
        assert result.retention_archived_only is False
    finally:
        dialog.close()
        app.processEvents()


def test_retention_enable_configure_roundtrip_and_disable(tmp_path: Path) -> None:
    """Enabling retention sets values, persists to TOML, emits prune signal, and can disable."""
    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home"

    dialog = SettingsDialog(CodexConfig(), cwd=tmp_path)
    prune_payloads: list[object] = []
    dialog.prune_requested.connect(prune_payloads.append)
    try:
        # Checking the master checkbox enables controls and defaults days to 30
        dialog.retention_enabled_checkbox.setChecked(True)
        app.processEvents()
        assert dialog.retention_days_spin.isEnabled() is True
        assert dialog.max_retained_sessions_spin.isEnabled() is True
        assert dialog.retention_archived_only_checkbox.isEnabled() is True
        assert dialog.prune_now_button.isEnabled() is True
        assert dialog.retention_days_spin.value() == 30

        # Configure explicit retention values
        dialog.retention_days_spin.setValue(14)
        dialog.max_retained_sessions_spin.setValue(50)
        dialog.retention_archived_only_checkbox.setChecked(True)
        app.processEvents()

        # Trigger manual prune preview button
        dialog.prune_now_button.click()
        app.processEvents()
        assert prune_payloads == [
            {
                "retention_days": 14,
                "max_sessions": 50,
                "archived_only": True,
                "dry_run": True,
            }
        ]

        saved_cfg = dialog.result_config()
        assert saved_cfg.session_retention_days == 14
        assert saved_cfg.max_retained_sessions == 50
        assert saved_cfg.retention_archived_only is True
    finally:
        dialog.close()
        app.processEvents()

    # Persist to config.toml and reload into a fresh SettingsDialog
    save_user_config(saved_cfg, home=codex_home)
    reloaded = load_config(cwd=tmp_path, home=codex_home).config
    assert reloaded.session_retention_days == 14
    assert reloaded.max_retained_sessions == 50
    assert reloaded.retention_archived_only is True

    dialog2 = SettingsDialog(reloaded, cwd=tmp_path)
    try:
        assert dialog2.retention_enabled_checkbox.isChecked() is True
        assert dialog2.retention_days_spin.value() == 14
        assert dialog2.max_retained_sessions_spin.value() == 50
        assert dialog2.retention_archived_only_checkbox.isChecked() is True

        # Unchecking master checkbox disables auto-prune cleanly
        dialog2.retention_enabled_checkbox.setChecked(False)
        app.processEvents()
        assert dialog2.retention_days_spin.isEnabled() is False
        disabled_cfg = dialog2.result_config()
        assert disabled_cfg.session_retention_days is None
        assert disabled_cfg.max_retained_sessions is None
    finally:
        dialog2.close()
        app.processEvents()


def test_sandbox_paths_add_validate_dedupe_remove_and_i18n(tmp_path: Path) -> None:
    """Sandbox Disk Access validates paths, sets RO/RW roots, rejects invalid paths, and removes."""
    app = _ensure_qapp()
    set_language("en")

    ro_dir = tmp_path / "docs_ro"
    rw_dir = tmp_path / "build_rw"
    ssh_dir = tmp_path / ".ssh"
    missing_dir = tmp_path / "does_not_exist"
    ro_dir.mkdir()
    rw_dir.mkdir()
    ssh_dir.mkdir()
    fs_root = Path(tmp_path.anchor)

    dialog = SettingsDialog(CodexConfig(), cwd=tmp_path)
    try:
        assert dialog.sandbox_paths_list.count() == 0
        assert dialog.remove_sandbox_path_button.isEnabled() is False

        # Add RO and RW paths
        assert dialog.add_sandbox_path(str(ro_dir), access="ro") is True
        assert dialog.add_sandbox_path(str(rw_dir), access="rw") is True
        assert dialog.sandbox_paths_list.count() == 2
        assert "[RO]" in dialog.sandbox_paths_list.item(0).text()
        assert "[RW]" in dialog.sandbox_paths_list.item(1).text()

        # Re-adding RO dir as RW updates mode in place without duplicating
        assert dialog.add_sandbox_path(str(ro_dir), access="rw") is True
        assert dialog.sandbox_paths_list.count() == 2
        assert "[RW]" in dialog.sandbox_paths_list.item(0).text()

        # Switch back to RO for config assertions
        assert dialog.add_sandbox_path(str(ro_dir), access="ro") is True
        cfg = dialog.result_config()
        assert cfg.sandbox_extra_readable_roots == [str(ro_dir.resolve())]
        assert cfg.sandbox_extra_writable_roots == [str(rw_dir.resolve())]

        # Reject sensitive credential directory (.ssh), filesystem root, and nonexistent path
        assert dialog.add_sandbox_path(str(ssh_dir), access="ro") is False
        assert ".ssh" in dialog.sandbox_status_label.text()
        assert dialog.add_sandbox_path(str(fs_root), access="rw") is False
        assert dialog.sandbox_status_label.text().strip() != ""
        assert dialog.add_sandbox_path(str(missing_dir), access="ro") is False
        assert dialog.sandbox_paths_list.count() == 2

        # Live RU retranslation preserves entries and updates group titles
        ru_idx = dialog.language_combo.findData("ru")
        assert ru_idx >= 0
        dialog.language_combo.setCurrentIndex(ru_idx)
        app.processEvents()
        assert dialog._sandbox_group.title() == "Доступ песочницы к диску"
        assert dialog._retention_group.title().startswith("Хранение сессий")
        assert dialog.sandbox_paths_list.count() == 2

        # Remove selected path (row 0 = ro_dir)
        dialog.sandbox_paths_list.setCurrentRow(0)
        assert dialog.remove_selected_sandbox_path() is True
        assert dialog.sandbox_paths_list.count() == 1
        cfg_after_remove = dialog.result_config()
        assert cfg_after_remove.sandbox_extra_readable_roots == []
        assert cfg_after_remove.sandbox_extra_writable_roots == [str(rw_dir.resolve())]

        # Remove remaining path
        dialog.sandbox_paths_list.setCurrentRow(0)
        assert dialog.remove_selected_sandbox_path() is True
        assert dialog.sandbox_paths_list.count() == 0
        assert dialog.remove_sandbox_path_button.isEnabled() is False
        cfg_empty = dialog.result_config()
        assert cfg_empty.sandbox_extra_readable_roots == []
        assert cfg_empty.sandbox_extra_writable_roots == []
    finally:
        dialog.close()
        set_language("en")
        app.processEvents()


async def test_controller_prune_threads_and_config_update(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Controller prune_threads supports dry_run preview, real pruning, and config forwarding."""
    codex_home = tmp_path / "codex_home"
    workspace = tmp_path / "workspace"
    ro_dir = tmp_path / "extra_ro"
    rw_dir = tmp_path / "extra_rw"
    workspace.mkdir()
    ro_dir.mkdir()
    rw_dir.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        index=SqliteThreadIndex(db_path=tmp_path / "state.sqlite"),
        config=CodexConfig(),
    )
    controller = DesktopBackendController(engine=engine, persist_state=False)

    # Disconnected controller returns empty ThreadPruneResult safely
    disconnected_res = await controller.prune_threads(max_sessions=1, dry_run=True)
    assert disconnected_res.dry_run is True
    assert disconnected_res.pruned_thread_ids == []

    async with controller:
        # Verify update_config forwards and persists all 5 sandbox & retention fields
        updated_cfg = controller.config.model_copy(
            update={
                "sandbox_extra_readable_roots": [str(ro_dir.resolve())],
                "sandbox_extra_writable_roots": [str(rw_dir.resolve())],
                "session_retention_days": 21,
                "max_retained_sessions": 40,
                "retention_archived_only": True,
            }
        )
        applied = await controller.update_config(updated_cfg, persist=True)
        assert applied.sandbox_extra_readable_roots == [str(ro_dir.resolve())]
        assert applied.sandbox_extra_writable_roots == [str(rw_dir.resolve())]
        assert applied.session_retention_days == 21
        assert applied.max_retained_sessions == 40
        assert applied.retention_archived_only is True

        reloaded = load_config(cwd=workspace, home=codex_home).config
        assert reloaded.sandbox_extra_readable_roots == [str(ro_dir.resolve())]
        assert reloaded.sandbox_extra_writable_roots == [str(rw_dir.resolve())]
        assert reloaded.session_retention_days == 21
        assert reloaded.max_retained_sessions == 40
        assert reloaded.retention_archived_only is True

        # Create 3 threads so max_sessions=1 has 2 older threads to prune
        t1 = await controller.create_thread(cwd=str(workspace), provider="fake", title="Old 1")
        t2 = await controller.create_thread(cwd=str(workspace), provider="fake", title="Old 2")
        t3 = await controller.create_thread(cwd=str(workspace), provider="fake", title="Newest")

        assert controller.get_thread_model(t1.thread.id) is not None
        assert controller.get_thread_model(t2.thread.id) is not None
        assert controller.get_thread_model(t3.thread.id) is not None

        # Dry run previews deletions without removing threads
        dry_result = await controller.prune_threads(
            max_sessions=1,
            archived_only=False,
            dry_run=True,
        )
        assert dry_result.dry_run is True
        assert len(dry_result.pruned_thread_ids) == 2
        assert controller.get_thread_model(t1.thread.id) is not None
        assert controller.get_thread_model(t2.thread.id) is not None

        # Real prune removes the 2 older threads and refreshes controller state
        real_result = await controller.prune_threads(
            max_sessions=1,
            archived_only=False,
            dry_run=False,
        )
        assert real_result.dry_run is False
        assert len(real_result.pruned_thread_ids) == 2
        for pruned_id in real_result.pruned_thread_ids:
            assert controller.get_thread_model(pruned_id) is None

        remaining = await controller.refresh_threads()
        assert len(remaining) == 1


def _backdate_rollout_file(path: Path, timestamp: datetime) -> None:
    """Rewrite timestamps and mtime on a rollout JSONL file so retention treats it as expired."""
    iso = timestamp.astimezone(UTC).isoformat()
    rewritten: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        payload = json.loads(raw_line)
        payload["timestamp"] = iso
        if isinstance(payload.get("thread"), dict):
            payload["thread"]["created_at"] = iso
            payload["thread"]["updated_at"] = iso
        rewritten.append(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    path.write_text("\n".join(rewritten) + "\n", encoding="utf-8")
    epoch = timestamp.astimezone(UTC).timestamp()
    os.utime(path, (epoch, epoch))


async def test_main_window_settings_prune_flow_requires_confirmation_and_refreshes_sidebar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Opening settings wires prune_requested: preview runs dry_run, No deletes 0, Yes prunes."""
    app = _ensure_qapp()
    set_language("en")

    codex_home = tmp_path / "codex_home"
    workspace = tmp_path / "workspace"
    sessions_dir = tmp_path / "sessions"
    db_path = tmp_path / "state.sqlite"
    workspace.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    index = SqliteThreadIndex(db_path=db_path)
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=store,
        index=index,
        config=CodexConfig(),
    )
    controller = DesktopBackendController(engine=engine, persist_state=False)
    window = CodexMainWindow(controller=controller, cwd=str(workspace))

    try:
        await window.start_backend()

        expired_1 = await controller.create_thread(
            cwd=str(workspace), provider="fake", title="Expired Session 1"
        )
        expired_2 = await controller.create_thread(
            cwd=str(workspace), provider="fake", title="Expired Session 2"
        )
        recent = await controller.create_thread(
            cwd=str(workspace), provider="fake", title="Recent Session"
        )

        old_ts = datetime.now(UTC) - timedelta(days=40)
        _backdate_rollout_file(sessions_dir / f"{expired_1.thread.id}.jsonl", old_ts)
        _backdate_rollout_file(sessions_dir / f"{expired_2.thread.id}.jsonl", old_ts)

        # Ensure all 3 threads appear in the sidebar and select an expired thread as active.
        threads = await controller.refresh_threads()
        window._thread_order = [t.id for t in threads]
        window._refresh_sidebar_threads()
        window.select_thread(expired_1.thread.id)
        app.processEvents()

        assert window.active_thread_id == expired_1.thread.id
        assert {tid for tid, _title, _state in window._sidebar._last_threads} == {
            expired_1.thread.id,
            expired_2.thread.id,
            recent.thread.id,
        }

        question_calls: list[tuple[str, str]] = []
        info_calls: list[tuple[str, str]] = []
        warning_calls: list[tuple[str, str]] = []
        question_reply = QMessageBox.StandardButton.No

        def _fake_question(
            _parent: object,
            title: str,
            text: str,
            *_args: object,
            **_kwargs: object,
        ) -> QMessageBox.StandardButton:
            question_calls.append((title, text))
            return question_reply

        def _fake_information(
            _parent: object,
            title: str,
            text: str,
            *_args: object,
            **_kwargs: object,
        ) -> QMessageBox.StandardButton:
            info_calls.append((title, text))
            return QMessageBox.StandardButton.Ok

        def _fake_warning(
            _parent: object,
            title: str,
            text: str,
            *_args: object,
            **_kwargs: object,
        ) -> QMessageBox.StandardButton:
            warning_calls.append((title, text))
            return QMessageBox.StandardButton.Ok

        monkeypatch.setattr(QMessageBox, "question", staticmethod(_fake_question))
        monkeypatch.setattr(QMessageBox, "information", staticmethod(_fake_information))
        monkeypatch.setattr(QMessageBox, "warning", staticmethod(_fake_warning))

        opened_dialogs: list[SettingsDialog] = []

        def _fake_exec_trigger_prune(self: SettingsDialog) -> int:
            opened_dialogs.append(self)
            self.retention_enabled_checkbox.setChecked(True)
            self.retention_days_spin.setValue(7)
            self.max_retained_sessions_spin.setValue(0)
            self.retention_archived_only_checkbox.setChecked(False)
            self.prune_now_button.click()
            return int(QDialog.DialogCode.Rejected)

        monkeypatch.setattr(SettingsDialog, "exec", _fake_exec_trigger_prune)

        # 1. Declining confirmation (No) runs dry_run preview and deletes ZERO sessions.
        window.open_settings_dialog()
        assert len(opened_dialogs) == 1
        assert window.manual_prune_task is not None
        await window.manual_prune_task
        app.processEvents()

        assert warning_calls == []
        assert len(question_calls) == 1
        assert "2" in question_calls[0][1]
        assert info_calls == []
        assert (sessions_dir / f"{expired_1.thread.id}.jsonl").is_file()
        assert (sessions_dir / f"{expired_2.thread.id}.jsonl").is_file()
        assert (sessions_dir / f"{recent.thread.id}.jsonl").is_file()
        sqlite_after_no = await index.list_threads(include_archived=True)
        assert {t.id for t in sqlite_after_no} == {
            expired_1.thread.id,
            expired_2.thread.id,
            recent.thread.id,
        }
        assert {tid for tid, _title, _state in window._sidebar._last_threads} == {
            expired_1.thread.id,
            expired_2.thread.id,
            recent.thread.id,
        }
        assert window.active_thread_id == expired_1.thread.id

        # 2. Confirming (Yes) prunes expired sessions from rollout + SQLite and refreshes sidebar.
        question_reply = QMessageBox.StandardButton.Yes
        window.open_settings_dialog()
        assert len(opened_dialogs) == 2
        assert window.manual_prune_task is not None
        await window.manual_prune_task
        app.processEvents()

        assert warning_calls == []
        assert len(question_calls) == 2
        assert len(info_calls) == 1
        assert "2" in info_calls[0][1]
        assert not (sessions_dir / f"{expired_1.thread.id}.jsonl").exists()
        assert not (sessions_dir / f"{expired_2.thread.id}.jsonl").exists()
        assert (sessions_dir / f"{recent.thread.id}.jsonl").is_file()

        sqlite_after_yes = await index.list_threads(include_archived=True)
        assert [t.id for t in sqlite_after_yes] == [recent.thread.id]
        assert [tid for tid, _title, _state in window._sidebar._last_threads] == [
            recent.thread.id
        ]
        # Active thread switched safely off the pruned expired_1 thread to remaining recent thread.
        assert window.active_thread_id == recent.thread.id

        # 3. Subsequent manual prune with no expired sessions shows info notice and skips question.
        window.open_settings_dialog()
        assert window.manual_prune_task is not None
        await window.manual_prune_task
        app.processEvents()

        assert warning_calls == []
        assert len(question_calls) == 2
        assert len(info_calls) == 2
        assert info_calls[1][1] == tr("settings.retention.result_none")
        assert (sessions_dir / f"{recent.thread.id}.jsonl").is_file()
    finally:
        await window.shutdown_backend()
        window.close()
        set_language("en")
        app.processEvents()
