"""Offscreen Qt & backend unit tests for Sandbox Disk Access and Session Retention settings."""

from __future__ import annotations

import os
from pathlib import Path

# Force offscreen QPA plugin BEFORE importing PySide6 so tests run reliably headless.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    SqliteThreadIndex,
    load_config,
    save_user_config,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import set_language
from codex_desktop.widgets.settings_dialog import SettingsDialog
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
