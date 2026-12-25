"""Unit and offscreen Qt tests for Desktop i18n (EN / RU) live translation."""

from __future__ import annotations

import os
from pathlib import Path
from string import Formatter

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QDialogButtonBox

from codex_core import load_config, save_user_config
from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import TRANSLATIONS, get_language, set_language, tr
from codex_desktop.widgets.settings_dialog import SettingsDialog
from codex_desktop.window import CodexMainWindow
from codex_protocol import (
    CodexConfig,
    SupervisorFixPolicy,
    WorkflowContextStrategy,
    WorkMode,
)


def _ensure_qapp() -> QApplication:
    """Return the singleton QApplication instance in offscreen mode."""
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-i18n-test"])


def _extract_placeholders(template: str) -> set[str]:
    """Return the set of ``{field}`` placeholder names referenced in ``template``."""
    formatter = Formatter()
    return {
        field_name
        for _literal, field_name, _spec, _conv in formatter.parse(template)
        if field_name is not None
    }


def test_i18n_catalog_completeness_and_placeholders() -> None:
    """EN and RU catalogs share identical keys, non-empty strings, and matching placeholders."""
    en_catalog = TRANSLATIONS["en"]
    ru_catalog = TRANSLATIONS["ru"]

    assert set(en_catalog) == set(ru_catalog)
    assert len(en_catalog) > 0

    for key, en_val in en_catalog.items():
        ru_val = ru_catalog[key]
        assert isinstance(en_val, str) and en_val.strip(), f"Empty EN string for {key}"
        assert isinstance(ru_val, str) and ru_val.strip(), f"Empty RU string for {key}"
        assert _extract_placeholders(en_val) == _extract_placeholders(ru_val), (
            f"Placeholder mismatch for key {key!r}: "
            f"en={_extract_placeholders(en_val)} vs ru={_extract_placeholders(ru_val)}"
        )


def test_ui_language_persists_in_config_toml(tmp_path: Path) -> None:
    """CodexConfig(ui_language='ru') round-trips cleanly through save_user_config + load_config."""
    codex_home = tmp_path / "codex_home"
    cfg = CodexConfig(ui_language="ru")

    saved_path = save_user_config(cfg, home=codex_home)
    assert saved_path.is_file()
    raw_toml = saved_path.read_text(encoding="utf-8")
    assert 'ui_language = "ru"' in raw_toml

    loaded = load_config(cwd=tmp_path, home=codex_home)
    assert loaded.config.ui_language == "ru"

    # Also verify switching back to "en" persists cleanly
    save_user_config(CodexConfig(ui_language="en"), home=codex_home)
    loaded_en = load_config(cwd=tmp_path, home=codex_home)
    assert loaded_en.config.ui_language == "en"


def test_settings_dialog_language_switch_preview_cancel_and_save(tmp_path: Path) -> None:
    """Switching language in SettingsDialog previews live, cancel reverts, and save persists."""
    app = _ensure_qapp()
    set_language("en")
    try:
        # 1. Live preview on combo switch + revert on reject()
        dialog = SettingsDialog(CodexConfig(ui_language="en"), cwd=str(tmp_path))
        try:
            assert [dialog.tabs.tabText(i) for i in range(4)] == [
                "API Providers",
                "General Defaults",
                "Skills",
                "Workflow & Failover",
            ]

            ru_idx = dialog.language_combo.findData("ru")
            assert ru_idx >= 0
            dialog.language_combo.setCurrentIndex(ru_idx)
            app.processEvents()

            assert get_language() == "ru"
            assert [dialog.tabs.tabText(i) for i in range(4)] == [
                "API-провайдеры",
                "Общие настройки",
                "Скиллы",
                "Workflow и Failover",
            ]

            dialog.reject()
            app.processEvents()
            assert get_language() == "en"
        finally:
            dialog.close()

        # 2. Switching to RU and saving returns result_config().ui_language == "ru"
        save_dialog = SettingsDialog(CodexConfig(ui_language="en"), cwd=str(tmp_path))
        try:
            save_dialog.show()
            ru_idx = save_dialog.language_combo.findData("ru")
            assert ru_idx >= 0
            save_dialog.language_combo.setCurrentIndex(ru_idx)
            app.processEvents()

            save_btn = save_dialog.button_box.button(QDialogButtonBox.StandardButton.Save)
            assert save_btn is not None
            assert save_btn.text() == "Сохранить"
            save_btn.click()
            app.processEvents()

            assert save_dialog.isVisible()
            assert get_language() == "ru"
            result_cfg = save_dialog.result_config()
            assert result_cfg.ui_language == "ru"
        finally:
            save_dialog.close()
    finally:
        set_language("en")


def test_main_window_live_retranslate_ru_and_en(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CodexMainWindow retranslates all top bar, workflow, right tabs, and child panes live."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()
    set_language("en")

    try:
        ctrl = DesktopBackendController(
            config=CodexConfig(ui_language="en"),
            persist_state=False,
        )
        window = CodexMainWindow(controller=ctrl, cwd=str(tmp_path))
        try:
            # Select Long-Horizon mode + Hierarchical Supervisor to verify selections are preserved
            wf_idx = window.mode_combo.findData(WorkMode.WORKFLOW.value)
            assert wf_idx >= 0
            window.mode_combo.setCurrentIndex(wf_idx)
            sup_idx = window.workflow_strategy_combo.findData(
                WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR.value
            )
            assert sup_idx >= 0
            window.workflow_strategy_combo.setCurrentIndex(sup_idx)
            fix_idx = window.workflow_fix_policy_combo.findData(
                SupervisorFixPolicy.SUPERVISOR_FIXES.value
            )
            assert fix_idx >= 0
            window.workflow_fix_policy_combo.setCurrentIndex(fix_idx)
            app.processEvents()

            # Switch to Russian live
            window.set_language("ru")
            app.processEvents()

            assert get_language() == "ru"
            assert window.current_language == "ru"

            # Top bar & Mode dropdown (preserving WorkMode.WORKFLOW selection)
            assert window.settings_button.text() == "⚙ Настройки"
            assert window.theme_button.text() == "Тема: Тёмная"
            assert [window.mode_combo.itemText(i) for i in range(window.mode_combo.count())] == [
                "Обычный",
                "План",
                "Цель",
                "Долгая задача",
            ]
            assert window.selected_mode() is WorkMode.WORKFLOW

            # Workflow config bar (preserving strategy & fix policy selections)
            assert window._wf_strategy_label.text() == "Стратегия:"
            assert window._wf_fix_policy_label.text() == "Исправление:"
            assert window._verify_cmd_label.text() == "Проверка:"
            assert window._wf_plan_gate_check.text() == "Проверка плана"
            assert window._wf_visual_qa_check.text() == "Визуальная QA"
            assert window._wf_queues_btn.text() == "⚙ Очереди..."
            assert window._wf_attach_ref_btn.text() == "+ Справка"
            assert window._selected_workflow_strategy() is (
                WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR
            )
            assert window._selected_workflow_fix_policy() is SupervisorFixPolicy.SUPERVISOR_FIXES

            # Right pane tabs
            assert window.right_tabs.tabText(0) == "Изменения"
            assert window.right_tabs.tabText(1) == "Миссия"

            # Status bar
            assert window.context_progress.format() == "Контекст: %p%"
            assert "токенов" in window.token_label.text()
            assert window._status_message.text() == "Готово"

            # Child panes: Sidebar, Chat Panel, Diff Viewer, Mission Inspector
            assert window.sidebar._projects_label.text() == "Проекты"
            assert window.sidebar.new_thread_button.text() == "+ Новый чат"
            assert "Спросите Codex" in window.chat_panel.prompt_edit.placeholderText()
            assert window.chat_panel.yolo_button.text() == "⚡ YOLO: ВЫКЛ"
            assert window.diff_viewer._header_label.text().startswith("Изменённые файлы")
            assert window.diff_viewer.comment_button.text() == "Комментарий -> Чат"
            assert "долгой задачи" in window.mission_inspector.empty_label.text()
            assert window.mission_inspector.pause_button.text() == "Пауза"

            # Switch back to English live and verify verbatim restoration
            window.set_language("en")
            app.processEvents()

            assert get_language() == "en"
            assert window.current_language == "en"
            assert window.settings_button.text() == "⚙ Settings"
            assert window.theme_button.text() == "Theme: Dark"
            assert [window.mode_combo.itemText(i) for i in range(window.mode_combo.count())] == [
                "Default",
                "Plan",
                "Goal",
                "Long-Horizon",
            ]
            assert window.selected_mode() is WorkMode.WORKFLOW
            assert window._wf_strategy_label.text() == "Strategy:"
            assert window._wf_fix_policy_label.text() == "Fix Policy:"
            assert window._verify_cmd_label.text() == "Verify cmd:"
            assert window._wf_plan_gate_check.text() == "Plan Gate"
            assert window._wf_visual_qa_check.text() == "Visual QA"
            assert window._wf_queues_btn.text() == "⚙ Queues..."
            assert window._wf_attach_ref_btn.text() == "+ Ref"
            assert window.right_tabs.tabText(0) == "Diff"
            assert window.right_tabs.tabText(1) == "Mission"
            assert window.context_progress.format() == "Context: %p%"
            assert "tokens" in window.token_label.text()
            assert window._status_message.text() == "Ready"
            assert window.sidebar._projects_label.text() == "Projects"
            assert window.sidebar.new_thread_button.text() == "+ New Chat"
            assert "Ask Codex" in window.chat_panel.prompt_edit.placeholderText()
            assert window.chat_panel.yolo_button.text() == "⚡ YOLO: OFF"
            assert window.diff_viewer._header_label.text().startswith("Changed Files")
            assert window.diff_viewer.comment_button.text() == "Comment -> Chat"
            assert "No active Long-Horizon" in window.mission_inspector.empty_label.text()
            assert window.mission_inspector.pause_button.text() == "Pause"

            # Verify _apply_config_to_ui retranslates live even when global i18n language was
            # already preview-updated by SettingsDialog before acceptance!
            set_language("ru")
            window._apply_config_to_ui(CodexConfig(ui_language="ru"))
            app.processEvents()
            assert window.current_language == "ru"
            assert window.right_tabs.tabText(0) == tr("window.tab.diff", lang="ru")
            assert window.sidebar._projects_label.text() == "Проекты"
        finally:
            window.close()
    finally:
        set_language("en")
