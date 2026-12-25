"""Headless offscreen Qt unit tests for SettingsDialog and live desktop config reload."""

from __future__ import annotations

import os
from pathlib import Path

# Force offscreen QPA plugin BEFORE importing PySide6 so tests run reliably headless
# across Windows, macOS, and Linux CI without requiring Xvfb or a desktop display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication, QDialog, QLineEdit

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    ProviderProbeResult,
    SqliteThreadIndex,
    load_config,
    save_user_config,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.widgets.settings_dialog import PROVIDER_PRESETS, SettingsDialog
from codex_desktop.window import CodexMainWindow
from codex_protocol import (
    AgentMessageItem,
    ApprovalPolicy,
    CodexConfig,
    ModelProviderConfig,
    ReasoningEffort,
    TextInput,
    WireApi,
)


def _ensure_qapp() -> QApplication:
    """Return the singleton QApplication instance in offscreen mode."""
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-settings-test"])


def _install_fake_keyring(monkeypatch: pytest.MonkeyPatch) -> dict[tuple[str, str], str]:
    """Replace OS keyring calls with an in-memory dictionary for isolated unit tests."""
    import keyring

    store: dict[tuple[str, str], str] = {}

    def _get_password(service: str, username: str) -> str | None:
        return store.get((service, username))

    def _set_password(service: str, username: str, password: str) -> None:
        store[(service, username)] = password

    def _delete_password(service: str, username: str) -> None:
        if (service, username) not in store:
            from keyring.errors import PasswordDeleteError

            raise PasswordDeleteError("not found")
        del store[(service, username)]

    monkeypatch.setattr(keyring, "get_password", _get_password)
    monkeypatch.setattr(keyring, "set_password", _set_password)
    monkeypatch.setattr(keyring, "delete_password", _delete_password)
    return store


async def test_settings_dialog_add_preset_probe_and_save(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SettingsDialog adds a preset, edits fields, toggles key masking, probes models, and saves."""
    app = _ensure_qapp()
    _install_fake_keyring(monkeypatch)
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("LLAMACPP_API_KEY", raising=False)

    probe_calls: list[tuple[ModelProviderConfig, str | None]] = []

    async def fake_probe(
        provider_cfg: ModelProviderConfig,
        api_key: str | None,
    ) -> ProviderProbeResult:
        probe_calls.append((provider_cfg.model_copy(deep=True), api_key))
        return ProviderProbeResult(
            ok=True,
            models=["qwen3-coder:30b", "deepseek-r1"],
            latency_ms=42.5,
            endpoint=f"{provider_cfg.base_url.rstrip('/')}/models",
        )

    base_config = CodexConfig()
    dialog = SettingsDialog(base_config, probe_fn=fake_probe)
    try:
        # Built-in provider ('ollama') can be deleted when other providers remain.
        assert dialog.select_provider("ollama")
        assert dialog.delete_provider_button.isEnabled()
        assert dialog.provider_id_edit.isReadOnly()

        # Add llama-cpp preset first and verify deletion is enabled for custom providers.
        llama_idx = dialog.preset_combo.findData("llama-cpp")
        assert llama_idx >= 0
        dialog.preset_combo.setCurrentIndex(llama_idx)
        dialog.add_preset_button.click()
        app.processEvents()
        assert dialog.provider_id_edit.text() == "llama-cpp"
        assert dialog.delete_provider_button.isEnabled()
        assert not dialog.provider_id_edit.isReadOnly()

        # Add openrouter preset via preset combo + button.
        or_idx = dialog.preset_combo.findData("openrouter")
        assert or_idx >= 0
        dialog.preset_combo.setCurrentIndex(or_idx)
        dialog.add_preset_button.click()
        app.processEvents()
        assert dialog.provider_id_edit.text() == "openrouter"
        assert dialog.base_url_edit.text() == PROVIDER_PRESETS["openrouter"].base_url

        # Edit Base URL, Wire API, timeout, and capabilities.
        dialog.base_url_edit.setText("https://openrouter.example.test/api/v1")
        responses_idx = dialog.wire_api_combo.findData(WireApi.RESPONSES.value)
        assert responses_idx >= 0
        dialog.wire_api_combo.setCurrentIndex(responses_idx)
        dialog.timeout_spin.setValue(90.0)
        dialog.provider_context_window_spin.setValue(1_000_000)
        assert dialog.provider_max_sessions_spin.value() == 6
        assert "5 concurrent subagents" in dialog.provider_subagent_slots_label.text()
        dialog.provider_max_sessions_spin.setValue(1)
        assert "0 subagents" in dialog.provider_subagent_slots_label.text()
        dialog.provider_max_sessions_spin.setValue(5)
        assert "4 concurrent subagents" in dialog.provider_subagent_slots_label.text()
        dialog.cap_images.setChecked(True)
        dialog.cap_reasoning.setChecked(True)
        dialog.cap_cache_usage.setChecked(True)

        # Verify password masking and Show toggle on API key input.
        assert dialog.api_key_edit.echoMode() == QLineEdit.EchoMode.Password
        dialog.api_key_edit.setText("sk-or-test-secret-123")
        assert dialog.api_key_edit.echoMode() == QLineEdit.EchoMode.Password

        dialog.show_key_checkbox.setChecked(True)
        app.processEvents()
        assert dialog.api_key_edit.echoMode() == QLineEdit.EchoMode.Normal

        dialog.show_key_checkbox.setChecked(False)
        app.processEvents()
        assert dialog.api_key_edit.echoMode() == QLineEdit.EchoMode.Password

        # Run async "Test Connection & Fetch Models" via button click on active event loop.
        dialog.test_connection_button.click()
        assert dialog.active_probe_task is not None
        probe_result = await dialog.active_probe_task
        app.processEvents()

        assert probe_result.ok is True
        assert len(probe_calls) == 1
        probed_cfg, probed_key = probe_calls[0]
        assert probed_cfg.base_url == "https://openrouter.example.test/api/v1"
        assert probed_key == "sk-or-test-secret-123"
        assert dialog.discovered_models_combo.count() == 2
        assert dialog.discovered_models_combo.itemText(0) == "qwen3-coder:30b"
        assert dialog.discovered_models_combo.itemText(1) == "deepseek-r1"
        assert dialog.use_default_model_button.isEnabled()

        # Select "qwen3-coder:30b" and click "Use as Default Model".
        dialog.discovered_models_combo.setCurrentText("qwen3-coder:30b")
        dialog.use_default_model_button.click()
        app.processEvents()

        # Adjust Tab 2 general defaults too.
        never_idx = dialog.approval_policy_combo.findData(ApprovalPolicy.NEVER.value)
        assert never_idx >= 0
        dialog.approval_policy_combo.setCurrentIndex(never_idx)
        high_idx = dialog.reasoning_effort_combo.findData(ReasoningEffort.HIGH.value)
        assert high_idx >= 0
        dialog.reasoning_effort_combo.setCurrentIndex(high_idx)
        dialog.context_window_spin.setValue(200_000)
        dialog.compact_threshold_spin.setValue(80)
        assert dialog.max_turn_iterations_spin.value() == 64
        assert dialog.unlimited_iterations_checkbox.isChecked() is False
        assert dialog.max_turn_iterations_spin.isEnabled() is True

        dialog.max_turn_iterations_spin.setValue(120)
        dialog.unlimited_iterations_checkbox.setChecked(True)
        assert dialog.debug_logging_checkbox.isChecked() is False
        dialog.debug_logging_checkbox.setChecked(True)
        app.processEvents()
        assert dialog.max_turn_iterations_spin.isEnabled() is False

        # Save applies edits without accepting/closing the dialog.
        dialog.button_box.accepted.emit()
        app.processEvents()
        assert dialog.result() != QDialog.DialogCode.Accepted

        result_cfg = dialog.result_config()
        assert "openrouter" in result_cfg.model_providers
        assert "llama-cpp" in result_cfg.model_providers
        or_cfg = result_cfg.model_providers["openrouter"]
        assert or_cfg.base_url == "https://openrouter.example.test/api/v1"
        assert or_cfg.wire_api is WireApi.RESPONSES
        assert or_cfg.timeout_seconds == 90.0
        assert or_cfg.context_window == 1_000_000
        assert or_cfg.max_concurrent_sessions == 5
        assert result_cfg.effective_max_concurrent_sessions("openrouter") == 5
        assert result_cfg.effective_max_subagents("openrouter") == 4
        assert result_cfg.effective_context_window("openrouter") == 1_000_000
        assert result_cfg.effective_context_window("ollama") == 200_000
        assert result_cfg.compact_threshold_ratio == 0.80
        assert or_cfg.capabilities.images is True
        assert or_cfg.capabilities.reasoning is True
        assert or_cfg.capabilities.cache_usage is True

        assert result_cfg.model_provider == "openrouter"
        assert result_cfg.model == "qwen3-coder:30b"
        assert result_cfg.approval_policy is ApprovalPolicy.NEVER
        assert result_cfg.model_reasoning_effort is ReasoningEffort.HIGH
        assert result_cfg.model_context_window == 200_000
        assert result_cfg.max_turn_iterations == 120
        assert result_cfg.unlimited_turn_iterations is True
        assert result_cfg.debug_logging is True

        assert dialog.pending_api_keys() == {"openrouter": "sk-or-test-secret-123"}
        assert dialog.cleared_api_keys() == set()
    finally:
        dialog.close()
        app.processEvents()


def test_settings_dialog_clear_key_and_delete_custom_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Clearing a key marks it for deletion and deleting a custom provider removes it cleanly."""
    app = _ensure_qapp()
    store = _install_fake_keyring(monkeypatch)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    store[("codex-py", "OpenAI")] = "sk-existing-openai"

    dialog = SettingsDialog(CodexConfig())
    try:
        assert dialog.select_provider("openai")
        assert "saved in keyring" in dialog.key_status_label.text()

        dialog.clear_key_button.click()
        app.processEvents()
        assert dialog.cleared_api_keys() == {"openai"}
        assert dialog.pending_api_keys() == {}

        # Built-in provider stays present unless deleted, and can be deleted if >1 remains.
        assert dialog.delete_provider_button.isEnabled()
        assert "openai" in dialog.result_config().model_providers

        # Custom provider can be added and deleted.
        custom_id = dialog.add_custom_provider()
        assert custom_id in dialog.result_config().model_providers
        assert dialog.delete_provider_button.isEnabled()
        assert dialog.delete_selected_provider() is True
        assert custom_id not in dialog.result_config().model_providers
    finally:
        dialog.close()
        app.processEvents()


async def test_main_window_settings_save_persists_and_live_reloads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Saving settings on CodexMainWindow persists config.toml, saves keyring, and live-reloads."""
    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    keyring_store = _install_fake_keyring(monkeypatch)

    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        index=SqliteThreadIndex(db_path=tmp_path / "state.sqlite"),
        config=CodexConfig(),
    )
    controller = DesktopBackendController(engine=engine)
    window = CodexMainWindow(controller=controller, cwd=str(workspace))

    try:
        await window.start_backend()

        # Build updated config adding OpenRouter and setting it as default.
        updated_cfg = controller.config.model_copy(deep=True)
        updated_cfg.model_providers["openrouter"] = PROVIDER_PRESETS["openrouter"].model_copy(
            deep=True
        )
        updated_cfg.model_provider = "openrouter"
        updated_cfg.model = "qwen3-coder:30b"
        updated_cfg.model_context_window = 256_000
        updated_cfg.max_turn_iterations = 150
        updated_cfg.unlimited_turn_iterations = True
        updated_cfg.debug_logging = True

        await window.apply_settings(
            updated_cfg,
            pending_api_keys={"openrouter": "sk-or-live-secret"},
            discovered_models=["qwen3-coder:30b", "deepseek-r1"],
            persist=True,
        )
        app.processEvents()

        # 1. Persisted to CODEX_PY_HOME/config.toml (without writing raw API key!)
        config_toml = codex_home / "config.toml"
        assert config_toml.is_file()
        raw_toml = config_toml.read_text(encoding="utf-8")
        assert "openrouter" in raw_toml
        assert "qwen3-coder:30b" in raw_toml
        assert "sk-or-live-secret" not in raw_toml

        # Debug log file created when debug_logging=True
        assert (codex_home / "desktop.log").is_file()

        # Reloading from disk reflects the persisted defaults and provider.
        reloaded = load_config(cwd=workspace, home=codex_home).config
        assert reloaded.model_provider == "openrouter"
        assert reloaded.model == "qwen3-coder:30b"
        assert reloaded.max_turn_iterations == 150
        assert reloaded.unlimited_turn_iterations is True
        assert reloaded.debug_logging is True
        assert "openrouter" in reloaded.model_providers

        # Disabling debug_logging live detaches the desktop.log handler cleanly
        off_cfg = reloaded.model_copy(update={"debug_logging": False})
        await window.apply_settings(off_cfg, persist=True)
        reloaded_off = load_config(cwd=workspace, home=codex_home).config
        assert reloaded_off.debug_logging is False

        # 2. API key stored in OS keyring under provider display name.
        assert keyring_store[("codex-py", "OpenRouter")] == "sk-or-live-secret"

        # 3. Main window toolbar and controller updated live without restart.
        combo_items = [
            window.provider_combo.itemText(i) for i in range(window.provider_combo.count())
        ]
        assert "openrouter" in combo_items
        assert "fake" in combo_items
        assert window.provider_combo.currentText() == "openrouter"
        assert window.model_input.text() == "qwen3-coder:30b"
        assert window.available_models == []

        assert controller.config.model_provider == "openrouter"
        assert controller.config.model == "qwen3-coder:30b"
        assert "openrouter" in controller.config.model_providers
        assert engine.config.model_provider == "openrouter"
        assert "openrouter" in engine.config.model_providers

        # 4. A fresh CodexMainWindow without explicit provider/model picks up saved config.toml!
        fresh_window = CodexMainWindow(cwd=str(workspace))
        try:
            assert fresh_window.provider_combo.currentText() == "openrouter"
            assert fresh_window.model_input.text() == "qwen3-coder:30b"
        finally:
            fresh_window.close()
            app.processEvents()
    finally:
        await window.shutdown_backend()
        window.close()
        app.processEvents()


def test_open_settings_dialog_button_triggers_save_flow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Save applies edits immediately, keeps Settings open, and supports another tab."""
    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home_sync"
    workspace = tmp_path / "workspace_sync"
    workspace.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    keyring_store = _install_fake_keyring(monkeypatch)

    window = CodexMainWindow(cwd=str(workspace))
    try:
        assert window.settings_button.objectName() == "settingsButton"

        def _fake_exec(self: SettingsDialog) -> int:
            self.show()
            self.add_preset("openrouter")
            self.api_key_edit.setText("sk-or-dialog-flow")
            self.apply_probe_result(
                ProviderProbeResult(
                    ok=True,
                    models=["qwen3-coder:30b", "deepseek-r1"],
                    latency_ms=15.0,
                )
            )
            self.discovered_models_combo.setCurrentText("deepseek-r1")
            self.use_default_model_button.click()
            self._on_save_clicked()
            app.processEvents()

            assert self.isVisible()
            assert self.result() != QDialog.DialogCode.Accepted
            assert (codex_home / "config.toml").is_file()
            assert keyring_store[("codex-py", "OpenRouter")] == "sk-or-dialog-flow"

            self.tabs.setCurrentIndex(1)
            self.debug_logging_checkbox.setChecked(True)
            self._on_save_clicked()
            app.processEvents()
            assert self.isVisible()
            assert load_config(cwd=workspace, home=codex_home).config.debug_logging is True

            self.reject()
            return int(self.result())

        monkeypatch.setattr(SettingsDialog, "exec", _fake_exec)

        window.settings_button.click()
        app.processEvents()

        assert (codex_home / "config.toml").is_file()
        assert keyring_store[("codex-py", "OpenRouter")] == "sk-or-dialog-flow"
        assert window.provider_combo.currentText() == "openrouter"
        assert window.model_input.text() == "deepseek-r1"
        assert window.controller.config.model_provider == "openrouter"
        assert window.controller.config.model == "deepseek-r1"
        assert window.controller.config.debug_logging is True
        assert "openrouter" in window.controller.config.model_providers
        assert window.available_models == []
    finally:
        window.close()
        app.processEvents()


async def test_engine_respects_turn_step_limit_and_unlimited_mode(tmp_path: Path) -> None:
    """Engine reports when hitting max_turn_iterations and runs freely when unlimited."""
    # 1. Limited mode (max_turn_iterations=2): stops after 2 rounds with an explicit notice
    limited_script = [
        [
            ModelChunk(
                tool_calls=[
                    {"id": f"call_lim_{i}", "name": "list_dir", "arguments": {"path": "."}}
                ],
                finish_reason="tool_calls",
            )
        ]
        for i in range(4)
    ]
    limited_engine = CodexEngine(
        provider=FakeModelProvider(scripted_responses=limited_script),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_limited"),
        config=CodexConfig(max_turn_iterations=2, unlimited_turn_iterations=False),
    )
    t_lim = await limited_engine.start_thread(cwd=str(tmp_path), provider="fake", model="m1")
    turn_lim = await limited_engine.run_turn(
        thread_id=t_lim.id,
        inputs=[TextInput(text="Do many steps")],
    )
    agent_msgs = [it for it in turn_lim.items if isinstance(it, AgentMessageItem)]
    assert len(agent_msgs) == 1
    assert "step limit (2 steps)" in agent_msgs[0].text

    # 2. Unlimited mode: runs 12 tool-call rounds (> old hardcoded limit of 8)
    unlimited_script = [
        [
            ModelChunk(
                tool_calls=[
                    {"id": f"call_u_{i}", "name": "list_dir", "arguments": {"path": "."}}
                ],
                finish_reason="tool_calls",
            )
        ]
        for i in range(12)
    ] + [[ModelChunk(text_delta="Finished all 12 steps!", finish_reason="stop")]]
    unlimited_engine = CodexEngine(
        provider=FakeModelProvider(scripted_responses=unlimited_script),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_unlimited"),
        config=CodexConfig(max_turn_iterations=2, unlimited_turn_iterations=True),
    )
    t_unlim = await unlimited_engine.start_thread(cwd=str(tmp_path), provider="fake", model="m1")
    turn_unlim = await unlimited_engine.run_turn(
        thread_id=t_unlim.id,
        inputs=[TextInput(text="Run 12 steps")],
    )
    final_msgs = [
        it
        for it in turn_unlim.items
        if isinstance(it, AgentMessageItem) and it.phase == "final_answer"
    ]
    assert len(final_msgs) == 1
    assert final_msgs[0].text == "Finished all 12 steps!"


def test_delete_builtin_providers_persists_across_reload_and_blocks_last(
    tmp_path: Path,
) -> None:
    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    dialog = SettingsDialog(CodexConfig())
    try:
        # Delete built-in 'ollama' and 'lmstudio', leaving only 'openai'.
        assert dialog.select_provider("ollama")
        assert dialog.delete_provider_button.isEnabled()
        assert dialog.delete_selected_provider() is True

        assert dialog.select_provider("lmstudio")
        assert dialog.delete_provider_button.isEnabled()
        assert dialog.delete_selected_provider() is True

        # Last remaining provider ('openai') cannot be deleted.
        assert dialog.select_provider("openai")
        assert not dialog.delete_provider_button.isEnabled()
        assert dialog.delete_selected_provider() is False

        saved_cfg = dialog.result_config()
    finally:
        dialog.close()
        app.processEvents()

    assert set(saved_cfg.model_providers.keys()) == {"openai"}
    assert set(saved_cfg.deleted_providers) == {"ollama", "lmstudio"}

    # Persist to config.toml and reload -> deleted built-ins MUST NOT resurrect!
    save_user_config(saved_cfg, home=codex_home)
    reloaded = load_config(cwd=workspace, home=codex_home).config
    assert set(reloaded.model_providers.keys()) == {"openai"}
    assert set(reloaded.deleted_providers) == {"ollama", "lmstudio"}

    # Re-adding 'ollama' via preset removes it from deleted_providers cleanly.
    dialog2 = SettingsDialog(reloaded)
    try:
        new_id = dialog2.add_preset("ollama")
        assert new_id == "ollama"
        restored_cfg = dialog2.result_config()
    finally:
        dialog2.close()
        app.processEvents()

    assert "ollama" in restored_cfg.model_providers
    assert "ollama" not in restored_cfg.deleted_providers
    assert "lmstudio" in restored_cfg.deleted_providers


async def test_provider_show_in_chat_hides_from_chat_and_model_menu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    dialog = SettingsDialog(CodexConfig())
    try:
        assert dialog.select_provider("lmstudio")
        assert dialog.show_in_chat_checkbox.isChecked() is True
        dialog.show_in_chat_checkbox.setChecked(False)
        app.processEvents()

        # Hidden badge shown in Settings list
        current_item = dialog.provider_list.currentItem()
        assert current_item is not None
        assert "hidden" in current_item.text().lower()

        updated_cfg = dialog.result_config()
    finally:
        dialog.close()
        app.processEvents()

    assert updated_cfg.model_providers["lmstudio"].show_in_chat is False
    assert updated_cfg.model_providers["openai"].show_in_chat is True

    save_user_config(updated_cfg, home=codex_home)
    reloaded = load_config(cwd=workspace, home=codex_home).config
    assert reloaded.model_providers["lmstudio"].show_in_chat is False

    # Main window chat dropdown & model picker menu exclude hidden 'lmstudio'
    controller = DesktopBackendController(config=reloaded, persist_state=False)
    window = CodexMainWindow(controller=controller, cwd=str(workspace))
    try:
        combo_items = [
            window.provider_combo.itemText(i) for i in range(window.provider_combo.count())
        ]
        assert "openai" in combo_items
        assert "ollama" in combo_items
        assert "lmstudio" not in combo_items

        # Grouped model picker also excludes hidden 'lmstudio'.
        submenu_titles = [
            act.text()
            for act in window.model_picker_menu.actions()
            if act.menu() is not None
        ]
        assert not any("lmstudio" in title.lower() for title in submenu_titles)
    finally:
        window.close()
        app.processEvents()


async def test_settings_dialog_and_engine_custom_system_prompt(tmp_path: Path) -> None:
    """System prompt EN/RU versions edit independently, persist to config.toml, and apply live."""
    from collections.abc import AsyncIterator
    from typing import Any

    from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
    from codex_protocol import (
        DEFAULT_SYSTEM_PROMPT,
        DEFAULT_SYSTEM_PROMPT_RU,
        ProviderCapabilities,
        TextInput,
    )

    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home"

    # 1. Default config shows DEFAULT_SYSTEM_PROMPT (EN) with Reset disabled and yields None.
    dialog = SettingsDialog(CodexConfig())
    try:
        assert dialog.system_prompt_edit.toPlainText().strip() == DEFAULT_SYSTEM_PROMPT.strip()
        assert dialog.reset_system_prompt_button.isEnabled() is False
        assert dialog.result_config().system_prompt is None
        assert dialog.result_config().system_prompt_language == "en"
        assert dialog.result_config().system_prompts == {}

        # 2. Edit EN prompt, then switch to RU -> loads RU default without losing EN edits!
        custom_en = "You are a concise English Python architect.\nAlways add tests."
        dialog.system_prompt_edit.setPlainText(custom_en)
        app.processEvents()
        assert dialog.reset_system_prompt_button.isEnabled() is True

        ru_idx = dialog.system_prompt_language_combo.findData("ru")
        en_idx = dialog.system_prompt_language_combo.findData("en")
        assert ru_idx >= 0 and en_idx >= 0

        dialog.system_prompt_language_combo.setCurrentIndex(ru_idx)
        app.processEvents()
        assert dialog.system_prompt_edit.toPlainText().strip() == DEFAULT_SYSTEM_PROMPT_RU.strip()
        assert dialog.reset_system_prompt_button.isEnabled() is False

        # Edit RU prompt too -> both EN and RU persist independently!
        custom_ru = "Ты строгий Python-архитектор. Работай только в закрытой сети."
        dialog.system_prompt_edit.setPlainText(custom_ru)
        app.processEvents()
        assert dialog.reset_system_prompt_button.isEnabled() is True

        # Switch back to EN -> EN edit is still intact; switch back to RU -> RU edit is intact!
        dialog.system_prompt_language_combo.setCurrentIndex(en_idx)
        app.processEvents()
        assert dialog.system_prompt_edit.toPlainText().strip() == custom_en
        dialog.system_prompt_language_combo.setCurrentIndex(ru_idx)
        app.processEvents()
        assert dialog.system_prompt_edit.toPlainText().strip() == custom_ru

        saved_cfg = dialog.result_config()
        assert saved_cfg.system_prompt_language == "ru"
        assert saved_cfg.system_prompts == {"en": custom_en, "ru": custom_ru}
        assert saved_cfg.system_prompt == custom_ru
        save_user_config(saved_cfg, home=codex_home)

        reloaded = load_config(home=codex_home).config
        assert reloaded.system_prompt_language == "ru"
        assert reloaded.system_prompts == {"en": custom_en, "ru": custom_ru}
        assert reloaded.effective_system_prompt() == custom_ru
        assert reloaded.effective_system_prompt("en") == custom_en

        # 3. Reset button resets ONLY the currently selected language (RU), keeping EN intact!
        dialog.reset_system_prompt_button.click()
        app.processEvents()
        assert dialog.system_prompt_edit.toPlainText().strip() == DEFAULT_SYSTEM_PROMPT_RU.strip()
        assert dialog.reset_system_prompt_button.isEnabled() is False
        after_ru_reset = dialog.result_config()
        assert after_ru_reset.system_prompt_language == "ru"
        assert after_ru_reset.system_prompts == {"en": custom_en}
        assert after_ru_reset.effective_system_prompt() == DEFAULT_SYSTEM_PROMPT_RU
        assert after_ru_reset.effective_system_prompt("en") == custom_en
    finally:
        dialog.close()
        app.processEvents()

    # 4. CodexEngine uses the active language prompt and updates live on existing threads.
    class _CapturingProvider:
        name = "fake-sys"
        capabilities = ProviderCapabilities(streaming_tools=True)

        def __init__(self) -> None:
            self.system_messages: list[str] = []

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            del model, tools, reasoning_effort
            first_sys = next(
                (str(m.get("content", "")) for m in messages if m.get("role") == "system"),
                "",
            )
            self.system_messages.append(first_sys)
            yield ModelChunk(text_delta="OK", finish_reason="stop")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    provider = _CapturingProvider()
    cfg = CodexConfig(
        system_prompt_language="ru",
        system_prompts={"en": "English Rule Alpha", "ru": "Русское правило Бета"},
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="fake-sys")
    await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Hello")])
    assert "Русское правило Бета" in provider.system_messages[0]
    assert f"Workspace: {workspace}" in provider.system_messages[0]

    # Switching active prompt language to EN applies immediately on the next turn!
    engine.update_config(
        CodexConfig(
            system_prompt_language="en",
            system_prompts={"en": "English Rule Alpha", "ru": "Русское правило Бета"},
        )
    )
    await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Next")])
    assert "English Rule Alpha" in provider.system_messages[1]
    assert "Русское правило Бета" not in provider.system_messages[1]


async def test_chat_storage_location_setting_and_live_engine_switch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Chat storage supports default home, custom dir, and app-dir checkbox with live switching."""
    from codex_core import CodexEngine, FakeModelProvider, resolve_chat_storage_root

    app = _ensure_qapp()
    fake_home = tmp_path / "codex_home"
    fake_app_dir = tmp_path / "app_root"
    custom_dir = tmp_path / "my_chats"
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    monkeypatch.setenv("CODEX_PY_HOME", str(fake_home))
    monkeypatch.setenv("CODEX_PY_APP_DIR", str(fake_app_dir))

    # 1. Default -> home directory; custom dir -> custom; checkbox -> <app_dir>/.codex-py.
    dialog = SettingsDialog(CodexConfig())
    try:
        assert dialog.chat_storage_in_app_dir_checkbox.isChecked() is False
        assert dialog.chat_storage_dir_edit.isEnabled() is True
        assert dialog.browse_chat_storage_button.isEnabled() is True
        assert str(fake_home / "sessions") in dialog.chat_storage_path_label.text()

        # Enter custom folder
        dialog.chat_storage_dir_edit.setText(str(custom_dir))
        app.processEvents()
        cfg_custom = dialog.result_config()
        assert cfg_custom.chat_storage_in_app_dir is False
        assert cfg_custom.chat_storage_dir == str(custom_dir)
        assert resolve_chat_storage_root(cfg_custom) == custom_dir.resolve()
        assert str(custom_dir / "sessions") in dialog.chat_storage_path_label.text()

        # Check "Store in application directory" -> disables path edit/browse & resolves app dir
        dialog.chat_storage_in_app_dir_checkbox.setChecked(True)
        app.processEvents()
        assert dialog.chat_storage_dir_edit.isEnabled() is False
        assert dialog.browse_chat_storage_button.isEnabled() is False
        assert str(fake_app_dir / ".codex-py" / "sessions") in dialog.chat_storage_path_label.text()

        cfg_app = dialog.result_config()
        assert cfg_app.chat_storage_in_app_dir is True
        assert resolve_chat_storage_root(cfg_app) == (fake_app_dir / ".codex-py").resolve()
        save_user_config(cfg_app, home=fake_home)

        reloaded = load_config(home=fake_home).config
        assert reloaded.chat_storage_in_app_dir is True
        assert reloaded.chat_storage_dir == str(custom_dir)
        assert resolve_chat_storage_root(reloaded) == (fake_app_dir / ".codex-py").resolve()

        # Unchecking restores previously entered custom path cleanly
        dialog.chat_storage_in_app_dir_checkbox.setChecked(False)
        app.processEvents()
        assert dialog.chat_storage_dir_edit.isEnabled() is True
        assert dialog.chat_storage_dir_edit.text() == str(custom_dir)
    finally:
        dialog.close()
        app.processEvents()

    # 2. CodexEngine uses resolved storage root and hot-swaps store + index live on update_config.
    engine = CodexEngine(provider=FakeModelProvider(), config=CodexConfig())
    t_home = await engine.start_thread(cwd=str(workspace), provider="fake", title="Home Chat")
    assert (fake_home / "sessions" / f"{t_home.id}.jsonl").is_file()

    engine.update_config(CodexConfig(chat_storage_in_app_dir=True))
    t_app = await engine.start_thread(cwd=str(workspace), provider="fake", title="App Dir Chat")
    assert (fake_app_dir / ".codex-py" / "sessions" / f"{t_app.id}.jsonl").is_file()
    assert not (fake_home / "sessions" / f"{t_app.id}.jsonl").exists()

    engine.update_config(CodexConfig(chat_storage_dir=str(custom_dir)))
    t_custom = await engine.start_thread(cwd=str(workspace), provider="fake", title="Custom Chat")
    assert (custom_dir / "sessions" / f"{t_custom.id}.jsonl").is_file()


async def test_approval_policy_never_allows_file_writes_with_or_without_yolo(
    tmp_path: Path,
) -> None:
    """ApprovalPolicy.NEVER auto-approves mutating tools (never blocks file writes in YOLO)."""
    from collections.abc import AsyncIterator
    from typing import Any

    from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
    from codex_protocol import ProviderCapabilities
    from codex_server import CodexAppServer

    class _WriteFileProvider:
        name = "fake-writer"
        capabilities = ProviderCapabilities(streaming_tools=True)

        def __init__(self, filename: str, content: str) -> None:
            self._filename = filename
            self._content = content
            self._step = 0

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            del model, messages, tools, reasoning_effort
            if self._step == 0:
                self._step += 1
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_write_1",
                            "name": "write_file",
                            "arguments": {
                                "path": self._filename,
                                "content": self._content,
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            yield ModelChunk(text_delta="File written.", finish_reason="stop")

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    cfg = CodexConfig(approval_policy=ApprovalPolicy.NEVER)
    provider = _WriteFileProvider("hello.txt", "created with never + yolo")
    server = CodexAppServer(config=cfg)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
        approval_gate=server.approval_gate,
    )
    server._engine = engine
    engine.set_global_event_listener(server._emit_event)

    approval_prompts: list[Any] = []
    async with DesktopBackendController(
        engine=engine,
        config=cfg,
        on_approval_requested=approval_prompts.append,
        persist_state=False,
    ) as controller:
        controller.set_auto_approve(True)
        thread_ui = await controller.create_thread(
            cwd=str(workspace),
            provider="fake-writer",
            model="fake-model",
            approval_policy=ApprovalPolicy.NEVER,
        )
        handle = await controller.send_prompt(
            thread_ui.thread.id,
            "Write hello.txt",
            provider="fake-writer",
            model="fake-model",
        )
        await handle.wait()

    assert (workspace / "hello.txt").read_text(encoding="utf-8") == "created with never + yolo"
    assert approval_prompts == []
