"""Tests for per-provider manual models (context & reasoning) and cascading main-screen picker."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from codex_core import (
    CodexEngine,
    JsonlRolloutStore,
    OpenAICompatibleProvider,
    ProviderProbeResult,
    load_config,
    save_user_config,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.widgets.settings_dialog import SettingsDialog
from codex_desktop.window import CodexMainWindow
from codex_protocol import (
    CodexConfig,
    ModelProviderConfig,
    ProviderCapabilities,
    ProviderModelConfig,
    ReasoningEffort,
    TextInput,
    WireApi,
)


def _ensure_qapp() -> Any:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


def test_provider_models_config_toml_round_trip_and_effective_resolution(tmp_path: Path) -> None:
    cfg = CodexConfig(model_provider="minimax", model="MiniMax-M3.1-Flash")
    cfg.model_providers["minimax"] = ModelProviderConfig(
        name="MiniMax",
        base_url="https://api.minimax.io/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
        context_window=200_000,
        capabilities=ProviderCapabilities(reasoning=True),
        models=[
            ProviderModelConfig(
                id="MiniMax-M3.1-Flash",
                display_name="MiniMax Flash",
                context_window=384_000,
                reasoning_supported=True,
                default_reasoning_effort=ReasoningEffort.HIGH,
                supported_reasoning_efforts=[
                    ReasoningEffort.LOW,
                    ReasoningEffort.HIGH,
                    ReasoningEffort.EXTRA_HIGH,
                ],
            ),
            ProviderModelConfig(
                id="MiniMax-Fast-NoThink",
                display_name="MiniMax Fast",
                context_window=64_000,
                reasoning_supported=False,
                default_reasoning_effort=ReasoningEffort.LOW,
                supported_reasoning_efforts=[],
            ),
        ],
    )

    save_user_config(cfg, home=tmp_path)
    loaded = load_config(cwd=tmp_path, home=tmp_path).config

    saved_prov = loaded.model_providers["minimax"]
    assert len(saved_prov.models) == 2
    assert saved_prov.models[0].id == "MiniMax-M3.1-Flash"
    assert saved_prov.models[0].display_name == "MiniMax Flash"
    assert saved_prov.models[0].context_window == 384_000
    assert saved_prov.models[0].supported_reasoning_efforts == [
        ReasoningEffort.LOW,
        ReasoningEffort.HIGH,
        ReasoningEffort.EXTRA_HIGH,
    ]
    assert saved_prov.models[1].reasoning_supported is False
    assert saved_prov.models[1].context_window == 64_000

    # Per-model context window & reasoning resolution
    assert loaded.effective_context_window("minimax", "MiniMax-M3.1-Flash") == 384_000
    assert loaded.effective_context_window("minimax", "MiniMax-Fast-NoThink") == 64_000
    assert loaded.effective_context_window("minimax", "unknown-model") == 200_000

    assert loaded.effective_reasoning_effort("minimax", "MiniMax-M3.1-Flash") == "high"
    assert (
        loaded.effective_reasoning_effort(
            "minimax",
            "MiniMax-M3.1-Flash",
            override=ReasoningEffort.EXTRA_HIGH,
        )
        == "extra_high"
    )
    assert (
        loaded.effective_reasoning_effort(
            "minimax",
            "MiniMax-Fast-NoThink",
            override=ReasoningEffort.HIGH,
        )
        is None
    )


@pytest.mark.asyncio
async def test_provider_and_engine_honor_per_model_reasoning_override(tmp_path: Path) -> None:
    captured_payloads: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        body = (
            b'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\n'
            b"data: [DONE]\n\n"
        )
        return httpx.Response(200, content=body, request=request)

    prov_cfg = ModelProviderConfig(
        name="MixedProvider",
        base_url="https://mock.local/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
        capabilities=ProviderCapabilities(reasoning=False),
        models=[
            ProviderModelConfig(
                id="reasoner-1",
                reasoning_supported=True,
                default_reasoning_effort=ReasoningEffort.MEDIUM,
            ),
            ProviderModelConfig(
                id="plain-1",
                reasoning_supported=False,
            ),
        ],
    )
    cfg = CodexConfig(model_provider="mixed", model="reasoner-1")
    cfg.model_providers["mixed"] = prov_cfg

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(prov_cfg, http_client=client, retry_base_delay=0.0)
        engine = CodexEngine(
            provider=provider,
            store=JsonlRolloutStore(tmp_path / "sessions"),
            config=cfg,
            enable_subagents=False,
        )
        thread = await engine.start_thread(cwd=str(tmp_path), provider="mixed", model="reasoner-1")
        await engine.run_turn(
            thread_id=thread.id,
            inputs=[TextInput(text="think hard")],
            reasoning_effort=ReasoningEffort.EXTRA_HIGH,
        )
        await engine.run_turn(
            thread_id=thread.id,
            inputs=[TextInput(text="fast reply")],
            model="plain-1",
            reasoning_effort=ReasoningEffort.HIGH,
        )

    assert len(captured_payloads) == 2
    assert captured_payloads[0]["model"] == "reasoner-1"
    assert captured_payloads[0]["reasoning_effort"] == "extra_high"
    assert captured_payloads[1]["model"] == "plain-1"
    assert "reasoning_effort" not in captured_payloads[1]


def test_settings_dialog_add_edit_remove_provider_models() -> None:
    _ensure_qapp()
    cfg = CodexConfig()
    dialog = SettingsDialog(cfg)
    dialog.select_provider("openai")

    # Add model 1 with reasoning enabled and custom context window
    idx1 = dialog.add_provider_model()
    assert idx1 == 0
    dialog.model_id_edit.setText("gpt-5.3-codex")
    dialog.model_display_name_edit.setText("GPT-5.3 Codex")
    dialog.model_context_window_spin.setValue(400_000)
    dialog.model_reasoning_supported_checkbox.setChecked(True)
    high_idx = dialog.model_default_reasoning_combo.findData(ReasoningEffort.HIGH.value)
    dialog.model_default_reasoning_combo.setCurrentIndex(high_idx)
    dialog.model_effort_low_cb.setChecked(False)
    dialog.model_effort_medium_cb.setChecked(True)
    dialog.model_effort_high_cb.setChecked(True)
    dialog.model_effort_extra_high_cb.setChecked(True)

    # Add model 2 without reasoning
    idx2 = dialog.add_provider_model()
    assert idx2 == 1
    dialog.model_id_edit.setText("gpt-4.1-mini")
    dialog.model_context_window_spin.setValue(128_000)
    dialog.model_reasoning_supported_checkbox.setChecked(False)
    assert dialog.model_default_reasoning_combo.isEnabled() is False

    # Add discovered model in 1 click
    dialog.apply_probe_result(ProviderProbeResult(ok=True, models=["gpt-5.3-mini"]))
    assert dialog.add_discovered_model_button.isEnabled() is True
    dialog.add_discovered_model_button.click()
    assert dialog.provider_models_list.count() == 3

    # Remove the third model
    assert dialog.remove_selected_provider_model() is True
    assert dialog.provider_models_list.count() == 2

    # Switch away and back — both models must persist cleanly
    dialog.select_provider("ollama")
    dialog.select_provider("openai")
    assert dialog.provider_models_list.count() == 2

    result = dialog.result_config()
    saved_models = result.model_providers["openai"].models
    assert [m.id for m in saved_models] == ["gpt-5.3-codex", "gpt-4.1-mini"]
    assert saved_models[0].context_window == 400_000
    assert saved_models[0].default_reasoning_effort == ReasoningEffort.HIGH
    assert saved_models[0].supported_reasoning_efforts == [
        ReasoningEffort.MEDIUM,
        ReasoningEffort.HIGH,
        ReasoningEffort.EXTRA_HIGH,
    ]
    assert saved_models[1].reasoning_supported is False
    assert saved_models[1].context_window == 128_000
    dialog.close()


def test_main_window_cascading_provider_model_reasoning_menu(tmp_path: Path) -> None:
    _ensure_qapp()
    cfg = CodexConfig(model_provider="minimax", model="MiniMax-M3.1-Flash")
    cfg.model_providers["minimax"] = ModelProviderConfig(
        name="MiniMax",
        base_url="https://api.minimax.io/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
        capabilities=ProviderCapabilities(reasoning=True),
        models=[
            ProviderModelConfig(
                id="MiniMax-M3.1-Flash",
                display_name="MiniMax Flash",
                context_window=384_000,
                reasoning_supported=True,
                default_reasoning_effort=ReasoningEffort.HIGH,
                supported_reasoning_efforts=[
                    ReasoningEffort.LOW,
                    ReasoningEffort.MEDIUM,
                    ReasoningEffort.HIGH,
                ],
            ),
            ProviderModelConfig(
                id="MiniMax-NoThink",
                context_window=64_000,
                reasoning_supported=False,
            ),
        ],
    )
    cfg.model_providers["openai"].models = [
        ProviderModelConfig(
            id="gpt-5.3-codex",
            context_window=256_000,
            reasoning_supported=True,
            default_reasoning_effort=ReasoningEffort.MEDIUM,
            supported_reasoning_efforts=[ReasoningEffort.MEDIUM, ReasoningEffort.EXTRA_HIGH],
        )
    ]

    controller = DesktopBackendController(
        config=cfg,
        state_file=tmp_path / "desktop_state.json",
        persist_state=False,
    )
    window = CodexMainWindow(controller=controller, cwd=str(tmp_path))

    # Initial button label shows display name + default reasoning effort
    assert "MiniMax Flash" in window.model_picker_button.text()
    assert "High" in window.model_picker_button.text()
    assert window.selected_reasoning_effort() == ReasoningEffort.HIGH
    assert "384,000" in window.token_label.text()

    # Provider groups contain models; reasoning models expose their efforts in a nested submenu.
    top_actions = window.model_picker_menu.actions()
    minimax_action = next(a for a in top_actions if "MiniMax (minimax)" in a.text())
    minimax_menu = minimax_action.menu()
    assert minimax_menu is not None
    flash_action = next(a for a in minimax_menu.actions() if "MiniMax Flash" in a.text())
    flash_submenu = flash_action.menu()
    assert flash_submenu is not None
    submenu_labels = [a.text() for a in flash_submenu.actions()]
    assert any("Low" in lbl for lbl in submenu_labels)
    assert any("Medium" in lbl for lbl in submenu_labels)
    assert any("High" in lbl for lbl in submenu_labels)
    assert not any("Extra High" in lbl for lbl in submenu_labels)

    # Trigger "Low" inside the hover submenu -> switches reasoning mode live
    low_action = next(a for a in flash_submenu.actions() if "Low" in a.text())
    low_action.trigger()
    assert window.selected_model() == "MiniMax-M3.1-Flash"
    assert window.selected_reasoning_effort() == ReasoningEffort.LOW
    assert "Low" in window.model_picker_button.text()

    # Non-reasoning model is a direct action (no submenu) and updates context window to 64,000
    top_actions = window.model_picker_menu.actions()
    minimax_action = next(a for a in top_actions if "MiniMax (minimax)" in a.text())
    minimax_menu = minimax_action.menu()
    assert minimax_menu is not None
    nothink_action = next(a for a in minimax_menu.actions() if "MiniMax-NoThink" in a.text())
    assert nothink_action.menu() is None
    nothink_action.trigger()
    assert window.selected_model() == "MiniMax-NoThink"
    assert window.selected_reasoning_effort() is None
    assert "64,000" in window.token_label.text()

    # Switch to another saved provider's model + reasoning effort directly via nested submenu!
    top_actions = window.model_picker_menu.actions()
    openai_action = next(a for a in top_actions if "OpenAI (openai)" in a.text())
    openai_menu = openai_action.menu()
    assert openai_menu is not None
    codex_action = next(a for a in openai_menu.actions() if "gpt-5.3-codex" in a.text())
    codex_submenu = codex_action.menu()
    assert codex_submenu is not None
    xhigh_action = next(a for a in codex_submenu.actions() if "Extra High" in a.text())
    xhigh_action.trigger()

    assert window.selected_provider() == "openai"
    assert window.selected_model() == "gpt-5.3-codex"
    assert window.selected_reasoning_effort() == ReasoningEffort.EXTRA_HIGH
    assert "256,000" in window.token_label.text()
    assert window.provider_combo.currentText() == "openai"
    assert window.model_input.text() == "gpt-5.3-codex"
    window.close()


def test_model_picker_lists_only_saved_models_in_provider_groups(tmp_path: Path) -> None:
    _ensure_qapp()
    cfg = CodexConfig(model_provider="ollama", model="unlisted-current-model")
    cfg.model_providers["ollama"].models = []
    cfg.model_providers["openai"].models = [
        ProviderModelConfig(id="gpt-from-second-provider", reasoning_supported=False)
    ]
    cfg.model_providers["lmstudio"].show_in_chat = False
    cfg.model_providers["lmstudio"].models = [
        ProviderModelConfig(id="hidden-model", reasoning_supported=False)
    ]
    controller = DesktopBackendController(config=cfg, persist_state=False)
    window = CodexMainWindow(controller=controller, cwd=str(tmp_path))
    try:
        window._apply_config_to_ui(
            cfg,
            discovered_models_by_provider={
                "ollama": ["discovered-local"],
                "openai": ["discovered-remote"],
            },
        )
        top_actions = window.model_picker_menu.actions()
        assert [action.text() for action in top_actions] == ["OpenAI (openai)"]
        assert all(action.menu() is not None for action in top_actions)
        assert not any(action.isSeparator() for action in top_actions)

        openai_menu = top_actions[0].menu()
        assert openai_menu is not None
        model_labels = [action.text() for action in openai_menu.actions()]
        assert len(model_labels) == 1
        assert model_labels[0].startswith("gpt-from-second-provider")
        assert window.available_models == []
        assert window._available_models_by_provider["openai"] == ["gpt-from-second-provider"]
    finally:
        window.close()


@pytest.mark.asyncio
async def test_chat_composer_mounts_provider_model_and_pins_per_chat_across_restart(
    tmp_path: Path,
) -> None:
    _ensure_qapp()
    cfg = CodexConfig(model_provider="minimax", model="MiniMax-M3.1-Flash")
    cfg.model_providers["minimax"] = ModelProviderConfig(
        name="MiniMax",
        base_url="https://api.minimax.io/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
        capabilities=ProviderCapabilities(reasoning=True),
        models=[
            ProviderModelConfig(
                id="MiniMax-M3.1-Flash",
                display_name="MiniMax Flash",
                context_window=384_000,
                reasoning_supported=True,
                default_reasoning_effort=ReasoningEffort.HIGH,
            ),
        ],
    )
    cfg.model_providers["openai"].models = [
        ProviderModelConfig(
            id="gpt-5.3-codex",
            context_window=256_000,
            reasoning_supported=True,
            default_reasoning_effort=ReasoningEffort.MEDIUM,
        )
    ]

    state_file = tmp_path / "desktop_state.json"
    sessions_dir = tmp_path / "sessions"
    engine1 = CodexEngine(
        store=JsonlRolloutStore(sessions_dir),
        config=cfg,
        enable_subagents=False,
    )
    controller1 = DesktopBackendController(
        engine=engine1,
        config=cfg,
        state_file=state_file,
        persist_state=True,
    )
    await controller1.start()
    window = CodexMainWindow(controller=controller1, cwd=str(tmp_path))
    try:
        # Only the combined Model/Reasoning button is visible; provider selection lives in its menu.
        assert window.provider_combo.isHidden() is True
        assert window.chat_panel.isAncestorOf(window.model_picker_button) is True
        assert window.chat_panel._model_controls_layout.count() == 1
        assert window.chat_panel._model_controls_layout.itemAt(0).widget() is (
            window.model_picker_button
        )

        chat_a = await controller1.create_thread(
            cwd=str(tmp_path),
            provider="minimax",
            model="MiniMax-M3.1-Flash",
            reasoning_effort=ReasoningEffort.HIGH,
            title="Chat A",
        )
        chat_b = await controller1.create_thread(
            cwd=str(tmp_path),
            provider="minimax",
            model="MiniMax-M3.1-Flash",
            reasoning_effort=ReasoningEffort.HIGH,
            title="Chat B",
        )

        # Pin Chat A -> MiniMax Flash (LOW)
        window.select_thread(chat_a.thread.id)
        window.select_provider_model(
            "minimax",
            "MiniMax-M3.1-Flash",
            reasoning_effort=ReasoningEffort.LOW,
        )

        # Pin Chat B -> OpenAI gpt-5.3-codex (EXTRA_HIGH)
        window.select_thread(chat_b.thread.id)
        window.select_provider_model(
            "openai",
            "gpt-5.3-codex",
            reasoning_effort=ReasoningEffort.EXTRA_HIGH,
        )

        # Re-applying global config must not reset the active chat's explicit pin.
        window._apply_config_to_ui(cfg)
        assert window.selected_provider() == "openai"
        assert window.selected_model() == "gpt-5.3-codex"
        assert window.selected_reasoning_effort() == ReasoningEffort.EXTRA_HIGH

        # Switching back to Chat A restores Chat A's pinned provider/model/reasoning & context
        window.select_thread(chat_a.thread.id)
        assert window.selected_provider() == "minimax"
        assert window.selected_model() == "MiniMax-M3.1-Flash"
        assert window.selected_reasoning_effort() == ReasoningEffort.LOW
        assert "384,000" in window.token_label.text()

        # Switching to Chat B restores Chat B's pinned provider/model/reasoning & context
        window.select_thread(chat_b.thread.id)
        assert window.selected_provider() == "openai"
        assert window.selected_model() == "gpt-5.3-codex"
        assert window.selected_reasoning_effort() == ReasoningEffort.EXTRA_HIGH
        assert "256,000" in window.token_label.text()
    finally:
        window.close()
        await controller1.close()

    # Simulate fresh app restart: pins from desktop_state.json restore per-chat settings!
    engine2 = CodexEngine(
        store=JsonlRolloutStore(sessions_dir),
        config=cfg,
        enable_subagents=False,
    )
    controller2 = DesktopBackendController(
        engine=engine2,
        config=cfg,
        state_file=state_file,
        persist_state=True,
    )
    await controller2.start()
    try:
        await controller2.refresh_threads()
        restored_a = controller2.get_thread_model(chat_a.thread.id)
        restored_b = controller2.get_thread_model(chat_b.thread.id)
        assert restored_a is not None
        assert restored_b is not None
        assert restored_a.thread.provider == "minimax"
        assert restored_a.thread.model == "MiniMax-M3.1-Flash"
        assert restored_a.thread.reasoning_effort == ReasoningEffort.LOW
        assert restored_b.thread.provider == "openai"
        assert restored_b.thread.model == "gpt-5.3-codex"
        assert restored_b.thread.reasoning_effort == ReasoningEffort.EXTRA_HIGH
    finally:
        await controller2.close()
