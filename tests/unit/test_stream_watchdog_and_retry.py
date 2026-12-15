"""Tests for Codex-style active-session hang/stall watchdog and stream auto-retry."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    OpenAICompatibleProvider,
    OpenAIResponsesProvider,
    ProviderError,
    StreamIdleTimeoutError,
    load_config,
    save_user_config,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.widgets.chat_panel import ActivityIndicatorWidget, ChatPanelWidget
from codex_desktop.widgets.settings_dialog import SettingsDialog
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    CodexConfig,
    ErrorEvent,
    ItemCompletedEvent,
    ItemStatus,
    ModelProviderConfig,
    ProtocolEvent,
    ProviderCapabilities,
    ServerRequestResolvedEvent,
    TextInput,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    WireApi,
)


class _ScriptedStreamProvider:
    """Custom ModelProvider whose ``stream()`` runs scripted async behaviors per call."""

    name = "scripted-watchdog"
    capabilities = ProviderCapabilities()

    def __init__(self, scripts: list[Any]) -> None:
        self._scripts = list(scripts)
        self.calls: int = 0

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        idx = self.calls
        self.calls += 1
        behavior = self._scripts[min(idx, len(self._scripts) - 1)]
        async for chunk in behavior():
            yield chunk


def _make_config(
    *,
    idle_timeout: float = 0.08,
    max_retries: int = 2,
) -> CodexConfig:
    cfg = CodexConfig(model_provider="ollama", model="test-model")
    cfg.model_providers["ollama"] = cfg.model_providers["ollama"].model_copy(
        update={
            "stream_idle_timeout_seconds": idle_timeout,
            "stream_max_retries": max_retries,
        }
    )
    return cfg


@pytest.mark.asyncio
async def test_stalled_stream_triggers_watchdog_and_recovers_on_retry(tmp_path: Path) -> None:
    async def hang_forever() -> AsyncIterator[ModelChunk]:
        await asyncio.sleep(5.0)
        yield ModelChunk(text_delta="never")

    async def succeed() -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Recovered cleanly!")
        yield ModelChunk(finish_reason="stop")

    provider = _ScriptedStreamProvider([hang_forever, succeed])
    store = JsonlRolloutStore(tmp_path / "sessions")
    cfg = _make_config(idle_timeout=0.08, max_retries=2)
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=cfg,
        enable_subagents=False,
        stream_retry_base_delay=0.01,
    )

    events: list[ProtocolEvent] = []

    async def on_event(ev: ProtocolEvent) -> None:
        events.append(ev)

    thread = await engine.start_thread(cwd=str(tmp_path), provider="ollama", model="test-model")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="hello")],
        on_event=on_event,
    )

    assert provider.calls == 2
    assert turn.status == TurnStatus.COMPLETED
    reconnecting_events = [
        ev for ev in events if isinstance(ev, ErrorEvent) and ev.recoverable
    ]
    assert len(reconnecting_events) == 1
    assert reconnecting_events[0].code == "stream_reconnecting"
    assert "Reconnecting... 1/2" in reconnecting_events[0].message
    assert "idle timeout" in reconnecting_events[0].message.lower()

    completed = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed) == 1
    assert completed[0].final_response == "Recovered cleanly!"


@pytest.mark.asyncio
async def test_active_slow_stream_resets_idle_timer_on_every_chunk(tmp_path: Path) -> None:
    async def steady_chunks() -> AsyncIterator[ModelChunk]:
        for word in ("one ", "two ", "three ", "four"):
            await asyncio.sleep(0.04)
            yield ModelChunk(text_delta=word)
        yield ModelChunk(finish_reason="stop")

    provider = _ScriptedStreamProvider([steady_chunks])
    store = JsonlRolloutStore(tmp_path / "sessions")
    # Total duration ~0.16s > idle_timeout (0.10s), but every chunk arrives within 0.04s!
    cfg = _make_config(idle_timeout=0.10, max_retries=0)
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=cfg,
        enable_subagents=False,
        stream_retry_base_delay=0.01,
    )

    thread = await engine.start_thread(cwd=str(tmp_path), provider="ollama", model="test-model")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="stream slowly")],
    )

    assert provider.calls == 1
    assert turn.status == TurnStatus.COMPLETED
    assert any(
        isinstance(item, AgentMessageItem) and item.text == "one two three four"
        for item in turn.items
    )


@pytest.mark.asyncio
async def test_exhausted_retries_fail_turn_and_allow_immediate_next_turn(tmp_path: Path) -> None:
    async def hang_forever() -> AsyncIterator[ModelChunk]:
        await asyncio.sleep(5.0)
        yield ModelChunk(text_delta="never")

    async def healthy_next_turn() -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Next turn works!")
        yield ModelChunk(finish_reason="stop")

    # First turn tries initial + 1 retry (both hang); second turn succeeds immediately.
    provider = _ScriptedStreamProvider([hang_forever, hang_forever, healthy_next_turn])
    store = JsonlRolloutStore(tmp_path / "sessions")
    cfg = _make_config(idle_timeout=0.06, max_retries=1)
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=cfg,
        enable_subagents=False,
        stream_retry_base_delay=0.01,
    )

    events: list[ProtocolEvent] = []

    async def on_event(ev: ProtocolEvent) -> None:
        events.append(ev)

    thread = await engine.start_thread(cwd=str(tmp_path), provider="ollama", model="test-model")
    failed_turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="first")],
        on_event=on_event,
    )

    assert failed_turn.status == TurnStatus.FAILED
    assert failed_turn.error is not None
    assert "idle timeout" in failed_turn.error.lower()
    assert any(isinstance(ev, TurnFailedEvent) for ev in events)

    # Thread must be cleanly released so the next turn succeeds without "already has active turn".
    next_turn = await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="second")])
    assert next_turn.status == TurnStatus.COMPLETED
    assert provider.calls == 3


@pytest.mark.asyncio
async def test_mid_stream_stall_finalizes_partial_item_before_retry(tmp_path: Path) -> None:
    async def partial_then_hang() -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Partial...")
        await asyncio.sleep(5.0)

    async def complete_answer() -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Complete answer.")
        yield ModelChunk(finish_reason="stop")

    provider = _ScriptedStreamProvider([partial_then_hang, complete_answer])
    store = JsonlRolloutStore(tmp_path / "sessions")
    cfg = _make_config(idle_timeout=0.06, max_retries=1)
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=cfg,
        enable_subagents=False,
        stream_retry_base_delay=0.01,
    )

    events: list[ProtocolEvent] = []

    async def on_event(ev: ProtocolEvent) -> None:
        events.append(ev)

    thread = await engine.start_thread(cwd=str(tmp_path), provider="ollama", model="test-model")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="write")],
        on_event=on_event,
    )

    assert turn.status == TurnStatus.COMPLETED
    completed_agent_items = [
        ev.item
        for ev in events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, AgentMessageItem)
    ]
    assert len(completed_agent_items) == 2
    assert completed_agent_items[0].status == ItemStatus.FAILED
    assert completed_agent_items[0].text == "Partial..."
    assert completed_agent_items[1].status == ItemStatus.COMPLETED
    assert completed_agent_items[1].text == "Complete answer."


@pytest.mark.asyncio
async def test_premature_empty_sse_streams_raise_retryable_provider_error() -> None:
    def _empty_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=b"",
        )

    transport = httpx.MockTransport(_empty_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        chat_cfg = ModelProviderConfig(
            name="MockChat",
            base_url="https://mock.local/v1",
            wire_api=WireApi.CHAT_COMPLETIONS,
            require_api_key=False,
        )
        chat_provider = OpenAICompatibleProvider(chat_cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderError) as chat_exc:
            async for _ in chat_provider.stream(
                model="m",
                messages=[{"role": "user", "content": "hi"}],
            ):
                pass
        assert chat_exc.value.retryable is True

        resp_cfg = ModelProviderConfig(
            name="MockResponses",
            base_url="https://mock.local/v1",
            wire_api=WireApi.RESPONSES,
            require_api_key=False,
        )
        resp_provider = OpenAIResponsesProvider(resp_cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderError) as resp_exc:
            async for _ in resp_provider.stream(
                model="m",
                messages=[{"role": "user", "content": "hi"}],
            ):
                pass
        assert resp_exc.value.retryable is True


def test_stream_watchdog_config_toml_round_trip(tmp_path: Path) -> None:
    cfg = CodexConfig()
    cfg.model_providers["ollama"] = cfg.model_providers["ollama"].model_copy(
        update={
            "stream_idle_timeout_seconds": 180.0,
            "stream_max_retries": 5,
        }
    )
    save_user_config(cfg, home=tmp_path)
    loaded = load_config(cwd=tmp_path, home=tmp_path).config

    assert loaded.effective_stream_idle_timeout("ollama") == 180.0
    assert loaded.effective_stream_max_retries("ollama") == 5


@pytest.mark.asyncio
async def test_desktop_controller_surfaces_recoverable_reconnect_without_error_state(
    tmp_path: Path,
) -> None:
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(tmp_path / "sessions"),
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    controller = DesktopBackendController(
        engine=engine,
        config=CodexConfig(model_provider="fake", model="fake"),
        state_file=tmp_path / "desktop_state.json",
    )
    await controller.start()
    try:
        model = await controller.create_thread(cwd=str(tmp_path), provider="fake", model="fake")
        model.run_state = "running"

        await controller._handle_event(
            ErrorEvent(
                code="stream_reconnecting",
                message="Reconnecting... 1/3 (Stream idle timeout after 120.0s)",
                thread_id=model.thread.id,
                turn_id="turn_1",
                recoverable=True,
                seq=10,
            )
        )
        assert model.run_state == "running"
        assert "Reconnecting... 1/3" in model.activity_text
        assert model.last_error is None
        assert model.last_activity_at is not None

        # Non-recoverable error still transitions to error state cleanly
        await controller._handle_event(
            ErrorEvent(
                code="fatal_error",
                message="Fatal failure",
                thread_id=model.thread.id,
                turn_id="turn_1",
                recoverable=False,
                seq=11,
            )
        )
        assert model.run_state == "error"
        assert model.last_error == "Fatal failure"
    finally:
        await controller.close()


def test_settings_dialog_and_activity_indicator_watchdog_ui() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    assert app is not None

    cfg = CodexConfig()
    dialog = SettingsDialog(cfg)
    dialog.select_provider("ollama")
    dialog.stream_idle_timeout_spin.setValue(95.0)
    dialog.stream_max_retries_spin.setValue(4)
    result = dialog.result_config()
    assert result.model_providers["ollama"].stream_idle_timeout_seconds == 95.0
    assert result.model_providers["ollama"].stream_max_retries == 4
    dialog.close()

    indicator = ActivityIndicatorWidget()
    indicator.set_activity("running", "Reconnecting... 1/3 (Stream idle timeout)")
    assert "retry" in indicator.timer_text
    assert "Reconnecting... 1/3" in indicator.toolTip()

    indicator.set_activity("running", "Thinking (ollama / qwen)...")
    # Simulate 50 seconds of silence with no incoming chunks
    indicator._last_activity_at = time.monotonic() - 50.0
    indicator._update_elapsed_label()
    assert "idle" in indicator.timer_text
    assert "stream watchdog active" in indicator.toolTip()

    indicator.note_activity()
    indicator._update_elapsed_label()
    assert "idle" not in indicator.timer_text
    indicator.close()


def test_stream_idle_timeout_error_attributes() -> None:
    err = StreamIdleTimeoutError(45.0, "MiniMax")
    assert err.retryable is True
    assert err.timeout_seconds == 45.0
    assert "45.0s" in str(err)
    assert "MiniMax" in str(err)


@pytest.mark.asyncio
async def test_turn_timer_does_not_reset_on_approval_resolved_or_thread_switch(
    tmp_path: Path,
) -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    assert app is not None

    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(tmp_path / "sessions"),
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    controller = DesktopBackendController(
        engine=engine,
        config=CodexConfig(model_provider="fake", model="fake"),
        state_file=tmp_path / "desktop_state.json",
    )
    await controller.start()
    try:
        running_model = await controller.create_thread(
            cwd=str(tmp_path), provider="fake", model="fake", title="Running chat"
        )
        idle_model = await controller.create_thread(
            cwd=str(tmp_path), provider="fake", model="fake", title="Idle chat"
        )

        # Simulate TurnStartedEvent arriving 75 seconds ago (before _active_turns has handle!)
        await controller._handle_event(
            TurnStartedEvent(
                thread_id=running_model.thread.id,
                turn_id="turn_active_1",
                seq=2,
            )
        )
        started_75s_ago = time.monotonic() - 75.0
        running_model.turn_started_at = started_75s_ago

        # Simulate ServerRequestResolvedEvent (e.g. YOLO auto-approve) while _active_turns is empty
        await controller._handle_event(
            ServerRequestResolvedEvent(
                request_id="req_1",
                thread_id=running_model.thread.id,
                decision=ApprovalDecision.ACCEPT_FOR_SESSION,
                seq=3,
            )
        )
        assert running_model.run_state == "running"
        assert running_model.turn_started_at == started_75s_ago

        # Render running chat, switch to idle chat, then switch back: timer must NOT reset!
        panel = ChatPanelWidget()
        panel.render_thread(running_model)
        assert panel.activity_banner.timer_text.startswith("01:1")

        panel.render_thread(idle_model)
        assert panel.activity_banner.state == "idle"

        panel.render_thread(running_model)
        assert panel.activity_banner.state == "running"
        assert panel.activity_banner.timer_text.startswith("01:1")
        panel.close()
    finally:
        await controller.close()


@pytest.mark.asyncio
async def test_high_volume_stream_over_1024_events_never_deadlocks_on_event_clients(
    tmp_path: Path,
) -> None:
    """Regression test for TurnHandle._queue(1024) deadlock when using on_event without stream()."""
    from codex_sdk import AsyncCodex, InProcessTransport
    from codex_server import CodexAppServer

    token_count = 1_500

    async def many_tokens() -> AsyncIterator[ModelChunk]:
        for idx in range(token_count):
            yield ModelChunk(text_delta=f"t{idx} ")
        yield ModelChunk(finish_reason="stop")

    provider = _ScriptedStreamProvider([many_tokens])
    store = JsonlRolloutStore(tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=CodexConfig(model_provider="ollama", model="test-model"),
        enable_subagents=False,
    )
    server = CodexAppServer(engine=engine)
    seen_events: list[ProtocolEvent] = []

    async def on_event(ev: ProtocolEvent) -> None:
        seen_events.append(ev)

    transport = InProcessTransport(server)
    async with AsyncCodex(transport, on_event=on_event) as client:
        thread = await client.thread_start(
            cwd=str(tmp_path),
            provider="ollama",
            model="test-model",
        )
        handle = await client.turn_start(thread.id, "generate many tokens")
        # Even without consuming handle.stream(), wait() must complete without deadlocking at 1024!
        completed = await asyncio.wait_for(handle.wait(), timeout=10.0)

    assert completed.status == TurnStatus.COMPLETED
    assert len(seen_events) >= token_count + 3
    assert completed.final_response.startswith("t0 t1 ")
    assert f"t{token_count - 1} " in completed.final_response
