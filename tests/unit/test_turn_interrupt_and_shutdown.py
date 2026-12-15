"""Regression tests for turn interruption, immediate restart, and safe window shutdown."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
from codex_desktop.controller import DesktopBackendController
from codex_desktop.window import CodexMainWindow
from codex_protocol import ProtocolEvent, TextInput, TurnCompletedEvent, TurnStatus


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-interrupt-test"])


class _BlockingThenInstantProvider:
    """First call blocks forever until cancelled; subsequent calls finish immediately."""

    name: str = "blocking-then-instant"

    def __init__(self) -> None:
        self.call_count = 0
        self.first_started = asyncio.Event()

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        self.call_count += 1
        if self.call_count == 1:
            yield ModelChunk(text_delta="starting work...")
            self.first_started.set()
            await asyncio.sleep(3600)
            return
        yield ModelChunk(text_delta="restarted cleanly!", finish_reason="stop")


async def test_interrupt_releases_active_turn_before_emitting_terminal_event(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    provider = _BlockingThenInstantProvider()
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider=provider.name)

    can_restart_inside_callback: list[bool] = []

    async def _on_event(ev: ProtocolEvent) -> None:
        if isinstance(ev, TurnCompletedEvent) and ev.status == TurnStatus.INTERRUPTED:
            # Must already be clear so an immediate follow-up turn never raises
            # "Thread '...' already has an active turn".
            can_restart_inside_callback.append(not engine._has_active_turn_for_thread(thread.id))

    _turn, _task = await engine.start_turn_task(
        thread_id=thread.id,
        inputs=[TextInput(text="Long task")],
        on_event=_on_event,
    )
    await asyncio.wait_for(provider.first_started.wait(), timeout=5.0)

    # Interrupt with an empty turn_id (stale/missing client handle fallback).
    assert await engine.interrupt_turn(thread.id, "") is True
    assert can_restart_inside_callback == [True]

    # Starting a new turn immediately on the same thread must succeed.
    second = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Continue")],
    )
    assert second.status == TurnStatus.COMPLETED


async def test_desktop_controller_interrupt_without_local_handle_and_restart(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    provider = _BlockingThenInstantProvider()
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
    )
    controller = DesktopBackendController(engine=engine, persist_state=False)
    await controller.start()
    try:
        model = await controller.create_thread(cwd=str(workspace), provider=provider.name)
        await controller.send_prompt(model.thread.id, "Start long job")
        await asyncio.wait_for(provider.first_started.wait(), timeout=5.0)

        # Simulate client losing local handle (e.g., interrupted during error/race).
        controller._active_turns.clear()

        # interrupt_thread must still cancel the server turn!
        assert await controller.interrupt_thread(model.thread.id) is True

        # Immediately sending a new prompt must succeed without "already has an active turn".
        handle2 = await controller.send_prompt(model.thread.id, "Restart now")
        assert handle2.turn_id
        for _ in range(50):
            if model.run_state == "idle":
                break
            await asyncio.sleep(0.02)
        assert model.run_state == "idle"
    finally:
        await controller.close()


async def test_window_shutdown_scheduled_as_background_task_has_no_recursion_error(
    tmp_path: Path,
) -> None:
    app = _ensure_qapp()
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    provider = _BlockingThenInstantProvider()
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
    )
    controller = DesktopBackendController(engine=engine, persist_state=False)
    window = CodexMainWindow(controller=controller, cwd=str(workspace))
    try:
        await window.start_backend()
        # Simulate closeEvent scheduling shutdown_backend inside _background_tasks.
        shutdown_task = window._schedule_task(window.shutdown_backend())
        assert shutdown_task is not None
        await asyncio.wait_for(shutdown_task, timeout=5.0)
        assert not controller.is_started
    finally:
        window.close()
        app.processEvents()
