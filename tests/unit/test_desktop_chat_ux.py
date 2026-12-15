"""Offscreen Qt tests for ChatPanel UX: Enter/Shift+Enter, icon buttons, and activity indicator."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication

from codex_core import CodexEngine, FakeModelProvider, JsonlRolloutStore, ModelChunk
from codex_desktop.controller import DesktopBackendController
from codex_desktop.state import ThreadUiModel
from codex_desktop.widgets.chat_panel import ChatPanelWidget
from codex_protocol import Thread


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication([])


def _send_key(widget: Any, key: Qt.Key, modifiers: Qt.KeyboardModifier) -> None:
    ev = QKeyEvent(QEvent.Type.KeyPress, key, modifiers)
    QApplication.sendEvent(widget, ev)


def test_enter_submits_and_shift_enter_inserts_newline() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    submitted: list[tuple[str, list[object]]] = []
    panel.prompt_submitted.connect(lambda text, att: submitted.append((text, att)))

    panel.prompt_edit.setPlainText("Line 1")
    cursor = panel.prompt_edit.textCursor()
    cursor.movePosition(cursor.MoveOperation.End)
    panel.prompt_edit.setTextCursor(cursor)

    # Shift+Enter -> newline, NOT submit
    _send_key(panel.prompt_edit, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
    assert submitted == []
    assert panel.prompt_edit.toPlainText() == "Line 1\n"

    panel.prompt_edit.insertPlainText("Line 2")

    # Plain Enter -> submits!
    _send_key(panel.prompt_edit, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
    assert len(submitted) == 1
    assert submitted[0][0] == "Line 1\nLine 2"
    assert panel.prompt_edit.toPlainText() == ""


def test_icon_buttons_and_running_mutual_exclusivity() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    submitted: list[str] = []
    panel.prompt_submitted.connect(lambda text, _att: submitted.append(text))

    # All 3 buttons use vector icons without text labels
    assert panel.attach_button.text() == ""
    assert not panel.attach_button.icon().isNull()
    assert panel.send_button.text() == ""
    assert not panel.send_button.icon().isNull()
    assert panel.stop_button.text() == ""
    assert not panel.stop_button.icon().isNull()

    # Idle state: Send enabled, Stop disabled
    assert panel.send_button.isEnabled() is True
    assert panel.stop_button.isEnabled() is False

    # Running state: Stop enabled, Send disabled, Enter ignored
    panel.set_running(True)
    assert panel.stop_button.isEnabled() is True
    assert panel.send_button.isEnabled() is False

    panel.prompt_edit.setPlainText("Should not send while busy")
    _send_key(panel.prompt_edit, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
    assert submitted == []

    # Back to idle: Send re-enabled, Stop disabled
    panel.set_running(False)
    assert panel.send_button.isEnabled() is True
    assert panel.stop_button.isEnabled() is False


def test_activity_banner_and_error_visibility() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    thread = Thread(cwd="/repo", model="qwen3-coder:30b", provider="ollama")
    model = ThreadUiModel(thread=thread)

    # Idle -> hidden
    panel.render_thread(model)
    assert panel.activity_banner.isHidden() is True

    # Running -> visible with live status text
    model.run_state = "running"
    model.activity_text = "Thinking (ollama / qwen3-coder:30b)..."
    panel.render_thread(model)
    assert panel.activity_banner.isHidden() is False
    assert panel.activity_banner.state == "running"
    assert "qwen3-coder:30b" in panel.activity_banner.status_text
    assert panel.stop_button.isEnabled() is True
    assert panel.send_button.isEnabled() is False

    # Error -> visible banner AND visible error card in chat
    model.run_state = "error"
    model.activity_text = ""
    model.last_error = "Connection refused to http://127.0.0.1:11434/v1"
    panel.render_thread(model)
    assert panel.activity_banner.isHidden() is False
    assert str(panel.activity_banner.state) == "error"
    assert "Connection refused" in panel.activity_banner.status_text
    assert "__last_error__" in panel.item_widgets
    assert panel.send_button.isEnabled() is True
    assert panel.stop_button.isEnabled() is False


async def test_controller_updates_activity_text_and_captures_turn_error(tmp_path: Path) -> None:
    class _FailingProvider(FakeModelProvider):
        async def stream(self, **kwargs: Any) -> Any:
            raise RuntimeError("Local server returned 500")
            yield ModelChunk()  # pragma: no cover

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(provider=_FailingProvider(), store=store)
    seen_activities: list[str] = []

    controller = DesktopBackendController(engine=engine)

    def _record_activity(tid: str) -> None:
        m = controller.get_thread_model(tid)
        if m is not None:
            seen_activities.append(m.activity_text)

    controller._on_state_changed = _record_activity

    async with controller:
        model = await controller.create_thread(cwd=str(tmp_path), provider="fake", model="m1")
        handle = await controller.send_prompt(model.thread.id, "Build a snake game")
        with contextlib.suppress(RuntimeError):
            await handle.wait()

        updated = controller.get_thread_model(model.thread.id)
        assert updated is not None
        assert updated.run_state == "error"
        assert updated.last_error is not None
        assert "Local server returned 500" in updated.last_error
        assert any("Thinking" in act for act in seen_activities)
