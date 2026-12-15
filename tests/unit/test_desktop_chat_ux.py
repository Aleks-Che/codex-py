"""Offscreen Qt tests for ChatPanel UX: Enter/Shift+Enter, icon buttons, and activity indicator."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEvent, QPointF, Qt
from PySide6.QtGui import QEnterEvent, QKeyEvent
from PySide6.QtWidgets import QApplication

from codex_core import CodexEngine, FakeModelProvider, JsonlRolloutStore, ModelChunk
from codex_desktop.controller import DesktopBackendController
from codex_desktop.state import ThreadUiModel
from codex_desktop.widgets.chat_panel import ChatPanelWidget, MessageCardWidget
from codex_protocol import TextInput, Thread, UserMessageItem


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


def test_user_message_hover_regenerate_button() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    regenerated: list[str] = []
    panel.regenerate_requested.connect(regenerated.append)

    thread = Thread(cwd="/repo", model="MiniMax-M3.1-Flash", provider="MiniMax")
    model = ThreadUiModel(thread=thread)
    user_item = UserMessageItem(content=[TextInput(text="Write a Tetris game")])
    model.upsert_item(user_item)
    panel.render_thread(model)

    card = panel.item_widgets[user_item.id]
    assert isinstance(card, MessageCardWidget)
    regen_btn = card.regenerate_button
    assert regen_btn is not None
    assert regen_btn.text() == ""
    assert not regen_btn.icon().isNull()

    # Hidden until hover
    assert regen_btn.isHidden() is True
    enter_ev = QEnterEvent(QPointF(10.0, 10.0), QPointF(10.0, 10.0), QPointF(10.0, 10.0))
    QApplication.sendEvent(card, enter_ev)
    assert regen_btn.isHidden() is False

    # Clicking emits regenerate_requested with the original prompt text
    regen_btn.click()
    assert regenerated == ["Write a Tetris game"]

    # Leave hides the button again
    QApplication.sendEvent(card, QEvent(QEvent.Type.Leave))
    assert regen_btn.isHidden() is True

    # Disabled while agent is running
    panel.set_running(True)
    assert regen_btn.isEnabled() is False


async def test_projects_and_chat_history_persist_across_restart(tmp_path: Path) -> None:
    state_file = tmp_path / "desktop_state.json"
    sessions_dir = tmp_path / "sessions"
    proj_dir = tmp_path / "my_game_project"
    proj_dir.mkdir()

    # Session 1: add project, create chat, run turn
    engine1 = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
    )
    ctrl1 = DesktopBackendController(
        engine=engine1,
        state_file=state_file,
        persist_state=True,
    )
    async with ctrl1:
        ws = ctrl1.add_project(proj_dir)
        model = await ctrl1.create_thread(cwd=ws.primary_folder, provider="fake", model="m1")
        handle = await ctrl1.send_prompt(model.thread.id, "Create snake game in Python")
        await handle.wait()
        ctrl1.set_active_thread_id(model.thread.id)
        saved_tid = model.thread.id

    # Session 2 (fresh restart): projects restored from desktop_state.json, history hydrated
    engine2 = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
    )
    ctrl2 = DesktopBackendController(
        engine=engine2,
        state_file=state_file,
        persist_state=True,
    )
    assert len(ctrl2.list_projects()) == 1
    assert Path(ctrl2.list_projects()[0].primary_folder) == proj_dir.resolve()
    assert ctrl2.saved_active_thread_id == saved_tid

    async with ctrl2:
        threads = await ctrl2.refresh_threads()
        assert any(t.id == saved_tid for t in threads)
        hydrated = await ctrl2.load_thread_history(saved_tid)
        assert hydrated is not None
        assert len(hydrated.items) >= 2
        assert "Create snake game" in hydrated.thread.title

        assert ctrl2.remove_project(proj_dir) is True
        assert ctrl2.list_projects() == []
