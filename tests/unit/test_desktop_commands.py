from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication

from codex_core import CodexEngine, FakeModelProvider, JsonlRolloutStore
from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import get_language, set_language
from codex_desktop.widgets.chat_panel import ChatPanelWidget
from codex_desktop.window import CodexMainWindow
from codex_protocol import ContextCompactionItem


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication([])


def _send_return(widget: Any) -> None:
    event = QKeyEvent(
        QEvent.Type.KeyPress,
        Qt.Key.Key_Return,
        Qt.KeyboardModifier.NoModifier,
    )
    QApplication.sendEvent(widget, event)


def test_slash_command_popup_filters_and_enter_executes_unique_prefix() -> None:
    app = _ensure_qapp()
    panel = ChatPanelWidget()
    panel.show()
    commands: list[str] = []
    submitted: list[str] = []
    panel.command_requested.connect(commands.append)
    panel.prompt_submitted.connect(lambda text, _attachments: submitted.append(text))

    panel.prompt_edit.setPlainText("/")
    app.processEvents()
    assert panel._slash_completer.popup().isVisible()
    assert panel._slash_completer.completionCount() == 1

    panel.prompt_edit.setPlainText("/comp")
    app.processEvents()
    assert panel._slash_completer.popup().isVisible()
    assert panel._slash_completer.completionPrefix() == "/comp"
    assert panel._slash_completer.completionCount() == 1

    _send_return(panel.prompt_edit)
    app.processEvents()
    assert commands == ["/compaction"]
    assert submitted == []
    assert panel.prompt_edit.toPlainText() == ""
    assert not panel._slash_completer.popup().isVisible()
    panel.close()


async def test_comp_prefix_runs_real_thread_compaction(tmp_path: Path) -> None:
    app = _ensure_qapp()
    previous_language = get_language()
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
    )
    controller = DesktopBackendController(engine=engine, persist_state=False)
    await controller.start()
    window = CodexMainWindow(controller=controller, cwd=str(tmp_path))
    try:
        model = await controller.create_thread(cwd=str(tmp_path), provider="fake", model="m1")
        window.select_thread(model.thread.id)
        handle = await controller.send_prompt(model.thread.id, "Remember this context")
        await asyncio.wait_for(handle.wait(), timeout=5.0)
        for _ in range(100):
            app.processEvents()
            if model.run_state == "idle" and not window.chat_panel._is_running:
                break
            await asyncio.sleep(0.02)

        commands: list[str] = []
        window.chat_panel.command_requested.connect(commands.append)
        window.chat_panel.prompt_edit.setPlainText("/comp")
        app.processEvents()
        _send_return(window.chat_panel.prompt_edit)

        for _ in range(100):
            app.processEvents()
            if any(isinstance(item, ContextCompactionItem) for item in model.items.values()):
                break
            await asyncio.sleep(0.02)
        assert commands == ["/compaction"]
        assert any(isinstance(item, ContextCompactionItem) for item in model.items.values())
        assert window.chat_panel.prompt_edit.toPlainText() == ""
    finally:
        window.close()
        await controller.close()
        set_language(previous_language)
        app.processEvents()
