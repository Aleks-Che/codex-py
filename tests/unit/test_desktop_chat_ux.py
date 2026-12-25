"""Offscreen Qt tests for ChatPanel UX: Enter/Shift+Enter, icon buttons, and activity indicator."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QMimeData, QPointF, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QEnterEvent, QKeyEvent
from PySide6.QtWidgets import QApplication, QMessageBox

from codex_core import CodexEngine, FakeModelProvider, JsonlRolloutStore, ModelChunk
from codex_desktop.controller import DesktopBackendController
from codex_desktop.state import ThreadUiModel, TurnCompletionStats
from codex_desktop.widgets.chat_panel import (
    ChatPanelWidget,
    MessageCardWidget,
    WorkStepGroupWidget,
)
from codex_desktop.widgets.sidebar import ProjectDialog, ProjectSidebarWidget
from codex_protocol import (
    AgentMessageItem,
    CodexConfig,
    CommandExecutionItem,
    FileChangeEntry,
    FileChangeItem,
    FunctionCallOutputItem,
    ItemStatus,
    ReasoningItem,
    TextInput,
    Thread,
    TurnStatus,
    UserMessageItem,
)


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


def test_file_drag_and_drop_adds_attachment_without_inserting_path(tmp_path: Path) -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    attached_file = tmp_path / "research notes.md"
    attached_file.write_text("attachment contents", encoding="utf-8")
    submitted: list[tuple[str, list[object]]] = []
    panel.prompt_submitted.connect(lambda text, att: submitted.append((text, att)))

    mime = QMimeData()
    mime.setUrls([QUrl.fromLocalFile(str(attached_file))])
    pos = QPointF(4, 4)
    buttons = Qt.MouseButton.LeftButton
    modifiers = Qt.KeyboardModifier.NoModifier
    drag_event = QDragEnterEvent(pos, Qt.DropAction.CopyAction, mime, buttons, modifiers)
    panel.prompt_edit.dragEnterEvent(drag_event)
    assert drag_event.isAccepted()

    drop_event = QDropEvent(pos, Qt.DropAction.CopyAction, mime, buttons, modifiers)
    panel.prompt_edit.dropEvent(drop_event)
    assert drop_event.isAccepted()
    assert panel.prompt_edit.toPlainText() == ""
    assert attached_file.name in panel._attachments_bar.text()

    panel.prompt_edit.setPlainText("Review the attachment")
    panel.send_button.click()
    assert submitted == [("Review the attachment", [str(attached_file)])]
    panel.close()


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

    # Running -> compact inline timer directly to the left of Stop (no separate banner box)
    model.run_state = "running"
    model.activity_text = "Thinking (ollama / qwen3-coder:30b)..."
    panel.render_thread(model)
    assert panel.activity_banner.objectName() == "activityInline"
    assert panel.activity_banner.parent() is panel.stop_button.parent()
    assert panel.activity_banner.isHidden() is False
    assert panel.activity_banner.state == "running"
    assert panel.activity_banner.timer_text == "00:00"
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

    controller = DesktopBackendController(engine=engine, persist_state=False)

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
    regenerated: list[tuple[str, str]] = []
    panel.regenerate_requested.connect(lambda iid, txt: regenerated.append((iid, txt)))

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

    # Clicking emits regenerate_requested(item_id, text)
    regen_btn.click()
    assert regenerated == [(user_item.id, "Write a Tetris game")]

    # Leave hides the button again
    QApplication.sendEvent(card, QEvent(QEvent.Type.Leave))
    assert regen_btn.isHidden() is True

    # Disabled while agent is running
    panel.set_running(True)
    assert regen_btn.isEnabled() is False


def test_grouped_work_steps_dropdown_and_flat_messages() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="running")

    u_item = UserMessageItem(content=[TextInput(text="Build snake")])
    r_item = ReasoningItem(summary="Planning game loop")
    t_item = FunctionCallOutputItem(tool_name="read_file", output="ok")
    c_item = CommandExecutionItem(command="pytest -q", cwd="/repo", exit_code=0)
    a_item = AgentMessageItem(text="All done!", phase="final_answer")

    for it in (u_item, r_item, t_item, c_item, a_item):
        model.upsert_item(it)

    panel.render_thread(model)
    # 3 intermediate steps collapsed into ONE dropdown group
    assert len(panel.step_groups) == 1
    group = panel.step_groups[0]
    assert isinstance(group, WorkStepGroupWidget)
    assert group.step_count == 3
    assert group.is_expanded is False
    assert "3 steps" in group.header_text
    assert "Explored 1 file" in group.header_text
    assert "Ran 1 command" in group.header_text

    # Expanding outer group keeps every inner step collapsed by default
    group.header_button.click()
    assert group.is_expanded is True
    for step_id in (r_item.id, t_item.id, c_item.id):
        assert group.is_step_expanded(step_id) is False
        assert group.detail_widgets[step_id].isHidden() is True
        assert group.step_buttons[step_id].text().startswith("▸ ")

    # Clicking one inner step expands ONLY that step and flips its chevron
    group.step_buttons[t_item.id].click()
    assert group.is_step_expanded(t_item.id) is True
    assert group.detail_widgets[t_item.id].isHidden() is False
    assert group.step_buttons[t_item.id].text().startswith("▾ ")
    assert group.is_step_expanded(r_item.id) is False
    assert group.detail_widgets[r_item.id].isHidden() is True
    assert group.is_step_expanded(c_item.id) is False
    assert group.detail_widgets[c_item.id].isHidden() is True

    # Streaming delta into a collapsed step does NOT force it open
    group.append_item_delta(c_item.id, "stdout", "1 passed\n")
    assert group.is_step_expanded(c_item.id) is False
    assert group.detail_widgets[c_item.id].isHidden() is True
    assert "1 passed" in group.detail_widgets[c_item.id].toPlainText()

    # Re-rendering preserves BOTH outer group expansion and per-step expansion
    panel.render_thread(model)
    re_group = panel.step_groups[0]
    assert re_group.is_expanded is True
    assert re_group.is_step_expanded(t_item.id) is True
    assert re_group.detail_widgets[t_item.id].isHidden() is False
    assert re_group.is_step_expanded(r_item.id) is False
    assert re_group.detail_widgets[r_item.id].isHidden() is True
    assert re_group.is_step_expanded(c_item.id) is False
    assert re_group.detail_widgets[c_item.id].isHidden() is True


def test_failed_work_steps_show_error_markers_tooltips_and_details() -> None:
    _ensure_qapp()
    ok_item = FunctionCallOutputItem(
        tool_name="read_file",
        output="ok",
        status=ItemStatus.COMPLETED,
    )
    failed_tool = FunctionCallOutputItem(
        tool_name="search_files",
        output="Access denied: path is outside the workspace",
        error="Access denied: path is outside the workspace",
        status=ItemStatus.FAILED,
    )
    failed_command = CommandExecutionItem(
        command="pytest -q",
        cwd="/repo",
        exit_code=2,
        stdout="FAILED tests/test_demo.py",
        stderr="AssertionError: expected 42\nFull traceback details",
        error="Command exited with code 2",
        status=ItemStatus.FAILED,
    )
    failed_edit = FileChangeItem(
        changes=[FileChangeEntry(path="kh_lib.py", kind="modify")],
        error="Patch failed: 'old_text' not found in 'kh_lib.py'.",
        status=ItemStatus.FAILED,
    )
    group = WorkStepGroupWidget(
        "errors",
        [ok_item, failed_tool, failed_command, failed_edit],
        expanded=True,
    )
    try:
        assert group.header_text.startswith("✖")
        ok_button = group.step_buttons[ok_item.id]
        assert "✖" not in ok_button.text()
        assert ok_button.property("status") == "normal"
        assert ok_button.toolTip() == ""

        for item, error in (
            (failed_tool, "outside the workspace"),
            (failed_command, "Command exited with code 2"),
            (failed_edit, "old_text"),
        ):
            button = group.step_buttons[item.id]
            assert button.text().endswith("✖")
            assert button.property("status") == "error"
            assert "Error details:" in button.toolTip()
            assert error in button.toolTip()
            assert error in group.detail_widgets[item.id].toPlainText()
            assert group.detail_widgets[item.id].toolTip() == button.toolTip()

        command_tooltip = group.step_buttons[failed_command.id].toolTip()
        assert "AssertionError: expected 42" in command_tooltip
        assert "FAILED tests/test_demo.py" in command_tooltip
        assert failed_edit.id not in group.step_diff_labels
    finally:
        group.close()


def test_file_edit_work_step_shows_colored_added_and_removed_line_counts() -> None:
    _ensure_qapp()
    first_diff = "\n".join(
        [
            "--- a/kh_lib.py",
            "+++ b/kh_lib.py",
            "@@ -1,2 +1,2 @@",
            " keep = 1",
            "-old_value = 2",
            "+new_value = 20",
            "+extra_value = 30",
        ]
    )
    second_diff = "\n".join(
        [
            "--- a/helper.py",
            "+++ b/helper.py",
            "@@ -3 +3 @@",
            "-before",
            "+after",
        ]
    )
    edit = FileChangeItem(
        changes=[
            FileChangeEntry(path="kh_lib.py", kind="modify", diff=first_diff),
            FileChangeEntry(path="helper.py", kind="modify", diff=second_diff),
        ],
        status=ItemStatus.COMPLETED,
    )
    group = WorkStepGroupWidget("diff-stats", [edit], expanded=True)
    try:
        added_label, removed_label = group.step_diff_labels[edit.id]
        assert added_label.text() == "+3"
        assert removed_label.text() == "-2"
        assert added_label.property("diff") == "add"
        assert removed_label.property("diff") == "del"
        assert added_label.objectName() == "stepItemDiffStats"
        assert removed_label.objectName() == "stepItemDiffStats"
    finally:
        group.close()


def test_commentary_messages_render_inline_and_split_work_groups() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="running")

    u_item = UserMessageItem(content=[TextInput(text="Build zombie shooter")])
    c1 = AgentMessageItem(text="Checking environment first.", phase="commentary")
    r1 = ReasoningItem(summary="Checking python & pygame")
    t1 = FunctionCallOutputItem(tool_name="list_dir", output=".")
    c2 = AgentMessageItem(text="Environment ready. Creating core modules.", phase="commentary")
    f1 = FileChangeItem(
        changes=[FileChangeEntry(path="game.py", kind="create", diff="+print('hi')")]
    )
    cmd1 = CommandExecutionItem(command="pytest -q", cwd="/repo", exit_code=0)

    for it in (u_item, c1, r1, t1, c2, f1, cmd1):
        model.upsert_item(it)

    panel.render_thread(model)

    # Both intermediate commentary messages render directly inline (NOT swallowed into groups!)
    w_c1 = panel.item_widgets[c1.id]
    w_c2 = panel.item_widgets[c2.id]
    assert isinstance(w_c1, MessageCardWidget)
    assert isinstance(w_c2, MessageCardWidget)
    assert w_c1.objectName() == "commentaryMessageFlat"
    assert w_c2.objectName() == "commentaryMessageFlat"

    # Commentary splits the work into TWO distinct phase dropdowns!
    assert len(panel.step_groups) == 2
    g1, g2 = panel.step_groups
    assert g1.step_count == 2
    assert "Explored 1 file" in g1.header_text
    assert g2.step_count == 2
    # Second group is still active while run_state == "running"
    assert "Working (2 steps)" in g2.header_text
    assert "pytest -q" in g2.header_text


async def test_yolo_auto_approve_and_regenerate_replaces_without_duplicate(tmp_path: Path) -> None:
    state_file = tmp_path / "desktop_state.json"
    sessions_dir = tmp_path / "sessions"
    approval_prompts: list[str] = []

    scripted = [
        # Turn 1: write_file + run_command -> final answer
        [
            ModelChunk(
                tool_calls=[
                    {
                        "id": "call_w1",
                        "name": "write_file",
                        "arguments": {"path": "game.py", "content": "print('v1')\n"},
                    },
                    {
                        "id": "call_c1",
                        "name": "run_command",
                        "arguments": {"command": "python -c \"print('ok')\""},
                    },
                ],
                finish_reason="tool_calls",
            )
        ],
        [ModelChunk(text_delta="Version 1 built", finish_reason="stop")],
        # Regenerated turn: clean text answer
        [ModelChunk(text_delta="Version 2 regenerated", finish_reason="stop")],
    ]
    engine = CodexEngine(
        provider=FakeModelProvider(scripted_responses=scripted),
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
    )
    ctrl = DesktopBackendController(
        engine=engine,
        state_file=state_file,
        persist_state=True,
        on_approval_requested=lambda ev: approval_prompts.append(ev.request_id),
    )
    ctrl.set_auto_approve(True)
    assert ctrl.auto_approve is True

    async with ctrl:
        model = await ctrl.create_thread(cwd=str(tmp_path), provider="fake", model="m1")
        h1 = await ctrl.send_prompt(model.thread.id, "Write a game")
        await h1.wait()

        # Both write_file and run_command ran with ZERO approval prompts!
        assert approval_prompts == []
        assert (tmp_path / "game.py").exists()

        ui_after_t1 = ctrl.get_thread_model(model.thread.id)
        assert ui_after_t1 is not None
        user_items_t1 = [
            it for it in ui_after_t1.items.values() if isinstance(it, UserMessageItem)
        ]
        assert len(user_items_t1) == 1
        first_user_id = user_items_t1[0].id

        # Regenerate from that user message -> must NOT duplicate user message!
        h2 = await ctrl.regenerate_from_item(
            model.thread.id,
            first_user_id,
            "Write a game",
            provider="fake",
            model="m1",
        )
        res2 = await h2.wait()
        assert "Version 2 regenerated" in res2.final_response

        ui_after_regen = ctrl.get_thread_model(model.thread.id)
        assert ui_after_regen is not None
        user_items_regen = [
            it for it in ui_after_regen.items.values() if isinstance(it, UserMessageItem)
        ]
        assert len(user_items_regen) == 1

    # Verify YOLO preference persisted across restart
    ctrl_reloaded = DesktopBackendController(
        engine=engine,
        state_file=state_file,
        persist_state=True,
    )
    assert ctrl_reloaded.auto_approve is True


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


def test_project_management_rename_multi_folder_and_delete_confirmation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ensure_qapp()
    dir_main = tmp_path / "game_client"
    dir_extra = tmp_path / "game_assets"
    dir_main.mkdir()
    dir_extra.mkdir()

    # 1. ProjectDialog manages custom name, additional folders, primary switch, and removal
    dlg = ProjectDialog(name="My Game", folders=[str(dir_main)])
    assert dlg.project_name() == "My Game"
    assert len(dlg.project_folders()) == 1
    assert dlg.remove_folder_btn.isEnabled() is False

    assert dlg.add_folder(str(dir_extra)) is True
    assert len(dlg.project_folders()) == 2
    assert dlg.remove_folder_btn.isEnabled() is True

    # Promote second folder to primary, then restore
    dlg.folders_list.setCurrentRow(1)
    assert dlg.set_selected_as_primary() is True
    assert Path(dlg.project_folders()[0]) == dir_extra.resolve()

    dlg.folders_list.setCurrentRow(1)
    assert dlg.set_selected_as_primary() is True
    assert Path(dlg.project_folders()[0]) == dir_main.resolve()

    dlg.name_edit.setText("Space Shooter")
    assert dlg.project_name() == "Space Shooter"
    dlg.close()

    # 2. Controller CRUD & persistence across reload
    state_file = tmp_path / "desktop_state.json"
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
    )
    ctrl = DesktopBackendController(engine=engine, state_file=state_file, persist_state=True)
    ws = ctrl.add_project(dir_main, name="Initial Name")
    assert ws.name == "Initial Name"
    assert len(ws.folders) == 1

    renamed = ctrl.rename_project(ws.id, "Space Shooter")
    assert renamed is not None
    assert renamed.name == "Space Shooter"

    with_extra = ctrl.add_project_folder(ws.id, dir_extra)
    assert with_extra is not None
    assert len(with_extra.folders) == 2

    # Reload from disk preserves renamed title & both folders
    ctrl_reloaded = DesktopBackendController(
        engine=engine, state_file=state_file, persist_state=True
    )
    reloaded_projects = ctrl_reloaded.list_projects()
    assert len(reloaded_projects) == 1
    assert reloaded_projects[0].name == "Space Shooter"
    assert len(reloaded_projects[0].folders) == 2

    # 3. Sidebar displays clear labeled buttons and confirms before deleting
    sidebar = ProjectSidebarWidget()
    assert sidebar.open_folder_button.text() == "+ Project"
    assert sidebar.edit_project_button.text() == "Edit"
    assert sidebar.add_folder_button.text() == "+ Folder"
    assert sidebar.remove_project_button.text() == "Delete"

    sidebar.set_projects(reloaded_projects)
    item0 = sidebar.projects_list.item(0)
    assert item0 is not None
    assert "Space Shooter" in item0.text()
    assert "+1 more" in item0.text()

    removed_cwds: list[str] = []
    sidebar.project_removed.connect(removed_cwds.append)

    # Cancel confirmation -> does NOT delete!
    monkeypatch.setattr(
        QMessageBox,
        "question",
        staticmethod(lambda *args, **kwargs: QMessageBox.StandardButton.No),
    )
    sidebar.remove_project_button.click()
    assert removed_cwds == []

    # Confirm Yes -> emits project_removed
    monkeypatch.setattr(
        QMessageBox,
        "question",
        staticmethod(lambda *args, **kwargs: QMessageBox.StandardButton.Yes),
    )
    sidebar.remove_project_button.click()
    assert len(removed_cwds) == 1
    assert Path(removed_cwds[0]) == dir_main.resolve()


def test_chat_scroll_is_user_owned_and_auto_scrolls_only_at_bottom() -> None:
    app = _ensure_qapp()
    panel = ChatPanelWidget()
    panel.resize(520, 420)
    panel.show()

    def _flush() -> None:
        for _ in range(5):
            app.sendPostedEvents()
            app.processEvents()

    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="running")

    # Populate enough messages so the scroll area has a real vertical scroll range
    for i in range(18):
        model.upsert_item(UserMessageItem(content=[TextInput(text=f"User prompt #{i}\n" * 3)]))
        model.upsert_item(
            AgentMessageItem(
                text=f"Agent response #{i}\n\n" + ("Detailed line of prose.\n" * 4),
                phase="final_answer",
            )
        )

    panel.render_thread(model)
    _flush()

    sb = panel.scroll_area.verticalScrollBar()
    assert sb.maximum() > 100
    assert panel.auto_scroll_enabled is True
    assert sb.value() == sb.maximum()

    # 1. User scrolls up -> auto-scroll immediately turns OFF
    sb.setValue(40)
    _flush()
    assert panel.auto_scroll_enabled is False
    assert sb.value() == 40

    # 2. Streaming deltas & new items arriving must NOT hijack scroll back to bottom
    new_msg = AgentMessageItem(text="Streaming update...", phase="commentary")
    model.upsert_item(new_msg)
    panel.render_thread(model)
    panel.apply_delta_batch({(thread.id, new_msg.id, "text"): "\nmore lines\n" * 6}, thread.id)
    _flush()
    assert panel.auto_scroll_enabled is False
    assert sb.value() == 40

    # 3. User scrolls back down to the bottom -> sticky auto-scroll turns back ON
    sb.setValue(sb.maximum())
    _flush()
    assert panel.auto_scroll_enabled is True

    # 4. Now new content DOES auto-scroll to the new bottom
    later_msg = AgentMessageItem(text="Final output\n" * 8, phase="final_answer")
    model.upsert_item(later_msg)
    panel.render_thread(model)
    _flush()
    assert panel.auto_scroll_enabled is True
    assert sb.value() == sb.maximum()

    panel.close()


def test_empty_composer_submit_resumes_existing_chat_only() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    submitted: list[tuple[str, list[object]]] = []
    panel.prompt_submitted.connect(lambda text, att: submitted.append((text, att)))

    # Brand-new chat with no history: empty send is ignored.
    panel.send_button.click()
    assert submitted == []

    # Chat with existing history (e.g. interrupted session): empty send resumes cleanly.
    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="idle")
    model.upsert_item(UserMessageItem(content=[TextInput(text="Build game")]))
    panel.render_thread(model)

    panel.send_button.click()
    assert submitted == [("", [])]
    panel.close()


async def test_empty_resume_turn_continues_session_without_blank_user_bubble(
    tmp_path: Path,
) -> None:
    provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta="Part 1", finish_reason="stop")],
            [ModelChunk(text_delta="Part 2 resumed!", finish_reason="stop")],
        ]
    )
    store = JsonlRolloutStore(tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    thread = await engine.start_thread(cwd=str(tmp_path), provider="fake", model="fake")
    first_turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Start task")],
    )
    assert first_turn.status == TurnStatus.COMPLETED

    resumed_turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[],
    )
    assert resumed_turn.status == TurnStatus.COMPLETED
    assert not any(isinstance(item, UserMessageItem) for item in resumed_turn.items)
    assert any(
        isinstance(item, AgentMessageItem) and item.text == "Part 2 resumed!"
        for item in resumed_turn.items
    )


def test_completed_turn_folds_intermediate_commentary_steers_and_shows_metrics_footer() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="idle")
    turn_id = "turn_done_1"

    u_orig = UserMessageItem(content=[TextInput(text="Implement feature X")])
    c1 = AgentMessageItem(text="Inspecting files first.", phase="commentary")
    r1 = ReasoningItem(summary="Reading app.py")
    t1 = FunctionCallOutputItem(tool_name="read_file", output="code")
    u_steer = UserMessageItem(content=[TextInput(text="Also add unit tests")])
    c2 = AgentMessageItem(text="Writing implementation and tests.", phase="commentary")
    cmd1 = CommandExecutionItem(command="pytest -q", cwd="/repo", exit_code=0)
    final = AgentMessageItem(text="Feature X implemented and verified.", phase="final_answer")

    for it in (u_orig, c1, r1, t1, u_steer, c2, cmd1, final):
        model.upsert_item(it, turn_id=turn_id)

    model.completed_turn_metrics[turn_id] = TurnCompletionStats(
        turn_id=turn_id,
        duration_seconds=84.0,
        tokens_per_second=48.3,
        output_tokens=620,
    )

    panel.render_thread(model)

    # Original prompt and final answer render as standalone cards.
    assert isinstance(panel.item_widgets[u_orig.id], MessageCardWidget)
    assert isinstance(panel.item_widgets[final.id], MessageCardWidget)

    # All 6 intermediate items (commentary, steered user input, reasoning, tools, command)
    # fold into ONE collapsed summary group labeled "Worked for 1m 24s ...".
    assert len(panel.step_groups) == 1
    group = panel.step_groups[0]
    assert group.is_expanded is False
    assert group.step_count == 6
    assert "Worked for 1m 24s" in group.header_text
    for folded_id in (c1.id, r1.id, t1.id, u_steer.id, c2.id, cmd1.id):
        assert panel.item_widgets[folded_id] is group

    # Footer below final answer shows elapsed duration and average tok/s.
    assert turn_id in panel.turn_metrics_labels
    footer_text = panel.turn_metrics_labels[turn_id].text()
    assert "1m 24s" in footer_text
    assert "48.3 tok/s" in footer_text
    panel.close()


async def test_turn_duration_and_speed_persisted_in_jsonl_and_restored(tmp_path: Path) -> None:
    import asyncio

    class _SlowTimedProvider(FakeModelProvider):
        async def stream(self, **kwargs: Any) -> Any:
            await asyncio.sleep(0.08)
            yield ModelChunk(
                text_delta="Hello world from timed stream! " * 6,
                finish_reason="stop",
            )

    sessions_dir = tmp_path / "sessions"
    engine1 = CodexEngine(
        provider=_SlowTimedProvider(),
        store=JsonlRolloutStore(sessions_dir),
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    ctrl1 = DesktopBackendController(
        engine=engine1,
        config=CodexConfig(model_provider="fake", model="fake"),
        persist_state=False,
    )
    async with ctrl1:
        m = await ctrl1.create_thread(cwd=str(tmp_path), provider="fake", model="fake")
        h = await ctrl1.send_prompt(m.thread.id, "Say hello")
        done = await h.wait()
        assert done.duration_seconds is not None and done.duration_seconds >= 0.05
        assert done.tokens_per_second is not None and done.tokens_per_second > 0.0
        assert h.turn_id in m.completed_turn_metrics
        live_stats = m.completed_turn_metrics[h.turn_id]
        assert live_stats.duration_seconds == done.duration_seconds
        assert live_stats.tokens_per_second == done.tokens_per_second

    # Fresh controller replays JSONL rollout -> duration & tok/s are restored!
    engine2 = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir),
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    ctrl2 = DesktopBackendController(
        engine=engine2,
        config=CodexConfig(model_provider="fake", model="fake"),
        persist_state=False,
    )
    async with ctrl2:
        await ctrl2.refresh_threads()
        rehydrated = await ctrl2.load_thread_history(m.thread.id, force=True)
        assert rehydrated is not None
        assert h.turn_id in rehydrated.completed_turn_metrics
        restored_stats = rehydrated.completed_turn_metrics[h.turn_id]
        assert restored_stats.duration_seconds == done.duration_seconds
        assert restored_stats.tokens_per_second == done.tokens_per_second


def test_multi_turn_task_span_folds_retries_continuations_and_empty_resume() -> None:
    _ensure_qapp()
    panel = ChatPanelWidget()
    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="idle")

    # Task 1: failed initial attempt -> duplicate retry (interrupted) -> "продолжай" (interrupted)
    # -> "go" (interrupted) -> empty resume turn (completed with final_answer).
    u1_fail = UserMessageItem(content=[TextInput(text="Create zombie shooter")])
    model.upsert_item(u1_fail, turn_id="t1")
    model.failed_turn_ids.add("t1")

    u2_retry = UserMessageItem(content=[TextInput(text="Create zombie shooter")])
    c2 = AgentMessageItem(text="Scaffolding project.", phase="commentary")
    cmd2_fail = CommandExecutionItem(
        command="pytest",
        cwd="/repo",
        exit_code=1,
        status=ItemStatus.FAILED,
    )
    for it in (u2_retry, c2, cmd2_fail):
        model.upsert_item(it, turn_id="t2")
    model.completed_turn_metrics["t2"] = TurnCompletionStats(
        turn_id="t2",
        duration_seconds=30.0,
        tokens_per_second=20.0,
        output_tokens=600,
        interrupted=True,
    )

    u3_cont = UserMessageItem(content=[TextInput(text="продолжай")])
    c3 = AgentMessageItem(text="Adding zombie waves.", phase="commentary")
    r3 = ReasoningItem(summary="Implementing spawner")
    for it in (u3_cont, c3, r3):
        model.upsert_item(it, turn_id="t3")
    model.completed_turn_metrics["t3"] = TurnCompletionStats(
        turn_id="t3",
        duration_seconds=45.0,
        tokens_per_second=40.0,
        output_tokens=1800,
        interrupted=True,
    )

    u4_go = UserMessageItem(content=[TextInput(text="go")])
    t4 = FunctionCallOutputItem(tool_name="read_file", output="main.py")
    for it in (u4_go, t4):
        model.upsert_item(it, turn_id="t4")
    model.completed_turn_metrics["t4"] = TurnCompletionStats(
        turn_id="t4",
        duration_seconds=15.0,
        tokens_per_second=40.0,
        output_tokens=600,
        interrupted=True,
    )

    # Empty resume turn: NO UserMessageItem!
    c5 = AgentMessageItem(text="Running final verification.", phase="commentary")
    final1 = AgentMessageItem(text="Shooter game created and tested.", phase="final_answer")
    for it in (c5, final1):
        model.upsert_item(it, turn_id="t5")
    model.completed_turn_metrics["t5"] = TurnCompletionStats(
        turn_id="t5",
        duration_seconds=60.0,
        tokens_per_second=50.0,
        output_tokens=3000,
        interrupted=False,
    )

    # Task 2: brand-new user prompt starts a separate task span!
    u6_new = UserMessageItem(content=[TextInput(text="Add boss fights")])
    t6 = FunctionCallOutputItem(tool_name="write_file", output="ok")
    final2 = AgentMessageItem(text="Boss fights added!", phase="final_answer")
    for it in (u6_new, t6, final2):
        model.upsert_item(it, turn_id="t6")
    model.completed_turn_metrics["t6"] = TurnCompletionStats(
        turn_id="t6",
        duration_seconds=20.0,
        tokens_per_second=55.0,
        output_tokens=1100,
        interrupted=False,
    )

    panel.render_thread(model)

    top_cards = {
        w for w in panel.item_widgets.values() if isinstance(w, MessageCardWidget)
    }
    assert len(top_cards) == 4
    assert isinstance(panel.item_widgets[u1_fail.id], MessageCardWidget)
    assert isinstance(panel.item_widgets[final1.id], MessageCardWidget)
    assert isinstance(panel.item_widgets[u6_new.id], MessageCardWidget)
    assert isinstance(panel.item_widgets[final2.id], MessageCardWidget)

    assert len(panel.step_groups) == 2
    g1, g2 = panel.step_groups
    assert g1.is_expanded is False
    assert g1.header_text.startswith("✓ Worked for 2m 30s")
    assert g1.step_count == 9
    for folded in (u2_retry, c2, cmd2_fail, u3_cont, c3, r3, u4_go, t4, c5):
        assert panel.item_widgets[folded.id] is g1

    assert g2.is_expanded is False
    assert g2.header_text.startswith("✓ Worked for 20.0s")
    assert g2.step_count == 1
    assert panel.item_widgets[t6.id] is g2

    # Exactly 2 footers (no intermediate 'interrupted' footers for t2..t4)
    assert set(panel.turn_metrics_labels.keys()) == {"t5", "t6"}
    assert "2m 30s" in panel.turn_metrics_labels["t5"].text()
    assert "interrupted" not in panel.turn_metrics_labels["t5"].text()
    assert "20.0s" in panel.turn_metrics_labels["t6"].text()
    panel.close()


async def test_engine_tracks_explicit_task_id_and_is_continuation_across_restart(
    tmp_path: Path,
) -> None:
    import asyncio

    class _TaskBoundaryProvider(FakeModelProvider):
        def __init__(self) -> None:
            super().__init__()
            self._call = 0

        async def stream(self, **kwargs: Any) -> Any:
            self._call += 1
            if self._call == 1:
                raise RuntimeError("HTTP 402 insufficient balance")
            if self._call == 2:
                yield ModelChunk(text_delta="Working...")
                await asyncio.sleep(5.0)
                yield ModelChunk(finish_reason="stop")
                return
            yield ModelChunk(text_delta=f"Completed call {self._call}", finish_reason="stop")

    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir)
    provider = _TaskBoundaryProvider()
    engine1 = CodexEngine(
        provider=provider,
        store=store,
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    thread = await engine1.start_thread(cwd=str(tmp_path), provider="fake", model="fake")

    # Turn 1: fails -> opens task_id = t1.id
    t1 = await engine1.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Build game")],
    )
    assert t1.status == TurnStatus.FAILED
    assert t1.task_id == t1.id
    assert t1.is_continuation is False

    # Turn 2: retries identical prompt -> links to t1.id as continuation, then interrupted
    t2, t2_task = await engine1.start_turn_task(
        thread_id=thread.id,
        inputs=[TextInput(text="Build game")],
    )
    assert t2.task_id == t1.id
    assert t2.is_continuation is True
    await asyncio.sleep(0.05)
    await engine1.interrupt_turn(thread.id, t2.id)
    t2_done = await t2_task
    assert t2_done.status == TurnStatus.INTERRUPTED

    # Fresh engine (simulating full app restart): "продолжай" still links to t1.id and closes it!
    engine2 = CodexEngine(
        provider=FakeModelProvider(
            scripted_responses=[
                [ModelChunk(text_delta="Game finished!", finish_reason="stop")],
                [ModelChunk(text_delta="Sounds added!", finish_reason="stop")],
                [ModelChunk(text_delta="Polished!", finish_reason="stop")],
            ]
        ),
        store=JsonlRolloutStore(sessions_dir),
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    t3 = await engine2.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="продолжай")],
    )
    assert t3.status == TurnStatus.COMPLETED
    assert t3.task_id == t1.id
    assert t3.is_continuation is True

    # Turn 4: after clean completion, new prompt opens a brand-new task_id = t4.id
    t4 = await engine2.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Add sound effects")],
    )
    assert t4.status == TurnStatus.COMPLETED
    assert t4.task_id == t4.id
    assert t4.is_continuation is False

    # Turn 5: empty resume inherits latest task_id (t4.id) as continuation
    t5 = await engine2.run_turn(thread_id=thread.id, inputs=[])
    assert t5.task_id == t4.id
    assert t5.is_continuation is True

    # Verify DesktopBackendController hydrates task_ids, continuations, and failed turns
    ctrl = DesktopBackendController(
        engine=engine2,
        config=CodexConfig(model_provider="fake", model="fake"),
        persist_state=False,
    )
    async with ctrl:
        await ctrl.refresh_threads()
        rehydrated = await ctrl.load_thread_history(thread.id, force=True)
        assert rehydrated is not None
        assert rehydrated.failed_turn_ids == {t1.id}
        assert rehydrated.turn_task_ids[t1.id] == t1.id
        assert rehydrated.turn_task_ids[t2.id] == t1.id
        assert rehydrated.turn_task_ids[t3.id] == t1.id
        assert rehydrated.turn_task_ids[t4.id] == t4.id
        assert rehydrated.turn_task_ids[t5.id] == t4.id
        assert {t2.id, t3.id, t5.id}.issubset(rehydrated.continuation_turn_ids)
        assert t1.id not in rehydrated.continuation_turn_ids
        assert t4.id not in rehydrated.continuation_turn_ids


def test_final_agent_hover_actions_copy_copy_session_and_fork() -> None:
    app = _ensure_qapp()
    panel = ChatPanelWidget()
    thread = Thread(cwd="/repo", model="m1", provider="fake")
    model = ThreadUiModel(thread=thread, run_state="idle")

    # Task 1 (with interrupted continuation + tool calls + final answer)
    u1 = UserMessageItem(content=[TextInput(text="Build zombie shooter")])
    c1 = AgentMessageItem(text="Scaffolding files.", phase="commentary")
    tool1 = CommandExecutionItem(command="pytest", cwd="/repo", exit_code=0)
    u1_cont = UserMessageItem(content=[TextInput(text="продолжай")])
    final1 = AgentMessageItem(text="Zombie shooter built.", phase="final_answer")
    for it in (u1, c1, tool1):
        model.upsert_item(it, turn_id="t1")
    model.completed_turn_metrics["t1"] = TurnCompletionStats(
        turn_id="t1", duration_seconds=20.0, interrupted=True
    )
    for it in (u1_cont, final1):
        model.upsert_item(it, turn_id="t2")
    model.completed_turn_metrics["t2"] = TurnCompletionStats(
        turn_id="t2", duration_seconds=30.0, tokens_per_second=40.0, output_tokens=1200
    )

    # Task 2
    u2 = UserMessageItem(content=[TextInput(text="Add boss fights")])
    tool2 = FunctionCallOutputItem(tool_name="write_file", output="boss.py written")
    final2 = AgentMessageItem(text="Boss fights added!", phase="final_answer")
    for it in (u2, tool2, final2):
        model.upsert_item(it, turn_id="t3")
    model.completed_turn_metrics["t3"] = TurnCompletionStats(
        turn_id="t3", duration_seconds=15.0, tokens_per_second=50.0, output_tokens=750
    )

    # Task 3 (must NOT be copied when clicking Copy Session on Task 2!)
    u3 = UserMessageItem(content=[TextInput(text="Add soundtrack")])
    final3 = AgentMessageItem(text="Soundtrack added!", phase="final_answer")
    for it in (u3, final3):
        model.upsert_item(it, turn_id="t4")
    model.completed_turn_metrics["t4"] = TurnCompletionStats(
        turn_id="t4", duration_seconds=10.0, tokens_per_second=45.0, output_tokens=450
    )

    fork_clicks: list[str] = []
    panel.fork_from_item_requested.connect(fork_clicks.append)
    panel.render_thread(model)

    # User message card: Copy, Edit, Regenerate; NO Fork / Copy Session
    u1_card = panel.item_widgets[u1.id]
    assert isinstance(u1_card, MessageCardWidget)
    assert u1_card.copy_button is not None
    assert u1_card.edit_button is not None
    assert u1_card.regenerate_button is not None
    assert u1_card.fork_button is None
    assert u1_card.copy_session_button is None

    # Final agent card 2: Copy, Copy Session, Fork; NO Edit / Regenerate
    a2_card = panel.item_widgets[final2.id]
    assert isinstance(a2_card, MessageCardWidget)
    assert a2_card.copy_button is not None
    assert a2_card.copy_session_button is not None
    assert a2_card.fork_button is not None
    assert a2_card.edit_button is None
    assert a2_card.regenerate_button is None

    # Hover reveals buttons
    assert a2_card.copy_button.isHidden() is True
    assert a2_card.copy_session_button.isHidden() is True
    assert a2_card.fork_button.isHidden() is True
    enter_ev = QEnterEvent(QPointF(10.0, 10.0), QPointF(10.0, 10.0), QPointF(10.0, 10.0))
    QApplication.sendEvent(a2_card, enter_ev)
    assert a2_card.copy_button.isHidden() is False
    assert a2_card.copy_session_button.isHidden() is False
    assert a2_card.fork_button.isHidden() is False

    # Copy single response
    a2_card.copy_button.click()
    clipboard = app.clipboard()
    assert clipboard is not None
    assert clipboard.text() == "Boss fights added!"

    # Copy session up to final2: Task 1 & Task 2 prompts/answers only (no tools/Task 3)
    a2_card.copy_session_button.click()
    copied_session = clipboard.text()
    assert "Build zombie shooter" in copied_session
    assert "Zombie shooter built." in copied_session
    assert "Add boss fights" in copied_session
    assert "Boss fights added!" in copied_session
    assert "pytest" not in copied_session
    assert "boss.py written" not in copied_session
    assert "Scaffolding files." not in copied_session
    assert "продолжай" not in copied_session
    assert "Add soundtrack" not in copied_session
    assert "Soundtrack added!" not in copied_session

    # Fork from final2 emits final2.id
    a2_card.fork_button.click()
    assert fork_clicks == [final2.id]
    panel.close()


async def test_fork_at_final_answer_and_inline_edit_discards_below(tmp_path: Path) -> None:
    _ensure_qapp()
    provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta="Answer 1", finish_reason="stop")],
            [ModelChunk(text_delta="Answer 2", finish_reason="stop")],
            [ModelChunk(text_delta="Edited Answer 1", finish_reason="stop")],
        ]
    )
    store = JsonlRolloutStore(tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=CodexConfig(model_provider="fake", model="fake"),
        enable_subagents=False,
    )
    ctrl = DesktopBackendController(
        engine=engine,
        config=CodexConfig(model_provider="fake", model="fake"),
        persist_state=False,
    )
    async with ctrl:
        parent = await ctrl.create_thread(cwd=str(tmp_path), provider="fake", model="fake")
        h1 = await ctrl.send_prompt(parent.thread.id, "Prompt 1")
        await h1.wait()
        h2 = await ctrl.send_prompt(parent.thread.id, "Prompt 2")
        await h2.wait()

        parent_agents = [
            it for it in parent.items.values() if isinstance(it, AgentMessageItem)
        ]
        assert len(parent_agents) == 2
        final1 = parent_agents[0]

        # Fork up to & including Answer 1 -> keeps Prompt 1 + Answer 1 (and metrics!), drops Task 2
        forked, _wt = await ctrl.fork_thread(
            parent.thread.id,
            title="Branch after Answer 1",
            after_item_id=final1.id,
        )
        forked_users = [it for it in forked.items.values() if isinstance(it, UserMessageItem)]
        forked_agents = [it for it in forked.items.values() if isinstance(it, AgentMessageItem)]
        assert len(forked_users) == 1
        assert len(forked_agents) == 1
        assert forked_agents[0].text == "Answer 1"
        assert h1.turn_id in forked.completed_turn_metrics

        # Inline edit Prompt 1 inside ChatPanelWidget -> emits edit_message_requested
        panel = ChatPanelWidget()
        edit_events: list[tuple[str, str]] = []
        panel.edit_message_requested.connect(lambda iid, txt: edit_events.append((iid, txt)))
        panel.render_thread(forked)

        u_card = panel.item_widgets[forked_users[0].id]
        assert isinstance(u_card, MessageCardWidget)
        assert u_card.edit_button is not None
        u_card.edit_button.click()
        assert u_card.is_editing is True
        assert u_card.edit_input is not None
        assert u_card.edit_save_button is not None
        u_card.edit_input.setPlainText("Edited Prompt 1")
        u_card.edit_save_button.click()
        assert u_card.is_editing is False
        assert edit_events == [(forked_users[0].id, "Edited Prompt 1")]

        # Backend discards everything below Prompt 1 and runs with Edited Prompt 1
        h3 = await ctrl.regenerate_from_item(
            forked.thread.id,
            edit_events[0][0],
            edit_events[0][1],
        )
        await h3.wait()

        after_edit_users = [
            it for it in forked.items.values() if isinstance(it, UserMessageItem)
        ]
        after_edit_agents = [
            it for it in forked.items.values() if isinstance(it, AgentMessageItem)
        ]
        assert len(after_edit_users) == 1
        assert after_edit_users[0].content[0].text == "Edited Prompt 1"  # type: ignore[union-attr]
        assert len(after_edit_agents) == 1
        assert after_edit_agents[0].text == "Edited Answer 1"
        panel.close()
