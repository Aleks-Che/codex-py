"""Offscreen UI tests for clickable files and closable right-pane previews."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QPointF, Qt, QUrl
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QApplication, QTabBar

from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import get_language, set_language
from codex_desktop.state import ThreadUiModel
from codex_desktop.widgets.chat_panel import ChatPanelWidget, MessageCardWidget
from codex_desktop.widgets.file_preview import (
    FilePreviewRequest,
    FilePreviewWidget,
    MiddleClickClosingTabBar,
)
from codex_desktop.window import CodexMainWindow
from codex_protocol import (
    CodexConfig,
    FileChangeEntry,
    FileChangeItem,
    FunctionCallOutputItem,
    ItemStatus,
    MentionInput,
    TextInput,
    Thread,
    UserMessageItem,
)


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication([])


@pytest.fixture(autouse=True)
def _english_language() -> Iterator[None]:
    previous = get_language()
    set_language("en")
    yield
    set_language(previous)


def test_file_preview_highlights_only_requested_read_range(tmp_path: Path) -> None:
    _ensure_qapp()
    path = tmp_path / "kh_lib.py"
    path.write_text("one\ntwo\nthree\nfour\nfive\n", encoding="utf-8")
    preview = FilePreviewWidget()
    try:
        preview.set_request(FilePreviewRequest(path=str(path), start_line=2, end_line=3))
        assert preview.mode == "file"
        assert "two\nthree" in preview.text_editor.toPlainText()
        selections = preview.text_editor.extraSelections()
        assert len(selections) == 2
        assert [selection.cursor.blockNumber() for selection in selections] == [1, 2]
        assert all(
            selection.format.background().color().alpha() == 52 for selection in selections
        )

        preview.set_theme_mode("light")
        assert len(preview.text_editor.extraSelections()) == 2
    finally:
        preview.close()


def test_main_window_read_edit_links_and_both_tab_close_gestures(tmp_path: Path) -> None:
    app = _ensure_qapp()
    path = tmp_path / "kh_lib.py"
    path.write_text("one\ntwo\nthree\nfour\n", encoding="utf-8")
    controller = DesktopBackendController(
        config=CodexConfig(ui_language="en"),
        persist_state=False,
    )
    window = CodexMainWindow(controller=controller, cwd=str(tmp_path))
    try:
        read_item = FunctionCallOutputItem(
            tool_name="read_file",
            output="[Lines 2-3 of 4]\n2: two\n3: three",
            file_path="kh_lib.py",
            start_line=2,
            end_line=3,
            status=ItemStatus.COMPLETED,
        )
        diff = "\n".join(
            [
                "--- a/kh_lib.py",
                "+++ b/kh_lib.py",
                "@@ -1,2 +1,3 @@",
                " one",
                "-two",
                "+two updated",
                "+three inserted",
            ]
        )
        edit_item = FileChangeItem(
            changes=[FileChangeEntry(path="kh_lib.py", kind="modify", diff=diff)],
            status=ItemStatus.COMPLETED,
        )
        model = ThreadUiModel(thread=Thread(cwd=str(tmp_path), model="m1", provider="fake"))
        model.upsert_item(read_item)
        model.upsert_item(edit_item)
        window.chat_panel.render_thread(model)

        group = window.chat_panel.step_groups[0]
        read_link = group.step_file_links[read_item.id][0]
        edit_link = group.step_file_links[edit_item.id][0]
        assert read_link.text().endswith("kh_lib.py")
        assert edit_link.text().endswith("kh_lib.py")
        assert read_link.font().underline()
        assert group.step_buttons[read_item.id].text().startswith("▸ Read")
        assert group.step_buttons[edit_item.id].text().startswith("▸ Edited")
        assert group.step_diff_labels[edit_item.id][0].text() == "+2"
        assert group.step_diff_labels[edit_item.id][1].text() == "-1"

        read_link.click()
        assert window.right_tabs.count() == 4
        read_preview = window.right_tabs.currentWidget()
        assert isinstance(read_preview, FilePreviewWidget)
        assert read_preview.mode == "file"
        assert len(read_preview.text_editor.extraSelections()) == 2
        read_index = window.right_tabs.currentIndex()
        assert (
            window.right_tabs.tabBar().tabButton(read_index, QTabBar.ButtonPosition.RightSide)
            is not None
        )

        read_link.click()
        assert window.right_tabs.count() == 4

        edit_link.click()
        assert window.right_tabs.count() == 5
        diff_preview = window.right_tabs.currentWidget()
        assert isinstance(diff_preview, FilePreviewWidget)
        assert diff_preview.mode == "diff"
        assert "+two updated" in diff_preview.diff_editor.toPlainText()
        assert "+three inserted" in diff_preview.diff_editor.toPlainText()

        window.right_tabs.tabCloseRequested.emit(window.right_tabs.currentIndex())
        assert window.right_tabs.count() == 4
        assert len(window.file_preview_tabs) == 1

        tab_bar = window.right_tabs.tabBar()
        assert isinstance(tab_bar, MiddleClickClosingTabBar)
        close_index = window.right_tabs.indexOf(read_preview)
        click_position = QPointF(tab_bar.tabRect(close_index).center())
        event = QMouseEvent(
            QEvent.Type.MouseButtonRelease,
            click_position,
            click_position,
            Qt.MouseButton.MiddleButton,
            Qt.MouseButton.MiddleButton,
            Qt.KeyboardModifier.NoModifier,
        )
        tab_bar.mouseReleaseEvent(event)
        app.processEvents()
        assert window.right_tabs.count() == 3
        assert window.file_preview_tabs == {}

        for index in range(3):
            assert (
                window.right_tabs.tabBar().tabButton(index, QTabBar.ButtonPosition.RightSide)
                is None
            )
        window.right_tabs.tabCloseRequested.emit(0)
        assert window.right_tabs.count() == 3
    finally:
        window.close()
        app.processEvents()


def test_legacy_read_file_without_path_opens_captured_output(tmp_path: Path) -> None:
    app = _ensure_qapp()
    controller = DesktopBackendController(
        config=CodexConfig(ui_language="en"),
        persist_state=False,
    )
    window = CodexMainWindow(controller=controller, cwd=str(tmp_path))
    try:
        output = "\n".join(
            [
                "[Lines 540-585 of 1744]",
                "540: first captured line",
                "541: second captured line",
                "542: third captured line",
            ]
        )
        legacy_item = FunctionCallOutputItem(
            tool_name="read_file",
            output=output,
            status=ItemStatus.COMPLETED,
        )
        model = ThreadUiModel(thread=Thread(cwd=str(tmp_path), model="m1", provider="fake"))
        model.upsert_item(legacy_item)
        window.chat_panel.render_thread(model)

        group = window.chat_panel.step_groups[0]
        assert group.step_buttons[legacy_item.id].text().startswith("▸ Read")
        link = group.step_file_links[legacy_item.id][0]
        assert "Saved read_file output" in link.text()
        assert "lines 540-585" in link.text()
        link.click()

        assert window.right_tabs.count() == 4
        preview = window.right_tabs.currentWidget()
        assert isinstance(preview, FilePreviewWidget)
        assert preview.text_editor.toPlainText() == output
        assert "Saved read_file output" in window.right_tabs.tabText(3)
        selections = preview.text_editor.extraSelections()
        assert [selection.cursor.blockNumber() for selection in selections] == [1, 2, 3]
    finally:
        window.close()
        app.processEvents()


def test_composer_and_user_message_attachment_links_emit_preview_requests(
    tmp_path: Path,
) -> None:
    _ensure_qapp()
    path = tmp_path / "report.md"
    path.write_text("report", encoding="utf-8")
    panel = ChatPanelWidget()
    requests: list[FilePreviewRequest] = []
    panel.file_preview_requested.connect(
        lambda request: requests.append(request)
        if isinstance(request, FilePreviewRequest)
        else None
    )
    try:
        panel._add_attachments([str(path)])
        assert "<a href=" in panel._attachments_bar.text()
        assert "report.md" in panel._attachments_bar.text()
        panel._attachments_bar.linkActivated.emit(QUrl.fromLocalFile(str(path)).toString())
        assert len(requests) == 1
        assert Path(requests[0].path) == path

        user_item = UserMessageItem(
            content=[
                TextInput(text="Review <script>alert(1)</script>"),
                MentionInput(kind="file", target=str(path)),
            ]
        )
        model = ThreadUiModel(thread=Thread(cwd=str(tmp_path), model="m1", provider="fake"))
        model.upsert_item(user_item)
        panel.render_thread(model)
        card = panel.item_widgets[user_item.id]
        assert isinstance(card, MessageCardWidget)
        message_html = card.browser.toHtml()
        assert "report.md" in message_html
        assert "<script>alert(1)</script>" not in message_html
        card.browser.anchorClicked.emit(QUrl.fromLocalFile(str(path)))
        assert len(requests) == 2
        assert Path(requests[1].path) == path
    finally:
        panel.close()
