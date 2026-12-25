"""Central native chat panel with flat Codex-style messages, grouped work steps, and approvals."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from dataclasses import field as dc_field
from functools import partial
from html import escape as html_escape
from pathlib import Path

from PySide6.QtCore import (
    QEvent,
    QPointF,
    QRectF,
    QSize,
    QStringListModel,
    Qt,
    QTimer,
    QUrl,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QDragEnterEvent,
    QDropEvent,
    QEnterEvent,
    QFontDatabase,
    QIcon,
    QKeyEvent,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QCompleter,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from codex_core import count_diff_line_stats
from codex_desktop.i18n import get_language, tr
from codex_desktop.state import ThreadRunState, ThreadUiModel, TurnCompletionStats
from codex_desktop.theme import ThemeName
from codex_desktop.widgets.file_preview import (
    FilePreviewRequest,
    file_display_name,
    file_link_html,
    local_path_from_link,
)
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalRequestedEvent,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
    FileChangeItem,
    FunctionCallOutputItem,
    ItemStatus,
    McpToolCallItem,
    PlanItem,
    ReasoningItem,
    ThreadItem,
    UserMessageItem,
    WebSearchActionType,
    WebSearchItem,
    WorkflowPhase,
    WorkflowState,
    WorkflowUpdateItem,
)

_SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")


def _make_paperclip_icon(color_hex: str) -> QIcon:
    """Render an unmistakable tilted geometric paperclip icon."""
    size = 36
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.translate(size / 2.0, size / 2.0)
    painter.rotate(45.0)
    painter.translate(-size / 2.0, -size / 2.0)

    pen = QPen(QColor(color_hex), 2.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    path = QPainterPath()
    # Inner right wire -> inner bottom loop -> left wire -> top loop -> outer bottom loop
    path.moveTo(20.0, 12.0)
    path.lineTo(20.0, 23.0)
    path.arcTo(QRectF(15.0, 20.5, 5.0, 5.0), 0.0, -180.0)
    path.lineTo(15.0, 10.5)
    path.arcTo(QRectF(15.0, 6.0, 9.0, 9.0), 180.0, -180.0)
    path.lineTo(24.0, 24.0)
    path.arcTo(QRectF(11.0, 17.5, 13.0, 13.0), 0.0, -180.0)
    path.lineTo(11.0, 13.5)
    painter.drawPath(path)
    painter.end()
    return QIcon(pixmap)


def _make_regenerate_icon(color_hex: str) -> QIcon:
    """Render a crisp circular regenerate / retry arrow icon."""
    size = 36
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 2.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    arc_rect = QRectF(8.0, 8.0, 20.0, 20.0)
    path = QPainterPath()
    path.arcMoveTo(arc_rect, 45.0)
    path.arcTo(arc_rect, 45.0, -295.0)
    painter.drawPath(path)

    head = QPainterPath()
    head.moveTo(20.5, 11.5)
    head.lineTo(26.0, 11.5)
    head.lineTo(26.0, 6.0)
    painter.drawPath(head)
    painter.end()
    return QIcon(pixmap)


def _make_send_icon(color_hex: str) -> QIcon:
    """Render a crisp antialiased upward-arrow send icon."""
    size = 36
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 3.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    painter.drawLine(QPointF(18.0, 27.0), QPointF(18.0, 9.0))
    arrow = QPainterPath()
    arrow.moveTo(10.5, 16.5)
    arrow.lineTo(18.0, 9.0)
    arrow.lineTo(25.5, 16.5)
    painter.drawPath(arrow)
    painter.end()
    return QIcon(pixmap)


def _make_stop_icon(color_hex: str) -> QIcon:
    """Render a crisp antialiased rounded-square stop icon."""
    size = 36
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color_hex))
    painter.drawRoundedRect(QRectF(10.0, 10.0, 16.0, 16.0), 3.5, 3.5)
    painter.end()
    return QIcon(pixmap)


def _make_fork_icon(color_hex: str) -> QIcon:
    """Render a crisp antialiased git-fork icon for branching from a message."""
    size = 32
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    # Stem + two branches
    painter.drawLine(QPointF(16.0, 24.0), QPointF(16.0, 15.0))
    left_branch = QPainterPath()
    left_branch.moveTo(16.0, 16.0)
    left_branch.cubicTo(16.0, 12.5, 10.0, 12.5, 10.0, 9.0)
    painter.drawPath(left_branch)

    right_branch = QPainterPath()
    right_branch.moveTo(16.0, 16.0)
    right_branch.cubicTo(16.0, 12.5, 22.0, 12.5, 22.0, 9.0)
    painter.drawPath(right_branch)

    painter.setBrush(QColor(color_hex))
    painter.drawEllipse(QPointF(16.0, 24.5), 2.4, 2.4)
    painter.drawEllipse(QPointF(10.0, 7.5), 2.4, 2.4)
    painter.drawEllipse(QPointF(22.0, 7.5), 2.4, 2.4)
    painter.end()
    return QIcon(pixmap)


def _make_copy_icon(color_hex: str) -> QIcon:
    """Render a crisp two-sheet copy icon."""
    size = 32
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    # Back sheet (top-left L-shape)
    back = QPainterPath()
    back.moveTo(11.0, 21.0)
    back.lineTo(9.0, 21.0)
    back.quadTo(7.0, 21.0, 7.0, 19.0)
    back.lineTo(7.0, 8.5)
    back.quadTo(7.0, 6.5, 9.0, 6.5)
    back.lineTo(19.0, 6.5)
    back.quadTo(21.0, 6.5, 21.0, 8.5)
    back.lineTo(21.0, 10.5)
    painter.drawPath(back)

    # Front sheet
    painter.drawRoundedRect(QRectF(12.0, 11.5, 13.0, 14.5), 2.2, 2.2)
    painter.end()
    return QIcon(pixmap)


def _make_copy_session_icon(color_hex: str) -> QIcon:
    """Render a stacked-transcript icon representing 'Copy session up to here'."""
    size = 32
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 2.1, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    # Outer stacked page accent
    back = QPainterPath()
    back.moveTo(9.5, 6.5)
    back.lineTo(22.5, 6.5)
    back.quadTo(24.5, 6.5, 24.5, 8.5)
    back.lineTo(24.5, 22.5)
    painter.drawPath(back)

    # Main document with text lines
    painter.drawRoundedRect(QRectF(7.0, 10.0, 14.5, 16.0), 2.2, 2.2)
    painter.drawLine(QPointF(10.5, 14.5), QPointF(18.0, 14.5))
    painter.drawLine(QPointF(10.5, 18.0), QPointF(18.0, 18.0))
    painter.drawLine(QPointF(10.5, 21.5), QPointF(15.5, 21.5))
    painter.end()
    return QIcon(pixmap)


def _make_edit_icon(color_hex: str) -> QIcon:
    """Render a crisp tilted pencil icon for editing a user message."""
    size = 32
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 2.2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    pencil = QPainterPath()
    pencil.moveTo(8.0, 24.0)
    pencil.lineTo(13.5, 22.5)
    pencil.lineTo(24.5, 11.5)
    pencil.lineTo(20.5, 7.5)
    pencil.lineTo(9.5, 18.5)
    pencil.closeSubpath()
    painter.drawPath(pencil)
    painter.drawLine(QPointF(17.5, 10.5), QPointF(21.5, 14.5))
    painter.end()
    return QIcon(pixmap)


def _make_check_icon(color_hex: str) -> QIcon:
    """Render a crisp checkmark icon for transient copy confirmation."""
    size = 32
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    pen = QPen(QColor(color_hex), 2.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)

    path = QPainterPath()
    path.moveTo(7.5, 16.5)
    path.lineTo(13.5, 22.5)
    path.lineTo(24.5, 9.5)
    painter.drawPath(path)
    painter.end()
    return QIcon(pixmap)


_SLASH_COMMANDS: tuple[str, ...] = ("/compaction",)


class _PromptTextEdit(QPlainTextEdit):
    """Multi-line prompt input: Enter sends, Shift+Enter inserts a newline, Esc cancels."""

    submit_requested = Signal()
    cancel_requested = Signal()
    files_dropped = Signal(list)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls() and any(
            url.isLocalFile() and bool(url.toLocalFile()) for url in event.mimeData().urls()
        ):
            event.acceptProposedAction()
            return
        super().dragEnterEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:
        paths = [
            path
            for url in event.mimeData().urls()
            if url.isLocalFile()
            for path in [url.toLocalFile()]
            if path and Path(path).is_file()
        ]
        if paths:
            self.files_dropped.emit(paths)
            event.acceptProposedAction()
            return
        super().dropEvent(event)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.cancel_requested.emit()
            event.accept()
            return
        if event.key() in {Qt.Key.Key_Return, Qt.Key.Key_Enter}:
            modifiers = event.modifiers()
            if modifiers & Qt.KeyboardModifier.ShiftModifier:
                super().keyPressEvent(event)
                return
            self.submit_requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class ActivityIndicatorWidget(QWidget):
    """Compact inline spinner + elapsed timer placed to the left of the Stop button."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("activityInline")
        self.setVisible(False)

        self._state: ThreadRunState = "idle"
        self._status_text: str = ""
        self._custom_message: str = ""
        self._frame_idx = 0
        self._started_at: float | None = None
        self._last_activity_at: float | None = None

        row = QHBoxLayout(self)
        row.setContentsMargins(4, 0, 6, 0)
        row.setSpacing(5)

        self._spinner_label = QLabel(_SPINNER_FRAMES[0], self)
        self._spinner_label.setObjectName("activitySpinner")
        row.addWidget(self._spinner_label)

        self._timer_label = QLabel("", self)
        self._timer_label.setObjectName("activityTimer")
        row.addWidget(self._timer_label)

        self._timer = QTimer(self)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self._on_tick)

    @property
    def state(self) -> ThreadRunState:
        return self._state

    @property
    def status_text(self) -> str:
        return self._status_text

    @property
    def timer_text(self) -> str:
        return self._timer_label.text()

    def note_activity(self) -> None:
        """Record fresh model/tool output so idle-silence hints reset immediately."""
        if self._state == "running":
            self._last_activity_at = time.monotonic()

    def set_activity(
        self,
        state: ThreadRunState,
        message: str = "",
        *,
        started_at: float | None = None,
        last_activity_at: float | None = None,
    ) -> None:
        """Update inline spinner/timer state cleanly without a separate banner box."""
        prev_state = self._state
        self._state = state
        self._custom_message = message
        self.setProperty("state", state)
        self.style().unpolish(self)
        self.style().polish(self)

        if state == "idle":
            self._timer.stop()
            self._started_at = None
            self._last_activity_at = None
            self._status_text = ""
            self._custom_message = ""
            self._timer_label.clear()
            self.setToolTip("")
            self.setVisible(False)
            return

        if state == "error":
            self._timer.stop()
            self._started_at = None
            self._last_activity_at = None
            self._status_text = message or tr("chat.activity.turn_failed")
            self._spinner_label.setText("✖")
            self._timer_label.setText(tr("chat.activity.error_short"))
            self.setToolTip(self._status_text)
            self.setVisible(True)
            return

        now = time.monotonic()
        if started_at is not None:
            self._started_at = started_at
        elif prev_state not in {"running", "needs_approval"} or self._started_at is None:
            self._started_at = now

        if last_activity_at is not None:
            self._last_activity_at = last_activity_at
        elif (
            prev_state not in {"running", "needs_approval"}
            or self._last_activity_at is None
            or (message and message != self._status_text)
        ):
            self._last_activity_at = now

        if prev_state not in {"running", "needs_approval"}:
            self._frame_idx = 0

        if state == "needs_approval":
            self._spinner_label.setText("⚠")
            self._status_text = message or tr("chat.activity.waiting_approval")
        elif message.startswith("Reconnecting"):
            self._spinner_label.setText("⟳")
            self._status_text = message
        else:
            self._spinner_label.setText(_SPINNER_FRAMES[self._frame_idx])
            self._status_text = message or tr("chat.activity.working")

        self.setToolTip(self._status_text)
        self._update_elapsed_label()
        if not self._timer.isActive():
            self._timer.start()
        self.setVisible(True)

    def retranslate_ui(self) -> None:
        """Refresh localized activity status, timer suffixes, and tooltips."""
        if self._state == "idle":
            return
        if self._state == "error":
            self._status_text = self._custom_message or tr("chat.activity.turn_failed")
            self._timer_label.setText(tr("chat.activity.error_short"))
            self.setToolTip(self._status_text)
            return
        if self._state == "needs_approval":
            self._status_text = self._custom_message or tr("chat.activity.waiting_approval")
        elif self._custom_message.startswith("Reconnecting"):
            self._status_text = self._custom_message
        else:
            self._status_text = self._custom_message or tr("chat.activity.working")
        self.setToolTip(self._status_text)
        self._update_elapsed_label()

    def _on_tick(self) -> None:
        if self._state == "running":
            if self._status_text.startswith("Reconnecting"):
                self._spinner_label.setText("⟳")
            else:
                self._frame_idx = (self._frame_idx + 1) % len(_SPINNER_FRAMES)
                self._spinner_label.setText(_SPINNER_FRAMES[self._frame_idx])
        self._update_elapsed_label()

    def _update_elapsed_label(self) -> None:
        if self._started_at is None:
            self._timer_label.clear()
            return
        now = time.monotonic()
        elapsed = max(0, int(now - self._started_at))
        mins, secs = divmod(elapsed, 60)
        base = f"{mins:02d}:{secs:02d}"
        if self._state == "running" and self._status_text.startswith("Reconnecting"):
            self._timer_label.setText(tr("chat.activity.retry", elapsed=base))
            self.setToolTip(self._status_text)
            return
        if self._state == "running" and self._last_activity_at is not None:
            silent_secs = max(0, int(now - self._last_activity_at))
            if silent_secs >= 45:
                self._timer_label.setText(
                    tr("chat.activity.idle", elapsed=base, secs=silent_secs)
                )
                self.setToolTip(
                    tr(
                        "chat.activity.idle_tooltip",
                        status=self._status_text,
                        secs=silent_secs,
                    )
                )
                return
        self._timer_label.setText(base)


class CollapsibleItemWidget(QFrame):
    """Legacy single-item collapsible block kept for backwards compatibility."""

    def __init__(
        self,
        title: str,
        body: str = "",
        *,
        monospace: bool = True,
        expanded: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("toolCard" if monospace else "reasoningCard")
        self.setFrameShape(QFrame.Shape.NoFrame)

        self._title = title
        self._expanded = expanded

        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 2, 4, 2)
        layout.setSpacing(2)

        self._toggle_btn = QPushButton(self)
        self._toggle_btn.setObjectName("cardHeader")
        self._toggle_btn.setCheckable(True)
        self._toggle_btn.setChecked(expanded)
        self._toggle_btn.toggled.connect(self._on_toggled)
        layout.addWidget(self._toggle_btn)

        self._body_edit = QPlainTextEdit(self)
        self._body_edit.setObjectName("stepItemDetail")
        self._body_edit.setReadOnly(True)
        self._body_edit.setMaximumHeight(200)
        if monospace:
            mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
            mono.setPointSize(9)
            self._body_edit.setFont(mono)
        self._body_edit.setPlainText(body)
        self._body_edit.setVisible(expanded)
        layout.addWidget(self._body_edit)

        self._refresh_header()

    @property
    def body_text(self) -> str:
        return self._body_edit.toPlainText()

    @property
    def is_expanded(self) -> bool:
        return self._expanded

    def set_title(self, title: str) -> None:
        self._title = title
        self._refresh_header()

    def set_body(self, text: str) -> None:
        self._body_edit.setPlainText(text)

    def append_body(self, chunk: str) -> None:
        if not chunk:
            return
        cursor = self._body_edit.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        cursor.insertText(chunk)
        self._body_edit.setTextCursor(cursor)

    def set_expanded(self, expanded: bool) -> None:
        self._toggle_btn.setChecked(expanded)

    def _on_toggled(self, checked: bool) -> None:
        self._expanded = checked
        self._body_edit.setVisible(checked)
        self._refresh_header()

    def _refresh_header(self) -> None:
        arrow = "▾" if self._expanded else "▸"
        self._toggle_btn.setText(f"{arrow} {self._title}")


_EXPLORING_TOOL_NAMES: frozenset[str] = frozenset({"read_file", "list_dir", "search_files"})


def _is_work_step_item(item: ThreadItem) -> bool:
    """Return True if an item belongs inside a grouped Codex work-step dropdown.

    Matches official Codex (`codex-rs/tui/src/transcript_view/turn_details.rs`):
    all ``AgentMessageItem`` messages (both intermediate ``commentary`` and ``final_answer``),
    ``UserMessageItem``, and ``PlanItem`` render directly inline and break adjacent tool groups,
    while ``WorkflowUpdateItem`` and tool/reasoning steps fold cleanly into step groups.
    """
    if isinstance(item, WorkflowUpdateItem):
        return True
    return not isinstance(item, (UserMessageItem, AgentMessageItem, PlanItem))


def _describe_work_group(items: list[ThreadItem]) -> str:
    """Build a concise Codex-style action summary for a group of consecutive work steps."""
    explored = 0
    edited = 0
    commands = 0
    subagents = 0
    web_searches = 0
    workflow_updates = 0
    other_tools = 0
    reasoning = 0

    for item in items:
        if isinstance(item, FunctionCallOutputItem):
            if item.tool_name in _EXPLORING_TOOL_NAMES:
                explored += 1
            else:
                other_tools += 1
        elif isinstance(item, FileChangeItem):
            edited += max(1, len(item.changes))
        elif isinstance(item, CommandExecutionItem):
            commands += 1
        elif isinstance(item, CollabToolCallItem):
            subagents += 1
        elif isinstance(item, WebSearchItem):
            web_searches += 1
        elif isinstance(item, WorkflowUpdateItem):
            workflow_updates += 1
        elif isinstance(item, McpToolCallItem):
            other_tools += 1
        elif isinstance(item, ReasoningItem):
            reasoning += 1
        else:
            other_tools += 1

    parts: list[str] = []
    if explored:
        parts.append(
            tr(
                "chat.work.explored_one" if explored == 1 else "chat.work.explored_many",
                n=explored,
            )
        )
    if edited:
        parts.append(
            tr(
                "chat.work.edited_one" if edited == 1 else "chat.work.edited_many",
                n=edited,
            )
        )
    if commands:
        parts.append(
            tr(
                "chat.work.ran_one" if commands == 1 else "chat.work.ran_many",
                n=commands,
            )
        )
    if subagents:
        parts.append(
            tr(
                "chat.work.subagent_one" if subagents == 1 else "chat.work.subagent_many",
                n=subagents,
            )
        )
    if web_searches:
        parts.append(
            tr(
                "chat.work.web_search_one" if web_searches == 1 else "chat.work.web_search_many",
                n=web_searches,
            )
        )
    if workflow_updates:
        parts.append(
            tr(
                "chat.work.workflow_update_one"
                if workflow_updates == 1
                else "chat.work.workflow_update_many",
                n=workflow_updates,
            )
        )
    if other_tools:
        parts.append(
            tr(
                "chat.work.tool_call_one" if other_tools == 1 else "chat.work.tool_call_many",
                n=other_tools,
            )
        )

    if parts:
        return " · ".join(parts)
    if reasoning:
        return (
            tr("chat.work.thought_one")
            if reasoning == 1
            else tr("chat.work.thought_many", n=reasoning)
        )
    n = len(items)
    return tr("chat.work.completed_one" if n == 1 else "chat.work.completed_many", n=n)


def _format_elapsed_duration(seconds: float | None) -> str:
    """Format elapsed seconds like official Codex (``<1s``, ``12.4s``, ``1m 24s``, ``1h 2m 5s``)."""
    if seconds is None:
        return ""
    if seconds < 1.0:
        return "<1s"
    if seconds < 60.0:
        return f"{seconds:.1f}s"
    total_secs = int(seconds)
    hours, rem = divmod(total_secs, 3600)
    mins, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {mins}m {secs}s"
    return f"{mins}m {secs}s"


_CONTINUATION_PHRASES: frozenset[str] = frozenset(
    {
        "continue",
        "go",
        "go on",
        "keep going",
        "resume",
        "proceed",
        "next",
        "more",
        "ok",
        "okay",
        "yes",
        "yep",
        "do it",
        "продолжай",
        "продолжи",
        "продолжить",
        "продолжаем",
        "дальше",
        "далее",
        "давай",
        "давай дальше",
        "поехали",
        "ок",
        "окей",
        "хорошо",
        "ладно",
        "да",
    }
)


def _normalize_prompt_key(text: str) -> str:
    return " ".join(text.strip().lower().split())


def _is_continuation_text(text: str) -> bool:
    cleaned = _normalize_prompt_key(text).strip(".!?,;…\"'")
    return cleaned in _CONTINUATION_PHRASES


@dataclass(slots=True)
class _TaskSpan:
    """Logical user-task boundary spanning one or more turns (retries/resumes/continuations)."""

    task_id: str | None
    turn_ids: list[str] = dc_field(default_factory=list)
    items: list[ThreadItem] = dc_field(default_factory=list)
    anchor_user_norm: str = ""
    ended_open: bool = True


def _aggregate_task_stats(
    final_turn_id: str,
    turn_ids: list[str],
    metrics_map: dict[str, TurnCompletionStats],
) -> TurnCompletionStats:
    """Aggregate total elapsed work time & weighted average tok/s across all turns in a task."""
    durations: list[float] = []
    total_output_tokens = 0
    weighted_tps_num = 0.0
    weighted_tps_den = 0.0
    fallback_tps: float | None = None

    for tid in turn_ids:
        st = metrics_map.get(tid)
        if st is None:
            continue
        if st.duration_seconds is not None:
            durations.append(max(0.0, st.duration_seconds))
        total_output_tokens += max(0, st.output_tokens)
        if st.tokens_per_second is not None and st.tokens_per_second > 0.0:
            fallback_tps = st.tokens_per_second
            weight = (
                float(st.output_tokens)
                if st.output_tokens > 0
                else (st.duration_seconds or 1.0)
            )
            weighted_tps_num += st.tokens_per_second * weight
            weighted_tps_den += weight

    total_duration = round(sum(durations), 2) if durations else None
    avg_tps: float | None = None
    if weighted_tps_den > 0.0:
        avg_tps = round(weighted_tps_num / weighted_tps_den, 1)
    elif fallback_tps is not None:
        avg_tps = fallback_tps
    elif total_duration is not None and total_duration >= 0.05 and total_output_tokens > 0:
        avg_tps = round(total_output_tokens / total_duration, 1)

    final_st = metrics_map.get(final_turn_id)
    return TurnCompletionStats(
        turn_id=final_turn_id,
        duration_seconds=total_duration,
        tokens_per_second=avg_tps,
        output_tokens=total_output_tokens,
        interrupted=bool(final_st.interrupted) if final_st is not None else False,
    )


def _group_turns_into_task_spans(
    ordered_items: list[ThreadItem],
    model: ThreadUiModel,
) -> list[_TaskSpan]:
    """Partition chronological turns into logical Task Spans (original prompt -> final answer).

    Combines explicit backend task boundaries (``turn_task_ids`` / ``continuation_turn_ids``)
    with Codex-style ``UserMessageItem`` / interrupted-continuation fallback so both new and
    previously persisted JSONL sessions fold retries, empty resumes, and short continuations
    under the original user task prompt.
    """
    ordered_turn_ids: list[str] = []
    turn_items_map: dict[str, list[ThreadItem]] = {}
    for it in ordered_items:
        tid = model.item_turn_ids.get(it.id)
        if tid is None:
            continue
        if tid not in turn_items_map:
            ordered_turn_ids.append(tid)
            turn_items_map[tid] = []
        turn_items_map[tid].append(it)

    spans: list[_TaskSpan] = []
    for tid in ordered_turn_ids:
        t_items = turn_items_map[tid]
        stats = model.completed_turn_metrics.get(tid)
        is_failed = tid in model.failed_turn_ids
        is_completed_clean = stats is not None and not stats.interrupted and not is_failed
        has_agent_answer = any(
            isinstance(it, (PlanItem, AgentMessageItem)) for it in t_items
        )
        first_user = next((it for it in t_items if isinstance(it, UserMessageItem)), None)
        first_user_norm = (
            _normalize_prompt_key(_format_user_item_text(first_user)) if first_user else ""
        )
        explicit_task_id = model.turn_task_ids.get(tid)
        explicit_is_cont = tid in model.continuation_turn_ids
        is_compaction_only = tid.startswith("compact_") or all(
            isinstance(it, ContextCompactionItem) for it in t_items
        )

        merge_with_prev = False
        if spans:
            prev = spans[-1]
            if explicit_task_id is not None:
                merge_with_prev = (
                    prev.task_id == explicit_task_id
                    or explicit_is_cont
                    or first_user is None
                )
            elif (
                explicit_is_cont
                or is_compaction_only
                or first_user is None
                or (
                    prev.ended_open
                    and (
                        _is_continuation_text(first_user_norm)
                        or (
                            bool(prev.anchor_user_norm)
                            and first_user_norm == prev.anchor_user_norm
                        )
                    )
                )
            ):
                merge_with_prev = True

        if merge_with_prev:
            span = spans[-1]
            span.turn_ids.append(tid)
            span.items.extend(t_items)
            if not span.anchor_user_norm and first_user_norm:
                span.anchor_user_norm = first_user_norm
            if span.task_id is None and explicit_task_id is not None:
                span.task_id = explicit_task_id
        else:
            span = _TaskSpan(
                task_id=explicit_task_id or tid,
                turn_ids=[tid],
                items=list(t_items),
                anchor_user_norm=first_user_norm,
                ended_open=True,
            )
            spans.append(span)

        if not is_compaction_only:
            span.ended_open = not (is_completed_clean and has_agent_answer)

    return spans


def _format_turn_metrics_footer(stats: TurnCompletionStats) -> str:
    """Format compact post-response timing & model speed footer."""
    parts: list[str] = []
    if stats.duration_seconds is not None:
        parts.append(f"⏱ {_format_elapsed_duration(stats.duration_seconds)}")
    if stats.tokens_per_second is not None and stats.tokens_per_second > 0.0:
        parts.append(tr("chat.metrics.tok_per_sec", tps=stats.tokens_per_second))
    if stats.interrupted:
        parts.append(tr("chat.metrics.interrupted"))
    return "  ·  ".join(parts)


_READ_OUTPUT_LINES_RE = re.compile(r"^\[Lines (\d+)-(\d+)(?: of \d+)?(?: \(truncated\))?\]")


def _legacy_read_preview_request(item: FunctionCallOutputItem) -> FilePreviewRequest:
    """Open pre-metadata read output without inventing a filename absent from old rollouts."""
    display_name = tr("chat.step.read_output")
    start_line: int | None = None
    end_line: int | None = None
    match = _READ_OUTPUT_LINES_RE.match(item.output)
    if match is not None:
        display_name += tr(
            "preview.lines_range",
            start=int(match.group(1)),
            end=int(match.group(2)),
        )
        start_line = 2  # Skip the synthetic [Lines ...] header; highlight captured code only.
        end_line = max(2, len(item.output.splitlines()))
    return FilePreviewRequest(
        path=item.id,
        start_line=start_line,
        end_line=end_line,
        display_name=display_name,
        content=item.output,
    )


def _summarize_step(item: ThreadItem) -> tuple[str, str, bool]:
    """Return ``(short_title, detail_body, is_monospace)`` for a single work step."""
    if isinstance(item, ReasoningItem):
        body = (item.summary or item.raw or "").strip()
        first_line = body.splitlines()[0][:64] if body else tr("chat.step.thinking")
        return (tr("chat.step.reasoning", summary=first_line), body, False)
    if isinstance(item, CommandExecutionItem):
        cmd = item.command.strip()
        preview = cmd if len(cmd) <= 58 else f"{cmd[:55]}..."
        exit_part = (
            tr("chat.step.exit_code", code=item.exit_code)
            if item.exit_code is not None
            else ""
        )
        return (f"$ {preview}{exit_part}", _format_command_body(item), True)
    if isinstance(item, FileChangeItem):
        body = "\n\n".join(c.diff or f"[{c.kind}] {c.path}" for c in item.changes)
        return (tr("chat.step.edited_plain"), body, True)
    if isinstance(item, FunctionCallOutputItem):
        title = (
            tr("chat.step.read_plain")
            if item.tool_name == "read_file"
            else tr("chat.step.tool", name=item.tool_name)
        )
        return (title, item.output.strip(), True)
    if isinstance(item, McpToolCallItem):
        body = f"args: {json.dumps(item.arguments, indent=2)}\n\n{item.result}".strip()
        return (tr("chat.step.mcp", server=item.server, tool=item.tool), body, True)
    if isinstance(item, CollabToolCallItem):
        body = f"prompt:\n{item.prompt}\n\nresult:\n{item.result}".strip()
        return (tr("chat.step.subagent", role=item.agent_role), body, False)
    if isinstance(item, WebSearchItem):
        if item.action == WebSearchActionType.OPEN_PAGE and item.url:
            title = tr("chat.step.search_open", url=item.url)
        elif item.action == WebSearchActionType.FIND_IN_PAGE and item.pattern and item.url:
            title = tr("chat.step.search_find", pattern=item.pattern, url=item.url)
        elif item.query:
            title = tr("chat.step.search", query=item.query)
        else:
            title = tr("chat.step.search_generic")

        if item.output.strip():
            body = item.output.strip()
        elif item.results:
            formatted_lines: list[str] = []
            for idx, res in enumerate(item.results, start=1):
                r_title = str(res.get("title") or res.get("url") or f"Result {idx}")
                r_url = str(res.get("url") or "")
                r_snippet = str(res.get("snippet") or "")
                line = f"{idx}. {r_title}"
                if r_url and r_url != r_title:
                    line += f"\n   {r_url}"
                if r_snippet:
                    line += f"\n   {r_snippet}"
                formatted_lines.append(line)
            body = "\n\n".join(formatted_lines)
        else:
            body = ""
        return (title, body, False)
    if isinstance(item, ContextCompactionItem):
        return (
            tr(
                "chat.step.compacted",
                before=item.tokens_before,
                after=item.tokens_after,
            ),
            item.summary,
            False,
        )
    if isinstance(item, WorkflowUpdateItem):
        return (
            tr(
                "chat.step.workflow",
                phase=item.phase.value,
                summary=item.summary[:56],
            ),
            item.summary,
            False,
        )
    if isinstance(item, AgentMessageItem):
        text = item.text.strip()
        first = text.splitlines()[0][:64] if text else tr("chat.step.commentary")
        return (first, text, False)
    if isinstance(item, UserMessageItem):
        text = _format_user_item_text(item).strip()
        first = text.splitlines()[0][:64] if text else tr("chat.step.followup")
        label = tr("chat.step.continue") if _is_continuation_text(text) else tr("chat.step.steer")
        return (f"{label} · {first}", text, False)
    return (tr("chat.step.generic"), str(item), False)


def _step_error_detail(item: ThreadItem, body: str) -> str:
    """Combine a persisted tool error with any captured output for the hover/detail view."""
    error = (item.error or "").strip()
    detail = body.strip()
    if error and error not in detail:
        return f"{error}\n\n{detail}" if detail else error
    return detail or error


class WorkStepGroupWidget(QWidget):
    """Codex-style collapsible phase dropdown with nested per-step dropdowns."""

    expanded_changed = Signal(str, bool)
    step_expanded_changed = Signal(str, bool)
    file_preview_requested = Signal(object)

    def __init__(
        self,
        group_id: str,
        items: list[ThreadItem],
        *,
        active: bool = False,
        expanded: bool = False,
        expanded_steps: set[str] | None = None,
        summary_prefix: str | None = None,
        task_completed: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("stepGroup")
        self._group_id = group_id
        self._active = active
        self._expanded = expanded
        self._expanded_steps: set[str] = set(expanded_steps) if expanded_steps else set()
        self._frame_idx = 0
        self._item_count = len(items)
        base_summary = _describe_work_group(items)
        self._group_summary = (
            f"{summary_prefix} · {base_summary}" if summary_prefix else base_summary
        )
        self._latest_summary = ""
        self._has_failure = (not task_completed) and any(
            it.status in {ItemStatus.FAILED, ItemStatus.DECLINED} for it in items
        )
        self._detail_widgets: dict[str, QPlainTextEdit] = {}
        self._step_buttons: dict[str, QPushButton] = {}
        self._step_titles: dict[str, str] = {}
        self._step_has_detail: dict[str, bool] = {}
        self._step_errors: dict[str, str] = {}
        self._step_diff_labels: dict[str, tuple[QLabel, QLabel]] = {}
        self._step_file_links: dict[str, list[QPushButton]] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(2)

        self._header_btn = QPushButton(self)
        self._header_btn.setObjectName("stepGroupHeader")
        self._header_btn.setCheckable(True)
        self._header_btn.setChecked(expanded)
        self._header_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._header_btn.toggled.connect(self._on_toggled)
        layout.addWidget(self._header_btn)

        self._body_frame = QFrame(self)
        self._body_frame.setObjectName("stepGroupBody")
        self._body_frame.setFrameShape(QFrame.Shape.NoFrame)
        self._body_layout = QVBoxLayout(self._body_frame)
        self._body_layout.setContentsMargins(4, 2, 4, 4)
        self._body_layout.setSpacing(2)
        self._body_frame.setVisible(expanded)
        layout.addWidget(self._body_frame)

        for item in items:
            self._add_step_entry(item)

        self._spinner_timer = QTimer(self)
        self._spinner_timer.setInterval(120)
        self._spinner_timer.timeout.connect(self._on_tick)
        if active:
            self._spinner_timer.start()

        self._refresh_header()

    @property
    def group_id(self) -> str:
        return self._group_id

    @property
    def is_expanded(self) -> bool:
        return self._expanded

    @property
    def step_count(self) -> int:
        return self._item_count

    @property
    def header_text(self) -> str:
        return self._header_btn.text()

    @property
    def header_button(self) -> QPushButton:
        return self._header_btn

    @property
    def step_buttons(self) -> dict[str, QPushButton]:
        return self._step_buttons

    @property
    def detail_widgets(self) -> dict[str, QPlainTextEdit]:
        return self._detail_widgets

    @property
    def step_diff_labels(self) -> dict[str, tuple[QLabel, QLabel]]:
        """Return ``(added, removed)`` labels for file-edit steps."""
        return self._step_diff_labels

    @property
    def step_file_links(self) -> dict[str, list[QPushButton]]:
        return self._step_file_links

    def is_step_expanded(self, item_id: str) -> bool:
        btn = self._step_buttons.get(item_id)
        return bool(
            btn is not None
            and btn.isChecked()
            and self._step_has_detail.get(item_id, False)
        )

    def set_step_expanded(self, item_id: str, expanded: bool) -> None:
        btn = self._step_buttons.get(item_id)
        if btn is not None and btn.isCheckable():
            btn.setChecked(expanded)

    def set_expanded(self, expanded: bool) -> None:
        self._header_btn.setChecked(expanded)

    def _add_file_link(
        self,
        row: QHBoxLayout,
        item_id: str,
        request: FilePreviewRequest,
    ) -> None:
        link = QPushButton(self._body_frame)
        link.setObjectName("fileLinkButton")
        display_name = request.display_name or file_display_name(request.path)
        link.setText(f"📄 {display_name}")
        font = link.font()
        font.setUnderline(True)
        link.setFont(font)
        link.setToolTip(display_name)
        link.setCursor(Qt.CursorShape.PointingHandCursor)
        link.clicked.connect(
            lambda _checked=False, preview=request: self.file_preview_requested.emit(preview)
        )
        row.addWidget(link)
        self._step_file_links.setdefault(item_id, []).append(link)

    def _add_step_entry(self, item: ThreadItem) -> None:
        title, body, monospace = _summarize_step(item)
        self._latest_summary = title
        is_failed = item.status in {ItemStatus.FAILED, ItemStatus.DECLINED}
        if is_failed:
            body = _step_error_detail(item, body) or tr("chat.step.error_generic")
            self._step_errors[item.id] = body
        has_detail = bool(body)
        step_expanded = has_detail and (item.id in self._expanded_steps)

        self._step_titles[item.id] = title
        self._step_has_detail[item.id] = has_detail

        toggle_btn = QPushButton(self._body_frame)
        toggle_btn.setObjectName("stepItemToggle")
        toggle_btn.setProperty("status", "error" if is_failed else "normal")
        toggle_btn.setCheckable(has_detail)
        toggle_btn.setChecked(step_expanded)
        toggle_btn.setEnabled(has_detail)
        toggle_btn.setCursor(
            Qt.CursorShape.PointingHandCursor if has_detail else Qt.CursorShape.ArrowCursor
        )
        if is_failed:
            toggle_btn.setToolTip(tr("chat.step.error_tooltip", error=body))
        toggle_btn.toggled.connect(partial(self._on_step_toggled, item.id))
        self._step_buttons[item.id] = toggle_btn

        step_row = QHBoxLayout()
        step_row.setContentsMargins(0, 0, 0, 0)
        step_row.setSpacing(6)
        step_row.addWidget(toggle_btn)
        if isinstance(item, FunctionCallOutputItem) and item.tool_name == "read_file":
            if item.file_path:
                self._add_file_link(
                    step_row,
                    item.id,
                    FilePreviewRequest(
                        path=item.file_path,
                        start_line=item.start_line,
                        end_line=item.end_line,
                    ),
                )
            elif item.output.strip():
                self._add_file_link(
                    step_row,
                    item.id,
                    _legacy_read_preview_request(item),
                )
        elif isinstance(item, FileChangeItem):
            for change in item.changes:
                if change.path:
                    self._add_file_link(
                        step_row,
                        item.id,
                        FilePreviewRequest(path=change.path, diff=change.diff),
                    )
        if isinstance(item, FileChangeItem) and not is_failed:
            added = 0
            removed = 0
            for change in item.changes:
                change_added, change_removed = count_diff_line_stats(change.diff)
                added += change_added
                removed += change_removed
            added_label = QLabel(f"+{added}", self._body_frame)
            added_label.setObjectName("stepItemDiffStats")
            added_label.setProperty("diff", "add")
            removed_label = QLabel(f"-{removed}", self._body_frame)
            removed_label.setObjectName("stepItemDiffStats")
            removed_label.setProperty("diff", "del")
            step_row.addWidget(added_label)
            step_row.addWidget(removed_label)
            self._step_diff_labels[item.id] = (added_label, removed_label)
        step_row.addStretch(1)
        self._body_layout.addLayout(step_row)

        detail_edit = QPlainTextEdit(self._body_frame)
        detail_edit.setObjectName("stepItemDetail")
        detail_edit.setReadOnly(True)
        detail_edit.setMaximumHeight(160)
        if monospace:
            mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
            mono.setPointSize(9)
            detail_edit.setFont(mono)
        detail_edit.setPlainText(body)
        detail_edit.setVisible(step_expanded)
        if is_failed:
            detail_edit.setToolTip(toggle_btn.toolTip())
        self._body_layout.addWidget(detail_edit)
        self._detail_widgets[item.id] = detail_edit

        self._refresh_step_button(item.id)

    def _refresh_step_button(self, item_id: str) -> None:
        btn = self._step_buttons.get(item_id)
        if btn is None:
            return
        title = self._step_titles.get(item_id, tr("chat.step.generic"))
        error_suffix = "  ✖" if item_id in self._step_errors else ""
        has_detail = self._step_has_detail.get(item_id, False)
        if not has_detail:
            btn.setText(f"• {title}{error_suffix}")
            return
        chevron = "▾" if btn.isChecked() else "▸"
        btn.setText(f"{chevron} {title}{error_suffix}")

    def _on_step_toggled(self, item_id: str, checked: bool) -> None:
        if checked:
            self._expanded_steps.add(item_id)
        else:
            self._expanded_steps.discard(item_id)
        detail_edit = self._detail_widgets.get(item_id)
        if detail_edit is not None:
            detail_edit.setVisible(checked and self._step_has_detail.get(item_id, False))
        self._refresh_step_button(item_id)
        self.step_expanded_changed.emit(item_id, checked)

    def append_item_delta(self, item_id: str, field: str, chunk: str) -> None:
        """Append streaming text delta into a step's detail view without auto-expanding."""
        if not chunk:
            return
        detail_edit = self._detail_widgets.get(item_id)
        if detail_edit is None:
            return
        text_chunk = f"[stderr] {chunk}" if field == "stderr" else chunk
        cursor = detail_edit.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        cursor.insertText(text_chunk)
        detail_edit.setTextCursor(cursor)

        if not self._step_has_detail.get(item_id, False):
            self._step_has_detail[item_id] = True
            btn = self._step_buttons.get(item_id)
            if btn is not None:
                btn.setEnabled(True)
                btn.setCheckable(True)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                if item_id in self._expanded_steps:
                    btn.blockSignals(True)
                    try:
                        btn.setChecked(True)
                    finally:
                        btn.blockSignals(False)
                    detail_edit.setVisible(True)
            self._refresh_step_button(item_id)

        if field == "summary":
            lines = detail_edit.toPlainText().strip().splitlines()
            if lines:
                first_line = lines[0][:64]
                self._latest_summary = tr("chat.step.reasoning", summary=first_line)
                self._step_titles[item_id] = self._latest_summary
                self._refresh_step_button(item_id)
                self._refresh_header()

    def _on_toggled(self, checked: bool) -> None:
        self._expanded = checked
        self._body_frame.setVisible(checked)
        self._refresh_header()
        self.expanded_changed.emit(self._group_id, checked)

    def _on_tick(self) -> None:
        if not self._active:
            self._spinner_timer.stop()
            return
        self._frame_idx = (self._frame_idx + 1) % len(_SPINNER_FRAMES)
        self._refresh_header()

    def _refresh_header(self) -> None:
        chevron = "▾" if self._expanded else "▸"
        if self._active:
            icon = _SPINNER_FRAMES[self._frame_idx]
            key = "chat.work.working_one" if self._item_count == 1 else "chat.work.working_many"
            prefix = tr(key, icon=icon, n=self._item_count)
            summary = f" · {self._latest_summary}" if self._latest_summary else ""
            self._header_btn.setText(f"{prefix}{summary}  {chevron}")
            return
        icon = "✖" if self._has_failure else "✓"
        key = "chat.work.done_one" if self._item_count == 1 else "chat.work.done_many"
        self._header_btn.setText(
            tr(
                key,
                icon=icon,
                summary=self._group_summary,
                n=self._item_count,
                chevron=chevron,
            )
        )


class MessageCardWidget(QFrame):
    """Flat Codex-style message block with bottom-right hover actions and inline user editing."""

    regenerate_requested = Signal(str, str)  # (item_id, raw_text)
    edit_submitted = Signal(str, str)  # (item_id, edited_text)
    fork_requested = Signal(str)  # (item_id)
    copy_requested = Signal(str, str)  # (item_id, raw_text)
    copy_session_requested = Signal(str)  # (item_id)
    file_preview_requested = Signal(str)  # local file path

    def __init__(
        self,
        role_label: str,
        text: str = "",
        *,
        item_id: str = "",
        use_markdown: bool = True,
        card_kind: str = "agent",
        show_regenerate_on_hover: bool = False,
        show_agent_actions_on_hover: bool = False,
        theme_mode: ThemeName = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._item_id = item_id
        self._card_kind = card_kind
        self._use_markdown = use_markdown
        self._raw_text = text
        self._show_regenerate_on_hover = show_regenerate_on_hover
        self._show_agent_actions_on_hover = show_agent_actions_on_hover
        self._theme_mode: ThemeName = theme_mode
        self._regenerate_enabled = True
        self._is_editing = False
        self._hovered = False
        self._flash_copy_active = False
        self._flash_session_active = False

        self.setFrameShape(QFrame.Shape.NoFrame)
        if card_kind == "user":
            self.setObjectName("userMessageContainer")
        elif card_kind == "error":
            self.setObjectName("errorCard")
            self.setFrameShape(QFrame.Shape.StyledPanel)
        elif card_kind == "plan":
            self.setObjectName("planFlat")
        elif card_kind == "commentary":
            self.setObjectName("commentaryMessageFlat")
        else:
            self.setObjectName("agentMessageFlat")

        has_hover_footer = show_regenerate_on_hover or show_agent_actions_on_hover
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(2, 2, 2, 4 if has_hover_footer else 2)
        outer_layout.setSpacing(2)

        # For user messages, place text inside a clean soft bubble so hover area extends underneath
        content_parent: QWidget = self
        if card_kind == "user":
            bubble = QFrame(self)
            bubble.setObjectName("userMessageBubble")
            bubble.setFrameShape(QFrame.Shape.NoFrame)
            bubble_layout = QVBoxLayout(bubble)
            bubble_layout.setContentsMargins(10, 8, 10, 8)
            bubble_layout.setSpacing(4)
            outer_layout.addWidget(bubble)
            content_parent = bubble
            target_layout = bubble_layout
        else:
            target_layout = outer_layout

        if card_kind in {"error", "plan"}:
            self._header = QLabel(role_label, content_parent)
            self._header.setObjectName("messageRoleLabel")
            target_layout.addWidget(self._header)
        else:
            self._header = QLabel("", content_parent)
            self._header.setVisible(False)

        self._browser = QTextBrowser(content_parent)
        self._browser.setObjectName("messageBody")
        self._browser.setOpenExternalLinks(True)
        self._browser.setFrameShape(QFrame.Shape.NoFrame)
        self._browser.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._browser.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._browser.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Minimum,
        )
        self._browser.document().documentLayout().documentSizeChanged.connect(
            self._sync_height
        )
        target_layout.addWidget(self._browser)

        # Inline edit container (only for user messages)
        self._edit_container: QWidget | None = None
        self._edit_input: _PromptTextEdit | None = None
        self._edit_save_btn: QPushButton | None = None
        self._edit_cancel_btn: QPushButton | None = None
        if show_regenerate_on_hover:
            edit_box = QWidget(content_parent)
            edit_box.setVisible(False)
            edit_layout = QVBoxLayout(edit_box)
            edit_layout.setContentsMargins(0, 0, 0, 0)
            edit_layout.setSpacing(6)

            edit_input = _PromptTextEdit(edit_box)
            edit_input.setObjectName("promptEdit")
            edit_input.setMinimumHeight(64)
            edit_input.setMaximumHeight(220)
            edit_input.submit_requested.connect(self.submit_editing)
            edit_input.cancel_requested.connect(self.cancel_editing)
            edit_layout.addWidget(edit_input)

            edit_btns = QHBoxLayout()
            edit_btns.setContentsMargins(0, 0, 0, 0)
            edit_btns.setSpacing(6)
            edit_btns.addStretch(1)

            cancel_btn = QPushButton(tr("common.cancel"), edit_box)
            cancel_btn.setObjectName("secondaryButton")
            cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            cancel_btn.clicked.connect(self.cancel_editing)
            edit_btns.addWidget(cancel_btn)

            save_btn = QPushButton(tr("chat.msg.save_and_run"), edit_box)
            save_btn.setObjectName("approveButton")
            save_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            save_btn.clicked.connect(self.submit_editing)
            edit_btns.addWidget(save_btn)

            edit_layout.addLayout(edit_btns)
            target_layout.addWidget(edit_box)

            self._edit_container = edit_box
            self._edit_input = edit_input
            self._edit_save_btn = save_btn
            self._edit_cancel_btn = cancel_btn

        # Bottom-right hover action bar (extended hover zone underneath message!)
        self._copy_btn: QPushButton | None = None
        self._copy_session_btn: QPushButton | None = None
        self._edit_btn: QPushButton | None = None
        self._regenerate_btn: QPushButton | None = None
        self._fork_btn: QPushButton | None = None
        self._metrics_label: QLabel | None = None
        self._footer_holder: QWidget | None = None

        if has_hover_footer:
            footer_holder = QWidget(self)
            footer_holder.setFixedHeight(28)
            footer_row = QHBoxLayout(footer_holder)
            footer_row.setContentsMargins(2, 2, 2, 0)
            footer_row.setSpacing(4)
            self._footer_holder = footer_holder

            if show_agent_actions_on_hover:
                metrics_lbl = QLabel("", footer_holder)
                metrics_lbl.setObjectName("turnMetricsFooter")
                metrics_lbl.setVisible(False)
                footer_row.addWidget(metrics_lbl)
                self._metrics_label = metrics_lbl

            footer_row.addStretch(1)

            def _make_action_btn(tooltip: str, handler: object) -> QPushButton:
                btn = QPushButton("", footer_holder)
                btn.setObjectName("regenerateButton")
                btn.setFixedSize(24, 24)
                btn.setIconSize(QSize(16, 16))
                btn.setToolTip(tooltip)
                btn.setCursor(Qt.CursorShape.PointingHandCursor)
                btn.setVisible(False)
                btn.clicked.connect(handler)
                footer_row.addWidget(btn)
                return btn

            if show_regenerate_on_hover:
                self._copy_btn = _make_action_btn(
                    tr("chat.msg.copy_message"),
                    self._on_copy_clicked,
                )
                self._edit_btn = _make_action_btn(
                    tr("chat.msg.edit_message"),
                    self.start_editing,
                )
                self._regenerate_btn = _make_action_btn(
                    tr("chat.msg.regenerate"),
                    self._on_regenerate_clicked,
                )
            elif show_agent_actions_on_hover:
                self._copy_btn = _make_action_btn(
                    tr("chat.msg.copy_response"),
                    self._on_copy_clicked,
                )
                self._copy_session_btn = _make_action_btn(
                    tr("chat.msg.copy_session"),
                    self._on_copy_session_clicked,
                )
                self._fork_btn = _make_action_btn(
                    tr("chat.msg.fork_from_response"),
                    self._on_fork_clicked,
                )

            self._refresh_action_icons()
            outer_layout.addWidget(footer_holder)

        self.set_text(text)

    @property
    def raw_text(self) -> str:
        return self._raw_text

    @property
    def item_id(self) -> str:
        return self._item_id

    @property
    def copy_button(self) -> QPushButton | None:
        return self._copy_btn

    @property
    def copy_session_button(self) -> QPushButton | None:
        return self._copy_session_btn

    @property
    def edit_button(self) -> QPushButton | None:
        return self._edit_btn

    @property
    def regenerate_button(self) -> QPushButton | None:
        return self._regenerate_btn

    @property
    def fork_button(self) -> QPushButton | None:
        return self._fork_btn

    @property
    def metrics_label(self) -> QLabel | None:
        return self._metrics_label

    @property
    def is_editing(self) -> bool:
        return self._is_editing

    @property
    def edit_input(self) -> _PromptTextEdit | None:
        return self._edit_input

    @property
    def edit_save_button(self) -> QPushButton | None:
        return self._edit_save_btn

    @property
    def edit_cancel_button(self) -> QPushButton | None:
        return self._edit_cancel_btn

    def set_metrics_text(self, text: str) -> None:
        if self._metrics_label is None:
            return
        self._metrics_label.setText(text)
        self._metrics_label.setVisible(bool(text))

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme_mode = theme
        self._refresh_action_icons()

    def retranslate_ui(self) -> None:
        """Refresh localized tooltips, inline editor buttons, and card headers."""
        if self._card_kind == "error":
            self._header.setText(tr("chat.role.error"))
        elif self._card_kind == "plan":
            self._header.setText(tr("chat.role.plan"))
        if self._edit_cancel_btn is not None:
            self._edit_cancel_btn.setText(tr("common.cancel"))
        if self._edit_save_btn is not None:
            self._edit_save_btn.setText(tr("chat.msg.save_and_run"))
        if self._show_regenerate_on_hover:
            if self._copy_btn is not None:
                self._copy_btn.setToolTip(tr("chat.msg.copy_message"))
            if self._edit_btn is not None:
                self._edit_btn.setToolTip(tr("chat.msg.edit_message"))
            if self._regenerate_btn is not None:
                self._regenerate_btn.setToolTip(tr("chat.msg.regenerate"))
        elif self._show_agent_actions_on_hover:
            if self._copy_btn is not None:
                self._copy_btn.setToolTip(tr("chat.msg.copy_response"))
            if self._copy_session_btn is not None:
                self._copy_session_btn.setToolTip(tr("chat.msg.copy_session"))
            if self._fork_btn is not None:
                self._fork_btn.setToolTip(tr("chat.msg.fork_from_response"))

    def set_regenerate_enabled(self, enabled: bool) -> None:
        self._regenerate_enabled = enabled
        if self._edit_btn is not None:
            self._edit_btn.setEnabled(enabled)
        if self._regenerate_btn is not None:
            self._regenerate_btn.setEnabled(enabled)
        if self._fork_btn is not None:
            self._fork_btn.setEnabled(enabled)
        self._refresh_action_icons()

    def _hover_buttons(self) -> list[QPushButton]:
        return [
            btn
            for btn in (
                self._copy_btn,
                self._copy_session_btn,
                self._edit_btn,
                self._regenerate_btn,
                self._fork_btn,
            )
            if btn is not None
        ]

    def _refresh_action_icons(self) -> None:
        active_color = "#C9D1D9" if self._theme_mode == "dark" else "#24292F"
        disabled_color = "#6E7681" if self._theme_mode == "dark" else "#8C959F"
        mut_color = active_color if self._regenerate_enabled else disabled_color
        ok_color = "#3FB950" if self._theme_mode == "dark" else "#1A7F37"

        if self._copy_btn is not None:
            self._copy_btn.setIcon(
                _make_check_icon(ok_color)
                if self._flash_copy_active
                else _make_copy_icon(active_color)
            )
        if self._copy_session_btn is not None:
            self._copy_session_btn.setIcon(
                _make_check_icon(ok_color)
                if self._flash_session_active
                else _make_copy_session_icon(active_color)
            )
        if self._edit_btn is not None:
            self._edit_btn.setIcon(_make_edit_icon(mut_color))
        if self._regenerate_btn is not None:
            self._regenerate_btn.setIcon(_make_regenerate_icon(mut_color))
        if self._fork_btn is not None:
            self._fork_btn.setIcon(_make_fork_icon(mut_color))

    def flash_copied(self, *, session: bool = False) -> None:
        """Briefly show a green checkmark on the Copy / Copy Session button."""
        if session:
            self._flash_session_active = True
            self._refresh_action_icons()
            QTimer.singleShot(1200, self._clear_session_flash)
        else:
            self._flash_copy_active = True
            self._refresh_action_icons()
            QTimer.singleShot(1200, self._clear_copy_flash)

    def _clear_copy_flash(self) -> None:
        self._flash_copy_active = False
        self._refresh_action_icons()

    def _clear_session_flash(self) -> None:
        self._flash_session_active = False
        self._refresh_action_icons()

    def start_editing(self) -> None:
        if not self._regenerate_enabled or self._edit_container is None or self._edit_input is None:
            return
        self._is_editing = True
        self._browser.setVisible(False)
        self._edit_input.setPlainText(self._raw_text)
        cursor = self._edit_input.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        self._edit_input.setTextCursor(cursor)
        self._edit_container.setVisible(True)
        for btn in self._hover_buttons():
            btn.setVisible(False)
        self._edit_input.setFocus()

    def cancel_editing(self) -> None:
        if not self._is_editing:
            return
        self._is_editing = False
        if self._edit_container is not None:
            self._edit_container.setVisible(False)
        self._browser.setVisible(True)
        self._sync_height()
        if self._hovered:
            for btn in self._hover_buttons():
                btn.setVisible(True)

    def submit_editing(self) -> None:
        if not self._is_editing or self._edit_input is None or not self._regenerate_enabled:
            return
        new_text = self._edit_input.toPlainText().strip()
        if not new_text:
            return
        self._is_editing = False
        if self._edit_container is not None:
            self._edit_container.setVisible(False)
        self._browser.setVisible(True)
        self.edit_submitted.emit(self._item_id, new_text)

    def _on_copy_clicked(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(self._raw_text)
        self.flash_copied(session=False)
        self.copy_requested.emit(self._item_id, self._raw_text)

    def _on_copy_session_clicked(self) -> None:
        if self._item_id:
            self.copy_session_requested.emit(self._item_id)

    def _on_regenerate_clicked(self) -> None:
        text = self._raw_text.strip()
        if text and self._regenerate_enabled:
            self.regenerate_requested.emit(self._item_id, text)

    def _on_fork_clicked(self) -> None:
        if self._item_id and self._regenerate_enabled:
            self.fork_requested.emit(self._item_id)

    def enterEvent(self, event: QEnterEvent) -> None:
        self._hovered = True
        if not self._is_editing:
            for btn in self._hover_buttons():
                btn.setVisible(True)
        super().enterEvent(event)

    def leaveEvent(self, event: QEvent) -> None:
        self._hovered = False
        for btn in self._hover_buttons():
            btn.setVisible(False)
        super().leaveEvent(event)

    @property
    def browser(self) -> QTextBrowser:
        return self._browser

    def set_html_with_file_links(self, html_text: str) -> None:
        """Render trusted escaped message HTML and route local file anchors to the preview."""
        self._browser.setOpenExternalLinks(False)
        self._browser.anchorClicked.connect(self._on_file_anchor_clicked)
        self._browser.setHtml(html_text)
        self._sync_height()

    def _on_file_anchor_clicked(self, url: QUrl) -> None:
        if url.isLocalFile():
            self.file_preview_requested.emit(url.toLocalFile())

    def set_text(self, text: str) -> None:
        self._raw_text = text
        if self._use_markdown:
            self._browser.setMarkdown(text)
        else:
            self._browser.setPlainText(text)
        self._sync_height()

    def append_text(self, chunk: str) -> None:
        if not chunk:
            return
        self._raw_text += chunk
        if self._use_markdown:
            self._browser.setMarkdown(self._raw_text)
        else:
            self._browser.setPlainText(self._raw_text)
        self._sync_height()

    def _sync_height(self) -> None:
        doc_height = int(self._browser.document().size().height())
        self._browser.setFixedHeight(max(24, doc_height + 8))


class ApprovalCardWidget(QFrame):
    """Interactive approval prompt with 4 decision actions and optional redirect hint."""

    decision_made = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("approvalCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setVisible(False)

        self._request_id: str | None = None
        self._request_kind: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        self._title_label = QLabel(tr("chat.approval.title"), self)
        self._title_label.setObjectName("approvalTitle")
        layout.addWidget(self._title_label)

        self._summary_label = QLabel("", self)
        self._summary_label.setObjectName("approvalSummary")
        self._summary_label.setWordWrap(True)
        layout.addWidget(self._summary_label)

        self._details_label = QLabel("", self)
        self._details_label.setObjectName("approvalDetails")
        self._details_label.setWordWrap(True)
        self._details_label.setVisible(False)
        layout.addWidget(self._details_label)

        redirect_row = QHBoxLayout()
        redirect_row.setContentsMargins(0, 0, 0, 0)
        redirect_row.setSpacing(6)

        self._redirect_input = QLineEdit(self)
        self._redirect_input.setObjectName("approvalRedirectInput")
        self._redirect_input.setPlaceholderText(tr("chat.approval.redirect_placeholder"))
        redirect_row.addWidget(self._redirect_input, stretch=1)

        self._redirect_btn = QPushButton(tr("chat.approval.redirect_btn"), self)
        self._redirect_btn.setObjectName("secondaryButton")
        self._redirect_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.REDIRECT.value)
        )
        redirect_row.addWidget(self._redirect_btn)
        layout.addLayout(redirect_row)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 0, 0, 0)
        btn_row.setSpacing(6)

        self._accept_btn = QPushButton(tr("chat.approval.allow_once"), self)
        self._accept_btn.setObjectName("approveButton")
        self._accept_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.ACCEPT.value)
        )

        self._accept_session_btn = QPushButton(tr("chat.approval.allow_session"), self)
        self._accept_session_btn.setObjectName("approveSessionButton")
        self._accept_session_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.ACCEPT_FOR_SESSION.value)
        )

        self._decline_btn = QPushButton(tr("chat.approval.decline"), self)
        self._decline_btn.setObjectName("declineButton")
        self._decline_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.DECLINE.value)
        )

        self._cancel_btn = QPushButton(tr("chat.approval.cancel"), self)
        self._cancel_btn.setProperty("role", "danger")
        self._cancel_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.CANCEL.value)
        )

        btn_row.addWidget(self._accept_btn)
        btn_row.addWidget(self._accept_session_btn)
        btn_row.addWidget(self._decline_btn)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addStretch(1)
        layout.addLayout(btn_row)

    @property
    def current_request_id(self) -> str | None:
        return self._request_id

    @property
    def accept_button(self) -> QPushButton:
        return self._accept_btn

    @property
    def accept_session_button(self) -> QPushButton:
        return self._accept_session_btn

    @property
    def decline_button(self) -> QPushButton:
        return self._decline_btn

    @property
    def cancel_button(self) -> QPushButton:
        return self._cancel_btn

    @property
    def redirect_button(self) -> QPushButton:
        return self._redirect_btn

    @property
    def redirect_input(self) -> QLineEdit:
        return self._redirect_input

    def redirect_hint(self) -> str:
        return self._redirect_input.text().strip()

    def show_request(self, event: ApprovalRequestedEvent) -> None:
        self._request_id = event.request_id
        self._request_kind = event.kind
        self._title_label.setText(tr("chat.approval.title_kind", kind=event.kind))
        self._summary_label.setText(event.summary)
        self._redirect_input.clear()

        if event.details:
            formatted = json.dumps(event.details, indent=2, ensure_ascii=False)
            self._details_label.setText(formatted)
            self._details_label.setVisible(True)
        else:
            self._details_label.clear()
            self._details_label.setVisible(False)

        self.setVisible(True)

    def clear_request(self, request_id: str | None = None) -> None:
        if request_id is not None and self._request_id != request_id:
            return
        self._request_id = None
        self._request_kind = None
        self._title_label.setText(tr("chat.approval.title"))
        self._summary_label.clear()
        self._details_label.clear()
        self._details_label.setVisible(False)
        self._redirect_input.clear()
        self.setVisible(False)

    def retranslate_ui(self) -> None:
        """Refresh localized labels, buttons, and placeholders on language change."""
        if self._request_id is not None and self._request_kind is not None:
            self._title_label.setText(tr("chat.approval.title_kind", kind=self._request_kind))
        else:
            self._title_label.setText(tr("chat.approval.title"))
        self._redirect_input.setPlaceholderText(tr("chat.approval.redirect_placeholder"))
        self._redirect_btn.setText(tr("chat.approval.redirect_btn"))
        self._accept_btn.setText(tr("chat.approval.allow_once"))
        self._accept_session_btn.setText(tr("chat.approval.allow_session"))
        self._decline_btn.setText(tr("chat.approval.decline"))
        self._cancel_btn.setText(tr("chat.approval.cancel"))

    def _emit_decision(self, decision_value: str) -> None:
        if self._request_id is None:
            return
        req_id = self._request_id
        self.decision_made.emit(req_id, decision_value)


class PlanApprovalCardWidget(QFrame):
    """Inline workflow plan review, clarification, and approval gate card above composer."""

    approved = Signal(str)
    revise_requested = Signal(str)
    cancel_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("planApprovalCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setVisible(False)

        self._workflow_id: str | None = None
        self._last_state: WorkflowState | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        self._title_label = QLabel(tr("chat.plan_gate.title"), self)
        self._title_label.setObjectName("planApprovalTitle")
        self._title_label.setWordWrap(True)
        layout.addWidget(self._title_label)

        self._summary_label = QLabel("", self)
        self._summary_label.setObjectName("planApprovalSummary")
        self._summary_label.setWordWrap(True)
        layout.addWidget(self._summary_label)

        self._questions_label = QLabel("", self)
        self._questions_label.setObjectName("planApprovalQuestions")
        self._questions_label.setWordWrap(True)
        self._questions_label.setVisible(False)
        layout.addWidget(self._questions_label)

        self._feedback_input = QLineEdit(self)
        self._feedback_input.setObjectName("planFeedbackInput")
        self._feedback_input.setPlaceholderText(tr("chat.plan_gate.feedback_placeholder"))
        layout.addWidget(self._feedback_input)

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 0, 0, 0)
        btn_row.setSpacing(6)

        self._approve_btn = QPushButton(tr("chat.plan_gate.approve_btn"), self)
        self._approve_btn.setObjectName("approveButton")
        self._approve_btn.clicked.connect(self._on_approve_clicked)
        btn_row.addWidget(self._approve_btn)

        self._revise_btn = QPushButton(tr("chat.plan_gate.revise_btn"), self)
        self._revise_btn.setObjectName("secondaryButton")
        self._revise_btn.clicked.connect(self._on_revise_clicked)
        btn_row.addWidget(self._revise_btn)

        self._cancel_btn = QPushButton(tr("chat.plan_gate.cancel_btn"), self)
        self._cancel_btn.setProperty("role", "danger")
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)
        btn_row.addWidget(self._cancel_btn)

        btn_row.addStretch(1)
        layout.addLayout(btn_row)

    @property
    def title_label(self) -> QLabel:
        return self._title_label

    @property
    def summary_label(self) -> QLabel:
        return self._summary_label

    @property
    def questions_label(self) -> QLabel:
        return self._questions_label

    @property
    def feedback_input(self) -> QLineEdit:
        return self._feedback_input

    @property
    def approve_button(self) -> QPushButton:
        return self._approve_btn

    @property
    def revise_button(self) -> QPushButton:
        return self._revise_btn

    @property
    def cancel_button(self) -> QPushButton:
        return self._cancel_btn

    def set_workflow_state(self, state: WorkflowState | None) -> None:
        """Show card only while workflow awaits user plan approval; hide otherwise."""
        self._last_state = state
        if state is None or state.phase != WorkflowPhase.AWAITING_APPROVAL:
            self._workflow_id = None
            self.setVisible(False)
            return

        if state.workflow_id != self._workflow_id:
            self._feedback_input.clear()
            self._workflow_id = state.workflow_id

        self._apply_workflow_texts(state)
        self.setVisible(True)

    def _apply_workflow_texts(self, state: WorkflowState) -> None:
        summary = tr(
            "chat.plan_gate.summary",
            count=len(state.milestones),
            strategy=state.config.context_strategy.value,
        )
        self._summary_label.setText(summary)

        questions = [q.strip() for q in state.clarification_questions if q.strip()]
        if questions:
            formatted = tr("chat.plan_gate.questions_header") + "\n" + "\n".join(
                f"• {q}" for q in questions
            )
            self._questions_label.setText(formatted)
            self._questions_label.setVisible(True)
        else:
            self._questions_label.clear()
            self._questions_label.setVisible(False)

    def retranslate_ui(self) -> None:
        """Refresh localized plan approval card labels, buttons, and dynamic summary."""
        self._title_label.setText(tr("chat.plan_gate.title"))
        self._feedback_input.setPlaceholderText(tr("chat.plan_gate.feedback_placeholder"))
        self._approve_btn.setText(tr("chat.plan_gate.approve_btn"))
        self._revise_btn.setText(tr("chat.plan_gate.revise_btn"))
        self._cancel_btn.setText(tr("chat.plan_gate.cancel_btn"))
        if (
            self._last_state is not None
            and self._last_state.phase == WorkflowPhase.AWAITING_APPROVAL
        ):
            self._apply_workflow_texts(self._last_state)

    def _on_approve_clicked(self) -> None:
        feedback = self._feedback_input.text().strip()
        self._feedback_input.clear()
        self.approved.emit(feedback)

    def _on_revise_clicked(self) -> None:
        feedback = self._feedback_input.text().strip()
        self._feedback_input.clear()
        self.revise_requested.emit(feedback)

    def _on_cancel_clicked(self) -> None:
        self._feedback_input.clear()
        self.cancel_requested.emit()


def _format_user_item_text(item: UserMessageItem) -> str:
    parts: list[str] = []
    for entry in item.content:
        if entry.type == "text":
            parts.append(entry.text)
        elif entry.type == "localImage":
            parts.append(tr("chat.item.image", path=entry.path))
        elif entry.type == "image":
            parts.append(tr("chat.item.image_url", url=entry.url))
        elif entry.type == "mention":
            parts.append(f"@{entry.target}")
        elif entry.type == "skill":
            parts.append(f"/{entry.name} {entry.arguments}".strip())
        elif entry.type == "externalMessage":
            parts.append(f"[{entry.tool_name}] {entry.content}")
    return "\n".join(p for p in parts if p)


def _format_user_item_html(item: UserMessageItem) -> str:
    """Render user content safely, turning local attachments into recognizable file links."""
    parts: list[str] = []
    for entry in item.content:
        if entry.type == "text":
            parts.append(html_escape(entry.text).replace("\n", "<br>"))
        elif entry.type == "localImage":
            parts.append(file_link_html(entry.path))
        elif entry.type == "image":
            parts.append(html_escape(tr("chat.item.image_url", url=entry.url)))
        elif entry.type == "mention":
            if entry.kind == "file":
                parts.append(file_link_html(entry.target))
            else:
                parts.append(html_escape(f"@{entry.target}"))
        elif entry.type == "skill":
            parts.append(html_escape(f"/{entry.name} {entry.arguments}".strip()))
        elif entry.type == "externalMessage":
            parts.append(html_escape(f"[{entry.tool_name}] {entry.content}"))
    return "<br>".join(part for part in parts if part)


def _format_command_body(item: CommandExecutionItem) -> str:
    chunks: list[str] = [f"$ {item.command}", f"cwd: {item.cwd}"]
    if item.stdout:
        chunks.append(item.stdout)
    if item.stderr:
        chunks.append(f"[stderr]\n{item.stderr}")
    return "\n".join(chunks)


def _extract_model_items(model: ThreadUiModel) -> list[ThreadItem]:
    """Extract ordered ThreadItem objects from ThreadUiModel."""
    return [model.items[item_id] for item_id in model.item_order if item_id in model.items]


def _extract_pending_approval_event(model: ThreadUiModel) -> ApprovalRequestedEvent | None:
    if not model.pending_approvals:
        return None
    first = next(iter(model.pending_approvals.values()))
    return first.event


_AUTO_SCROLL_BOTTOM_THRESHOLD_PX = 24

_REASONING_CODE_KEYS: dict[str, str] = {
    "low": "reasoning.low_code",
    "medium": "reasoning.medium_code",
    "high": "reasoning.high_code",
    "extra_high": "reasoning.extra_high_code",
}


def _translate_reasoning_code(value: str) -> str:
    key = _REASONING_CODE_KEYS.get(value)
    return tr(key) if key is not None else value


def _item_render_signature(item: ThreadItem) -> tuple[object, ...]:
    """Return a lightweight content signature so unchanged renders skip widget teardown."""
    if isinstance(item, UserMessageItem):
        return ("user", item.id, item.status.value, _format_user_item_text(item))
    if isinstance(item, AgentMessageItem):
        return ("agent", item.id, item.status.value, item.phase, len(item.text), item.text[-32:])
    if isinstance(item, ReasoningItem):
        body = item.summary or item.raw or ""
        return ("reasoning", item.id, item.status.value, len(body), body[-32:])
    if isinstance(item, CommandExecutionItem):
        return (
            "cmd",
            item.id,
            item.status.value,
            item.error,
            item.exit_code,
            len(item.stdout),
            len(item.stderr),
        )
    if isinstance(item, FileChangeItem):
        return (
            "file",
            item.id,
            item.status.value,
            item.error,
            tuple(
                (c.path, c.kind, len(c.diff), count_diff_line_stats(c.diff))
                for c in item.changes
            ),
        )
    if isinstance(item, FunctionCallOutputItem):
        return (
            "tool",
            item.id,
            item.status.value,
            item.error,
            item.tool_name,
            len(item.output),
            item.file_path,
            item.start_line,
            item.end_line,
        )
    if isinstance(item, PlanItem):
        return ("plan", item.id, item.status.value, len(item.markdown))
    if isinstance(item, WorkflowUpdateItem):
        return (
            "workflow_update",
            item.id,
            item.status.value,
            item.phase.value,
            item.iteration,
            item.summary,
        )
    return (type(item).__name__, item.id, item.status.value, item.error)


class ChatPanelWidget(QWidget):
    """Center panel: flat Codex-style chat, grouped step dropdowns, YOLO toggle, and composer."""

    prompt_submitted = Signal(str, list)
    command_requested = Signal(str)
    steer_requested = Signal(str)
    workflow_plan_approved = Signal(str)
    workflow_plan_revise_requested = Signal(str)
    workflow_cancel_requested = Signal()
    regenerate_requested = Signal(str, str)  # (user_item_id, text)
    edit_message_requested = Signal(str, str)  # (user_item_id, edited_text)
    fork_from_item_requested = Signal(str)  # (final_agent_item_id)
    copied_feedback = Signal(str)  # transient status message after copy
    parent_thread_clicked = Signal(str)  # (parent_thread_id)
    apply_worktree_requested = Signal(str)  # (worktree_path)
    interrupt_requested = Signal()
    approval_decided = Signal(str, str)
    auto_approve_toggled = Signal(bool)
    file_preview_requested = Signal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("chatPanel")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        self._active_thread_id: str | None = None
        self._active_parent_thread_id: str | None = None
        self._active_parent_title: str | None = None
        self._active_worktree_path: str | None = None
        self._workspace_cwd: str | None = None
        self._attachments: list[str] = []
        self._item_widgets: dict[str, QWidget] = {}
        self._step_groups: list[WorkStepGroupWidget] = []
        self._turn_metrics_labels: dict[str, QLabel] = {}
        self._last_ordered_items: list[ThreadItem] = []
        self._last_folded_item_ids: set[str] = set()
        self._expanded_groups: set[str] = set()
        self._expanded_steps: set[str] = set()
        self._is_running = False
        self._has_history = False
        self._theme_mode: ThemeName = "dark"
        self._auto_scroll_enabled: bool = True
        self._is_rebuilding: bool = False
        self._programmatic_scroll: bool = False
        self._pending_restore_scroll: int | None = None
        self._last_render_sig: tuple[object, ...] | None = None
        self._last_model: ThreadUiModel | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(10, 8, 10, 8)
        root.setSpacing(6)

        # Header
        self._thread_header = QLabel(tr("chat.no_active_chat"), self)
        self._thread_header.setObjectName("panelTitle")
        root.addWidget(self._thread_header)

        # Official Codex ForkedThread banner (clickable to jump to parent session)
        self._fork_banner_btn = QPushButton("", self)
        self._fork_banner_btn.setObjectName("forkBannerButton")
        self._fork_banner_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._fork_banner_btn.setVisible(False)
        self._fork_banner_btn.clicked.connect(self._on_fork_banner_clicked)
        root.addWidget(self._fork_banner_btn)

        # Isolated Git Worktree bar (with quick Apply-to-Main button)
        self._worktree_bar = QFrame(self)
        self._worktree_bar.setObjectName("worktreeBanner")
        self._worktree_bar.setFrameShape(QFrame.Shape.NoFrame)
        wt_row = QHBoxLayout(self._worktree_bar)
        wt_row.setContentsMargins(6, 2, 6, 2)
        wt_row.setSpacing(8)
        self._worktree_label = QLabel("", self._worktree_bar)
        self._worktree_label.setObjectName("worktreeBannerLabel")
        wt_row.addWidget(self._worktree_label, stretch=1)
        self._apply_worktree_btn = QPushButton(
            tr("chat.worktree_banner.apply_btn"),
            self._worktree_bar,
        )
        self._apply_worktree_btn.setObjectName("projectActionButton")
        self._apply_worktree_btn.setToolTip(tr("chat.worktree_banner.apply_tooltip"))
        self._apply_worktree_btn.clicked.connect(self._on_apply_worktree_clicked)
        wt_row.addWidget(self._apply_worktree_btn)
        self._worktree_bar.setVisible(False)
        root.addWidget(self._worktree_bar)

        # Scrollable conversation area
        self._scroll_area = QScrollArea(self)
        self._scroll_area.setObjectName("chatScrollArea")
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setFrameShape(QFrame.Shape.NoFrame)

        self._messages_container = QWidget(self._scroll_area)
        self._messages_container.setObjectName("chatMessagesContainer")
        self._messages_container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self._messages_layout = QVBoxLayout(self._messages_container)
        self._messages_layout.setContentsMargins(4, 4, 4, 4)
        self._messages_layout.setSpacing(6)
        self._messages_layout.addStretch(1)

        self._scroll_area.setWidget(self._messages_container)
        scrollbar = self._scroll_area.verticalScrollBar()
        scrollbar.valueChanged.connect(self._on_scroll_value_changed)
        scrollbar.rangeChanged.connect(self._on_scroll_range_changed)
        root.addWidget(self._scroll_area, stretch=1)

        # Dedicated approval card
        self._approval_card = ApprovalCardWidget(self)
        self._approval_card.decision_made.connect(self._on_approval_decision)
        root.addWidget(self._approval_card)

        # Inline workflow plan approval & clarification card
        self._plan_approval_card = PlanApprovalCardWidget(self)
        self._plan_approval_card.approved.connect(self.workflow_plan_approved.emit)
        self._plan_approval_card.revise_requested.connect(
            self.workflow_plan_revise_requested.emit
        )
        self._plan_approval_card.cancel_requested.connect(self.workflow_cancel_requested.emit)
        root.addWidget(self._plan_approval_card)

        # Composer container
        composer_frame = QFrame(self)
        composer_frame.setObjectName("composer")
        composer_frame.setFrameShape(QFrame.Shape.StyledPanel)
        composer_layout = QVBoxLayout(composer_frame)
        composer_layout.setContentsMargins(8, 8, 8, 8)
        composer_layout.setSpacing(6)

        self._attachments_bar = QLabel("", composer_frame)
        self._attachments_bar.setObjectName("attachmentsBar")
        self._attachments_bar.setWordWrap(True)
        self._attachments_bar.setTextFormat(Qt.TextFormat.RichText)
        self._attachments_bar.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        self._attachments_bar.setOpenExternalLinks(False)
        self._attachments_bar.linkActivated.connect(self._on_attachment_link_activated)
        self._attachments_bar.setVisible(False)
        composer_layout.addWidget(self._attachments_bar)

        self._prompt_edit = _PromptTextEdit(composer_frame)
        self._prompt_edit.setObjectName("promptInput")
        self._prompt_edit.setPlaceholderText(tr("chat.composer.placeholder"))
        self._prompt_edit.setFixedHeight(88)
        self._slash_command_model = QStringListModel(list(_SLASH_COMMANDS), self)
        self._slash_completer = QCompleter(self._slash_command_model, self)
        self._slash_completer.setWidget(self._prompt_edit)
        self._slash_completer.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self._slash_completer.setFilterMode(Qt.MatchFlag.MatchStartsWith)
        self._slash_completer.setCaseSensitivity(Qt.CaseSensitivity.CaseSensitive)
        self._slash_completer.activated.connect(self._execute_slash_command)
        self._prompt_edit.textChanged.connect(self._update_slash_completion)
        self._prompt_edit.files_dropped.connect(self._add_attachments)
        self._prompt_edit.submit_requested.connect(self._on_send_clicked)
        composer_layout.addWidget(self._prompt_edit)

        controls_row = QHBoxLayout()
        controls_row.setContentsMargins(0, 0, 0, 0)
        controls_row.setSpacing(6)
        self._composer_frame = composer_frame
        self._composer_controls_row = controls_row

        self._attach_btn = QPushButton("", composer_frame)
        self._attach_btn.setObjectName("iconButton")
        self._attach_btn.setFixedSize(36, 36)
        self._attach_btn.setIconSize(QSize(20, 20))
        self._attach_btn.setToolTip(tr("chat.composer.attach_tooltip"))
        self._attach_btn.clicked.connect(self._on_attach_clicked)
        controls_row.addWidget(self._attach_btn)

        self._yolo_btn = QPushButton(tr("chat.composer.yolo_off"), composer_frame)
        self._yolo_btn.setObjectName("yoloToggle")
        self._yolo_btn.setCheckable(True)
        self._yolo_btn.setChecked(False)
        self._yolo_btn.setToolTip(tr("chat.composer.yolo_tooltip"))
        self._yolo_btn.toggled.connect(self._on_yolo_toggled)
        controls_row.addWidget(self._yolo_btn)

        self._model_controls_layout = QHBoxLayout()
        self._model_controls_layout.setContentsMargins(2, 0, 2, 0)
        self._model_controls_layout.setSpacing(6)
        controls_row.addLayout(self._model_controls_layout)

        self._clear_attachments_btn = QPushButton(
            tr("chat.composer.clear_attachments"),
            composer_frame,
        )
        self._clear_attachments_btn.setObjectName("secondaryButton")
        self._clear_attachments_btn.setVisible(False)
        self._clear_attachments_btn.clicked.connect(self._clear_attachments)
        controls_row.addWidget(self._clear_attachments_btn)

        controls_row.addStretch(1)

        # Compact inline spinner + elapsed timer directly to the left of Steer/Stop
        self._activity_banner = ActivityIndicatorWidget(composer_frame)
        controls_row.addWidget(self._activity_banner)

        self._steer_btn = QPushButton(tr("chat.composer.steer_btn"), composer_frame)
        self._steer_btn.setObjectName("secondaryButton")
        self._steer_btn.setToolTip(tr("chat.composer.steer_tooltip"))
        self._steer_btn.setVisible(False)
        self._steer_btn.clicked.connect(self._on_steer_clicked)
        controls_row.addWidget(self._steer_btn)

        self._stop_btn = QPushButton("", composer_frame)
        self._stop_btn.setObjectName("interruptButton")
        self._stop_btn.setFixedSize(34, 34)
        self._stop_btn.setIconSize(QSize(16, 16))
        self._stop_btn.setToolTip(tr("chat.composer.stop_tooltip"))
        self._stop_btn.setEnabled(False)
        self._stop_btn.clicked.connect(self.interrupt_requested.emit)
        controls_row.addWidget(self._stop_btn)

        self._send_btn = QPushButton("", composer_frame)
        self._send_btn.setObjectName("sendButton")
        self._send_btn.setFixedSize(34, 34)
        self._send_btn.setIconSize(QSize(18, 18))
        self._send_btn.setToolTip(tr("chat.composer.send_tooltip"))
        self._send_btn.clicked.connect(self._on_send_clicked)
        controls_row.addWidget(self._send_btn)

        self._refresh_action_icons()

        composer_layout.addLayout(controls_row)
        root.addWidget(composer_frame)

    @property
    def prompt_edit(self) -> QPlainTextEdit:
        return self._prompt_edit

    @property
    def approval_card(self) -> ApprovalCardWidget:
        return self._approval_card

    @property
    def plan_approval_card(self) -> PlanApprovalCardWidget:
        return self._plan_approval_card

    @property
    def attach_button(self) -> QPushButton:
        return self._attach_btn

    @property
    def yolo_button(self) -> QPushButton:
        return self._yolo_btn

    @property
    def activity_banner(self) -> ActivityIndicatorWidget:
        return self._activity_banner

    @property
    def steer_button(self) -> QPushButton:
        return self._steer_btn

    @property
    def send_button(self) -> QPushButton:
        return self._send_btn

    @property
    def stop_button(self) -> QPushButton:
        return self._stop_btn

    @property
    def item_widgets(self) -> dict[str, QWidget]:
        return self._item_widgets

    @property
    def step_groups(self) -> list[WorkStepGroupWidget]:
        return self._step_groups

    @property
    def turn_metrics_labels(self) -> dict[str, QLabel]:
        return self._turn_metrics_labels

    @property
    def scroll_area(self) -> QScrollArea:
        return self._scroll_area

    @property
    def auto_scroll_enabled(self) -> bool:
        return self._auto_scroll_enabled

    @property
    def fork_banner_button(self) -> QPushButton:
        return self._fork_banner_btn

    @property
    def worktree_banner(self) -> QFrame:
        return self._worktree_bar

    @property
    def apply_worktree_button(self) -> QPushButton:
        return self._apply_worktree_btn

    def set_workspace_cwd(self, cwd: str | None) -> None:
        self._workspace_cwd = cwd

    def attach_model_controls(self, *widgets: QWidget) -> None:
        """Mount chat-scoped provider/model picker widgets inside the chat composer bar."""
        for widget in widgets:
            widget.setParent(self._composer_frame)
            self._model_controls_layout.addWidget(widget)

    def set_auto_approve(self, enabled: bool) -> None:
        """Programmatically sync the YOLO auto-approve button state without re-emitting."""
        self._yolo_btn.blockSignals(True)
        try:
            self._yolo_btn.setChecked(enabled)
            self._yolo_btn.setText(
                tr("chat.composer.yolo_on") if enabled else tr("chat.composer.yolo_off")
            )
        finally:
            self._yolo_btn.blockSignals(False)

    def retranslate_ui(self) -> None:
        """Refresh all static labels, tooltips, placeholders, banners, and rendered items."""
        self._prompt_edit.setPlaceholderText(tr("chat.composer.placeholder"))
        self._attach_btn.setToolTip(tr("chat.composer.attach_tooltip"))
        self._yolo_btn.setText(
            tr("chat.composer.yolo_on")
            if self._yolo_btn.isChecked()
            else tr("chat.composer.yolo_off")
        )
        self._yolo_btn.setToolTip(tr("chat.composer.yolo_tooltip"))
        self._clear_attachments_btn.setText(tr("chat.composer.clear_attachments"))
        self._refresh_attachments_bar()
        self._steer_btn.setText(tr("chat.composer.steer_btn"))
        self._steer_btn.setToolTip(tr("chat.composer.steer_tooltip"))
        self._stop_btn.setToolTip(tr("chat.composer.stop_tooltip"))
        self._send_btn.setToolTip(
            tr("chat.composer.send_continue_tooltip")
            if self._has_history
            else tr("chat.composer.send_tooltip")
        )

        self._apply_worktree_btn.setText(tr("chat.worktree_banner.apply_btn"))
        self._apply_worktree_btn.setToolTip(tr("chat.worktree_banner.apply_tooltip"))
        if self._active_worktree_path:
            wt_name = Path(self._active_worktree_path).name or self._active_worktree_path
            self._worktree_label.setText(tr("chat.worktree_banner.label", name=wt_name))

        if self._active_parent_thread_id:
            if self._active_parent_title and self._active_parent_title.strip():
                self._fork_banner_btn.setText(
                    tr(
                        "chat.fork_banner.with_title",
                        title=self._active_parent_title.strip(),
                        parent_id=self._active_parent_thread_id,
                    )
                )
            else:
                self._fork_banner_btn.setText(
                    tr("chat.fork_banner.id_only", parent_id=self._active_parent_thread_id)
                )
            self._fork_banner_btn.setToolTip(tr("chat.fork_banner.tooltip"))

        if self._last_model is None and self._active_thread_id is None:
            self._thread_header.setText(tr("chat.no_active_chat"))

        self._activity_banner.retranslate_ui()
        self._approval_card.retranslate_ui()
        self._plan_approval_card.retranslate_ui()

        self._last_render_sig = None
        if self._last_model is not None:
            self.render_thread(self._last_model, parent_title=self._active_parent_title)
        else:
            for widget in self._item_widgets.values():
                if isinstance(widget, MessageCardWidget):
                    widget.retranslate_ui()

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme_mode = theme
        self._refresh_action_icons()
        for widget in self._item_widgets.values():
            if isinstance(widget, MessageCardWidget):
                widget.set_theme_mode(theme)

    def _refresh_action_icons(self) -> None:
        attach_color = "#E6EDF3" if self._theme_mode == "dark" else "#1F2328"
        muted_color = "#6E7681" if self._theme_mode == "dark" else "#8C959F"
        self._attach_btn.setIcon(_make_paperclip_icon(attach_color))
        self._send_btn.setIcon(
            _make_send_icon("#FFFFFF" if self._send_btn.isEnabled() else muted_color)
        )
        self._stop_btn.setIcon(
            _make_stop_icon("#FFFFFF" if self._stop_btn.isEnabled() else muted_color)
        )

    def set_running(self, running: bool) -> None:
        """Mutually exclusive controls: Stop enabled only while running; Send only while idle."""
        self._is_running = running
        self._steer_btn.setVisible(running)
        self._stop_btn.setEnabled(running)
        self._send_btn.setEnabled(not running)
        self._refresh_action_icons()
        for widget in self._item_widgets.values():
            if isinstance(widget, MessageCardWidget):
                widget.set_regenerate_enabled(not running)

    def set_activity(self, state: ThreadRunState, message: str = "") -> None:
        """Update the live animated activity banner directly."""
        self._activity_banner.set_activity(state, message)

    def clear_conversation(self) -> None:
        """Remove all rendered widgets from the conversation log."""
        self._item_widgets.clear()
        self._step_groups.clear()
        self._turn_metrics_labels.clear()
        self._last_render_sig = None
        if not self._is_rebuilding:
            self._has_history = False
            self._last_model = None
            self._active_parent_title = None
            self._send_btn.setToolTip(tr("chat.composer.send_tooltip"))
            self._plan_approval_card.set_workflow_state(None)
        while self._messages_layout.count() > 1:
            child = self._messages_layout.takeAt(0)
            if child is not None:
                widget = child.widget()
                if widget is not None:
                    widget.deleteLater()

    def render_thread(
        self,
        model: ThreadUiModel,
        *,
        parent_title: str | None = None,
    ) -> None:
        """Render conversation without fighting user scroll or flashing intermediate frames."""
        thread_id = model.thread.id
        switching_thread = thread_id != self._active_thread_id
        self._last_model = model
        self._active_parent_title = parent_title
        title = model.thread.title or tr("sidebar.new_chat_default_title")
        if model.thread.cwd:
            self._workspace_cwd = model.thread.cwd

        self._active_thread_id = thread_id
        effort_suffix = (
            f" · {_translate_reasoning_code(model.thread.reasoning_effort.value)}"
            if model.thread.reasoning_effort is not None
            else ""
        )
        header_meta = f"{model.thread.provider} / {model.thread.model}{effort_suffix}"
        self._thread_header.setText(f"{title}  •  {header_meta}")

        # Update Fork lineage banner & isolated Git Worktree bar
        self._active_parent_thread_id = model.thread.parent_thread_id
        if self._active_parent_thread_id:
            if parent_title and parent_title.strip():
                self._fork_banner_btn.setText(
                    tr(
                        "chat.fork_banner.with_title",
                        title=parent_title.strip(),
                        parent_id=self._active_parent_thread_id,
                    )
                )
            else:
                self._fork_banner_btn.setText(
                    tr("chat.fork_banner.id_only", parent_id=self._active_parent_thread_id)
                )
            self._fork_banner_btn.setToolTip(tr("chat.fork_banner.tooltip"))
            self._fork_banner_btn.setVisible(True)
        else:
            self._fork_banner_btn.setVisible(False)

        self._active_worktree_path = model.thread.worktree_path
        if self._active_worktree_path:
            wt_name = Path(self._active_worktree_path).name or self._active_worktree_path
            self._worktree_label.setText(tr("chat.worktree_banner.label", name=wt_name))
            self._worktree_label.setToolTip(self._active_worktree_path)
            self._worktree_bar.setVisible(True)
        else:
            self._worktree_bar.setVisible(False)
        is_active = model.run_state in {"running", "needs_approval"}
        self.set_running(is_active)

        if model.run_state == "error":
            self._activity_banner.set_activity(
                "error",
                tr("common.error_detail", error=model.last_error)
                if model.last_error
                else tr("chat.activity.turn_failed"),
            )
        else:
            self._activity_banner.set_activity(
                model.run_state,
                model.activity_text,
                started_at=model.turn_started_at,
                last_activity_at=model.last_activity_at,
            )

        pending_event = _extract_pending_approval_event(model)
        if pending_event is not None:
            self.show_approval(pending_event)
        else:
            self._approval_card.clear_request()

        self._plan_approval_card.set_workflow_state(model.workflow_state)

        ordered_items = _extract_model_items(model)
        self._has_history = bool(ordered_items)
        self._send_btn.setToolTip(
            tr("chat.composer.send_continue_tooltip")
            if self._has_history
            else tr("chat.composer.send_tooltip")
        )
        metrics_sig = tuple(
            (
                tid,
                st.duration_seconds,
                st.tokens_per_second,
                st.interrupted,
            )
            for tid, st in sorted(model.completed_turn_metrics.items())
        )
        task_sig = (
            tuple(sorted(model.turn_task_ids.items())),
            tuple(sorted(model.continuation_turn_ids)),
            tuple(sorted(model.failed_turn_ids)),
        )
        render_sig: tuple[object, ...] = (
            get_language(),
            thread_id,
            is_active,
            model.last_error,
            metrics_sig,
            task_sig,
            tuple(_item_render_signature(it) for it in ordered_items),
        )
        if not switching_thread and render_sig == self._last_render_sig:
            return

        scrollbar = self._scroll_area.verticalScrollBar()
        if switching_thread:
            self._auto_scroll_enabled = True
            self._pending_restore_scroll = None
            saved_scroll_value = 0
        else:
            saved_scroll_value = scrollbar.value()

        # Precompute official Codex task-span folding (`turn_details.rs` + multi-turn tasks):
        # Partition turns into logical Task Spans (original task prompt -> final answer across
        # failed retries, interrupted runs, empty resumes, and short continuations). Once a task
        # finishes cleanly with a final answer, collapse ALL intermediate items across all turns
        # of that task into ONE summary dropdown between the original user prompt and the final
        # answer, with a single aggregated elapsed-time + avg tok/s footer underneath.
        task_spans = _group_turns_into_task_spans(ordered_items, model)

        folded_item_ids: set[str] = set()
        folded_prefix_by_item: dict[str, str] = {}
        footer_after_item: dict[str, TurnCompletionStats] = {}

        for span in task_spans:
            if not span.items or not span.turn_ids:
                continue
            first_user_id: str | None = None
            final_answer_id: str | None = None
            fallback_agent_id: str | None = None
            for it in span.items:
                if first_user_id is None and isinstance(it, UserMessageItem):
                    first_user_id = it.id
                if isinstance(it, PlanItem):
                    final_answer_id = it.id
                elif isinstance(it, AgentMessageItem):
                    fallback_agent_id = it.id
                    if it.phase == "final_answer":
                        final_answer_id = it.id

            non_compact_tids = [t for t in span.turn_ids if not t.startswith("compact_")]
            last_tid = non_compact_tids[-1] if non_compact_tids else span.turn_ids[-1]
            last_stats = model.completed_turn_metrics.get(last_tid)
            span_completed = (
                last_stats is not None
                and not last_stats.interrupted
                and last_tid not in model.failed_turn_ids
            )
            anchor_answer_id = final_answer_id or (fallback_agent_id if span_completed else None)

            if span_completed and anchor_answer_id is not None:
                agg_stats = _aggregate_task_stats(
                    last_tid,
                    span.turn_ids,
                    model.completed_turn_metrics,
                )
                worked_label = (
                    tr(
                        "chat.work.worked_for",
                        duration=_format_elapsed_duration(agg_stats.duration_seconds),
                    )
                    if agg_stats.duration_seconds is not None
                    else None
                )
                for it in span.items:
                    if it.id in {first_user_id, anchor_answer_id}:
                        continue
                    folded_item_ids.add(it.id)
                    if worked_label:
                        folded_prefix_by_item[it.id] = worked_label

                if _format_turn_metrics_footer(agg_stats):
                    footer_after_item[anchor_answer_id] = agg_stats
            elif last_stats is not None and _format_turn_metrics_footer(last_stats):
                footer_after_item[span.items[-1].id] = last_stats

        self._is_rebuilding = True
        self._messages_container.setUpdatesEnabled(False)
        try:
            self.clear_conversation()

            # Group consecutive work-step items into collapsible phase dropdowns
            pending_steps: list[ThreadItem] = []
            pending_prefix: str | None = None
            pending_is_folded = False

            def _flush_steps(*, group_is_active: bool) -> None:
                nonlocal pending_prefix, pending_is_folded
                if not pending_steps:
                    pending_prefix = None
                    pending_is_folded = False
                    return
                group_id = f"{thread_id}:step:{pending_steps[0].id}"
                group_widget = WorkStepGroupWidget(
                    group_id,
                    list(pending_steps),
                    active=group_is_active,
                    expanded=group_id in self._expanded_groups,
                    expanded_steps=self._expanded_steps,
                    summary_prefix=pending_prefix,
                    task_completed=pending_is_folded,
                    parent=self._messages_container,
                )
                group_widget.expanded_changed.connect(self._on_group_expanded_changed)
                group_widget.step_expanded_changed.connect(self._on_step_expanded_changed)
                group_widget.file_preview_requested.connect(self.file_preview_requested.emit)
                insert_index = max(0, self._messages_layout.count() - 1)
                self._messages_layout.insertWidget(insert_index, group_widget)
                self._step_groups.append(group_widget)
                for step_item in pending_steps:
                    self._item_widgets[step_item.id] = group_widget
                pending_steps.clear()
                pending_prefix = None
                pending_is_folded = False

            def _insert_metrics_footer(target_item_id: str, stats: TurnCompletionStats) -> None:
                text = _format_turn_metrics_footer(stats)
                if not text:
                    return
                target_widget = self._item_widgets.get(target_item_id)
                if (
                    isinstance(target_widget, MessageCardWidget)
                    and target_widget.metrics_label is not None
                ):
                    target_widget.set_metrics_text(text)
                    self._turn_metrics_labels[stats.turn_id] = target_widget.metrics_label
                    return
                lbl = QLabel(text, self._messages_container)
                lbl.setObjectName("turnMetricsFooter")
                insert_index = max(0, self._messages_layout.count() - 1)
                self._messages_layout.insertWidget(insert_index, lbl)
                self._turn_metrics_labels[stats.turn_id] = lbl

            self._last_ordered_items = list(ordered_items)
            self._last_folded_item_ids = set(folded_item_ids)

            for item in ordered_items:
                is_folded = item.id in folded_item_ids
                if is_folded or _is_work_step_item(item):
                    if is_folded:
                        pending_is_folded = True
                        if pending_prefix is None:
                            pending_prefix = folded_prefix_by_item.get(item.id)
                    pending_steps.append(item)
                else:
                    _flush_steps(group_is_active=False)
                    widget = self._build_message_widget(item)
                    self._insert_item_widget(item.id, widget)

                if item.id in footer_after_item:
                    _flush_steps(group_is_active=False)
                    _insert_metrics_footer(item.id, footer_after_item[item.id])

            _flush_steps(group_is_active=is_active)

            if model.last_error:
                err_widget = MessageCardWidget(
                    tr("chat.role.error"),
                    model.last_error,
                    use_markdown=False,
                    card_kind="error",
                    parent=self._messages_container,
                )
                self._insert_item_widget("__last_error__", err_widget)

            self._last_render_sig = render_sig
        finally:
            self._messages_container.setUpdatesEnabled(True)
            self._is_rebuilding = False

        if self._auto_scroll_enabled:
            self._pending_restore_scroll = None
            self._scroll_to_bottom()
            QTimer.singleShot(0, self._scroll_to_bottom_if_sticky)
        else:
            self._pending_restore_scroll = saved_scroll_value
            self._set_scroll_value(min(saved_scroll_value, scrollbar.maximum()))
            QTimer.singleShot(0, self._apply_pending_scroll_restore)

    def apply_delta_batch(
        self,
        deltas: dict[tuple[str, str, str], str],
        active_thread_id: str | None,
    ) -> None:
        """Apply coalesced streaming deltas incrementally without hijacking user scroll."""
        if not deltas or active_thread_id is None:
            return

        updated = False
        for (thread_id, item_id, field), chunk in deltas.items():
            if thread_id != active_thread_id or not chunk:
                continue
            updated = True
            widget = self._item_widgets.get(item_id)
            if widget is None:
                widget = self._create_streaming_widget(item_id, field)
                self._insert_item_widget(item_id, widget)

            if isinstance(widget, MessageCardWidget):
                widget.append_text(chunk)
            elif isinstance(widget, WorkStepGroupWidget):
                widget.append_item_delta(item_id, field, chunk)
            elif isinstance(widget, CollapsibleItemWidget):
                if field == "stderr":
                    widget.append_body(f"[stderr] {chunk}")
                else:
                    widget.append_body(chunk)

        if updated:
            self._activity_banner.note_activity()
            if self._auto_scroll_enabled:
                self._scroll_to_bottom()

    def show_approval(self, event: ApprovalRequestedEvent) -> None:
        self._approval_card.show_request(event)

    def clear_approval(self, request_id: str) -> None:
        self._approval_card.clear_request(request_id)

    def insert_inline_comment(self, file_path: str, line_range: str, selected_text: str) -> None:
        snippet = tr(
            "chat.inline_comment",
            file_path=file_path,
            line_range=line_range,
            selected_text=selected_text,
        )
        existing = self._prompt_edit.toPlainText()
        if existing and not existing.endswith("\n"):
            snippet = "\n" + snippet
        cursor = self._prompt_edit.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        cursor.insertText(snippet)
        self._prompt_edit.setTextCursor(cursor)
        self._prompt_edit.setFocus()

    def _insert_item_widget(self, item_id: str, widget: QWidget) -> None:
        insert_index = max(0, self._messages_layout.count() - 1)
        self._messages_layout.insertWidget(insert_index, widget)
        self._item_widgets[item_id] = widget

    def _create_streaming_widget(self, item_id: str, field: str) -> QWidget:
        if field in {"summary", "stdout", "stderr"}:
            return CollapsibleItemWidget(
                tr("chat.step.reasoning_plain")
                if field == "summary"
                else tr("chat.step.command_output"),
                "",
                monospace=(field != "summary"),
                expanded=False,
                parent=self._messages_container,
            )
        if field == "markdown":
            return MessageCardWidget(
                tr("chat.role.plan"),
                "",
                item_id=item_id,
                use_markdown=True,
                card_kind="plan",
                parent=self._messages_container,
            )
        return MessageCardWidget(
            tr("chat.role.codex"),
            "",
            item_id=item_id,
            use_markdown=True,
            card_kind="agent",
            parent=self._messages_container,
        )

    def build_session_transcript_up_to(self, target_item_id: str) -> str:
        """Build a clean User/Assistant transcript from session start up to ``target_item_id``.

        Includes all task user prompts and final agent answers (or plans) up to and including
        ``target_item_id`` while excluding tool calls, reasoning, commentary, continuations,
        and anything occurring after ``target_item_id``.
        """
        user_role = tr("chat.role.transcript_user")
        assistant_role = tr("chat.role.transcript_assistant")
        sections: list[tuple[bool, str, str]] = []
        found = False
        for item in self._last_ordered_items:
            is_target = item.id == target_item_id
            if not is_target and item.id in self._last_folded_item_ids:
                continue
            if isinstance(item, UserMessageItem):
                text = _format_user_item_text(item).strip()
                if text:
                    sections.append((True, user_role, text))
            elif isinstance(item, PlanItem):
                text = item.markdown.strip()
                if text:
                    sections.append((False, assistant_role, text))
            elif isinstance(item, AgentMessageItem) and (
                item.phase != "commentary" or is_target
            ):
                text = item.text.strip()
                if text:
                    sections.append((False, assistant_role, text))
            if is_target:
                found = True
                break

        if not found:
            widget = self._item_widgets.get(target_item_id)
            if isinstance(widget, MessageCardWidget) and widget.raw_text.strip():
                sections.append((False, assistant_role, widget.raw_text.strip()))

        if not sections:
            return ""

        blocks: list[str] = []
        for idx, (is_user, role, text) in enumerate(sections):
            if idx > 0 and is_user:
                blocks.append("---")
            blocks.append(f"{role}:\n{text}")
        return "\n\n".join(blocks)

    def _build_message_widget(self, item: ThreadItem) -> QWidget:
        if isinstance(item, UserMessageItem):
            card = MessageCardWidget(
                tr("chat.role.you"),
                _format_user_item_text(item),
                item_id=item.id,
                use_markdown=False,
                card_kind="user",
                show_regenerate_on_hover=True,
                theme_mode=self._theme_mode,
                parent=self._messages_container,
            )
            card.set_regenerate_enabled(not self._is_running)
            card.copy_requested.connect(self._on_message_copied)
            card.edit_submitted.connect(self._on_edit_message_submitted)
            card.regenerate_requested.connect(self._on_regenerate_requested)
            card.set_html_with_file_links(_format_user_item_html(item))
            card.file_preview_requested.connect(self._on_attachment_preview_requested)
            return card
        if isinstance(item, AgentMessageItem):
            is_commentary = item.phase == "commentary"
            kind = "commentary" if is_commentary else "agent"
            card = MessageCardWidget(
                tr("chat.role.codex"),
                item.text,
                item_id=item.id,
                use_markdown=True,
                card_kind=kind,
                show_agent_actions_on_hover=not is_commentary,
                theme_mode=self._theme_mode,
                parent=self._messages_container,
            )
            if not is_commentary:
                card.set_regenerate_enabled(not self._is_running)
                card.copy_requested.connect(self._on_message_copied)
                card.copy_session_requested.connect(self._on_copy_session_requested)
                card.fork_requested.connect(self._on_fork_from_item_requested)
            return card
        if isinstance(item, PlanItem):
            card = MessageCardWidget(
                tr("chat.role.plan"),
                item.markdown,
                item_id=item.id,
                use_markdown=True,
                card_kind="plan",
                show_agent_actions_on_hover=True,
                theme_mode=self._theme_mode,
                parent=self._messages_container,
            )
            card.set_regenerate_enabled(not self._is_running)
            card.copy_requested.connect(self._on_message_copied)
            card.copy_session_requested.connect(self._on_copy_session_requested)
            card.fork_requested.connect(self._on_fork_from_item_requested)
            return card
        return MessageCardWidget(
            tr("chat.role.event"),
            str(item),
            item_id=item.id,
            use_markdown=False,
            card_kind="agent",
            parent=self._messages_container,
        )

    def _on_group_expanded_changed(self, group_id: str, expanded: bool) -> None:
        self._pending_restore_scroll = None
        if expanded:
            self._expanded_groups.add(group_id)
        else:
            self._expanded_groups.discard(group_id)

    def _on_step_expanded_changed(self, item_id: str, expanded: bool) -> None:
        self._pending_restore_scroll = None
        if expanded:
            self._expanded_steps.add(item_id)
        else:
            self._expanded_steps.discard(item_id)

    def _on_yolo_toggled(self, checked: bool) -> None:
        self._yolo_btn.setText(
            tr("chat.composer.yolo_on") if checked else tr("chat.composer.yolo_off")
        )
        self.auto_approve_toggled.emit(checked)

    def _set_scroll_value(self, value: int) -> None:
        scrollbar = self._scroll_area.verticalScrollBar()
        self._programmatic_scroll = True
        try:
            scrollbar.setValue(value)
        finally:
            self._programmatic_scroll = False

    def _on_scroll_value_changed(self, value: int) -> None:
        if self._is_rebuilding or self._programmatic_scroll:
            return
        scrollbar = self._scroll_area.verticalScrollBar()
        distance_from_bottom = scrollbar.maximum() - value
        self._auto_scroll_enabled = distance_from_bottom <= _AUTO_SCROLL_BOTTOM_THRESHOLD_PX
        self._pending_restore_scroll = None

    def _on_scroll_range_changed(self, _minimum: int, maximum: int) -> None:
        if self._is_rebuilding:
            return
        if self._auto_scroll_enabled:
            self._set_scroll_value(maximum)
        elif self._pending_restore_scroll is not None:
            self._set_scroll_value(min(self._pending_restore_scroll, maximum))

    def _scroll_to_bottom(self) -> None:
        scrollbar = self._scroll_area.verticalScrollBar()
        self._set_scroll_value(scrollbar.maximum())

    def _scroll_to_bottom_if_sticky(self) -> None:
        if self._auto_scroll_enabled and not self._is_rebuilding:
            self._scroll_to_bottom()

    def _apply_pending_scroll_restore(self) -> None:
        if self._pending_restore_scroll is None or self._is_rebuilding:
            return
        scrollbar = self._scroll_area.verticalScrollBar()
        self._set_scroll_value(min(self._pending_restore_scroll, scrollbar.maximum()))
        QTimer.singleShot(60, self._clear_pending_scroll_restore)

    def _clear_pending_scroll_restore(self) -> None:
        self._pending_restore_scroll = None

    def _on_attach_clicked(self) -> None:
        start_dir = self._workspace_cwd or str(Path.cwd())
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("chat.composer.attach_dialog_title"),
            start_dir,
            tr("chat.composer.attach_dialog_filter"),
        )
        if file_path:
            self._add_attachments([file_path])

    def _add_attachments(self, paths: list[str]) -> None:
        for raw_path in paths:
            path = str(Path(raw_path))
            if path and path not in self._attachments and Path(path).is_file():
                self._attachments.append(path)
        self._refresh_attachments_bar()

    def _clear_attachments(self) -> None:
        self._attachments.clear()
        self._refresh_attachments_bar()

    def _on_attachment_link_activated(self, link: str) -> None:
        self._on_attachment_preview_requested(local_path_from_link(link))

    def _on_attachment_preview_requested(self, path: str) -> None:
        if path:
            self.file_preview_requested.emit(FilePreviewRequest(path=path))

    def _refresh_attachments_bar(self) -> None:
        if not self._attachments:
            self._attachments_bar.clear()
            self._attachments_bar.setVisible(False)
            self._clear_attachments_btn.setVisible(False)
            return
        links = ", ".join(file_link_html(path) for path in self._attachments)
        self._attachments_bar.setText(
            tr("chat.composer.attachments_label", count=len(self._attachments), names=links)
        )
        self._attachments_bar.setVisible(True)
        self._clear_attachments_btn.setVisible(True)

    def _on_steer_clicked(self) -> None:
        if not self._is_running:
            return
        text = self._prompt_edit.toPlainText().strip()
        if not text:
            return
        self._prompt_edit.clear()
        self.steer_requested.emit(text)

    @staticmethod
    def _matching_slash_commands(text: str) -> list[str]:
        prefix = text.strip()
        if not prefix.startswith("/") or any(char.isspace() for char in prefix):
            return []
        return [command for command in _SLASH_COMMANDS if command.startswith(prefix)]

    def _update_slash_completion(self) -> None:
        prefix = self._prompt_edit.toPlainText().strip()
        if not self._matching_slash_commands(prefix):
            popup = self._slash_completer.popup()
            if popup is not None:
                popup.hide()
            return
        self._slash_completer.setCompletionPrefix(prefix)
        self._slash_completer.setCurrentRow(0)
        popup_rect = self._prompt_edit.cursorRect()
        popup_rect.setWidth(max(240, popup_rect.width()))
        self._slash_completer.complete(popup_rect)

    def _execute_slash_command(self, command: str) -> None:
        if self._is_running:
            return
        matches = self._matching_slash_commands(command)
        canonical = (
            command
            if command in _SLASH_COMMANDS
            else (matches[0] if len(matches) == 1 else "")
        )
        if not canonical:
            return
        popup = self._slash_completer.popup()
        if popup is not None:
            popup.hide()
        self._prompt_edit.clear()
        self.command_requested.emit(canonical)

    def _on_send_clicked(self) -> None:
        if self._is_running:
            return
        text = self._prompt_edit.toPlainText().strip()
        matches = self._matching_slash_commands(text)
        if len(matches) == 1:
            self._execute_slash_command(matches[0])
            return
        if matches:
            self._update_slash_completion()
            return
        attachments = list(self._attachments)
        if not text and not attachments and not self._has_history:
            return
        self._prompt_edit.clear()
        self._clear_attachments()
        self._auto_scroll_enabled = True
        self._pending_restore_scroll = None
        self.prompt_submitted.emit(text, attachments)

    def _on_regenerate_requested(self, item_id: str, text: str) -> None:
        if self._is_running or not text.strip():
            return
        self.regenerate_requested.emit(item_id, text.strip())

    def _on_edit_message_submitted(self, item_id: str, edited_text: str) -> None:
        if self._is_running or not edited_text.strip():
            return
        self.edit_message_requested.emit(item_id, edited_text.strip())

    def _on_message_copied(self, _item_id: str, _text: str) -> None:
        self.copied_feedback.emit(tr("chat.msg.copied_message"))

    def _on_copy_session_requested(self, item_id: str) -> None:
        transcript = self.build_session_transcript_up_to(item_id)
        if not transcript:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(transcript)
        widget = self._item_widgets.get(item_id)
        if isinstance(widget, MessageCardWidget):
            widget.flash_copied(session=True)
        self.copied_feedback.emit(tr("chat.msg.copied_session"))

    def _on_fork_from_item_requested(self, item_id: str) -> None:
        if self._is_running or not item_id:
            return
        self.fork_from_item_requested.emit(item_id)

    def _on_fork_banner_clicked(self) -> None:
        if self._active_parent_thread_id:
            self.parent_thread_clicked.emit(self._active_parent_thread_id)

    def _on_apply_worktree_clicked(self) -> None:
        if self._active_worktree_path:
            self.apply_worktree_requested.emit(self._active_worktree_path)

    def _on_approval_decision(self, request_id: str, decision_value: str) -> None:
        self._approval_card.clear_request(request_id)
        self.approval_decided.emit(request_id, decision_value)
