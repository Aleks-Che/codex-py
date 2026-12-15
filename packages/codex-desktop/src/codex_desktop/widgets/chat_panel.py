"""Central native chat panel with Markdown cards, collapsible blocks, and approvals."""

from __future__ import annotations

import json
import time
from pathlib import Path

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QColor,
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
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from codex_desktop.state import ThreadRunState, ThreadUiModel
from codex_desktop.theme import ThemeName
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalRequestedEvent,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
    FileChangeItem,
    FunctionCallOutputItem,
    McpToolCallItem,
    PlanItem,
    ReasoningItem,
    ThreadItem,
    UserMessageItem,
    WebSearchItem,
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


class _PromptTextEdit(QPlainTextEdit):
    """Multi-line prompt input: Enter sends, Shift+Enter inserts a newline."""

    submit_requested = Signal()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        if event.key() in {Qt.Key.Key_Return, Qt.Key.Key_Enter}:
            modifiers = event.modifiers()
            if modifiers & Qt.KeyboardModifier.ShiftModifier:
                super().keyPressEvent(event)
                return
            self.submit_requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class ActivityIndicatorWidget(QFrame):
    """Animated status banner showing live agent phase, elapsed time, and errors."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("activityBanner")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setVisible(False)

        self._state: ThreadRunState = "idle"
        self._frame_idx = 0
        self._started_at: float | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(4)

        top_row = QHBoxLayout()
        top_row.setContentsMargins(0, 0, 0, 0)
        top_row.setSpacing(8)

        self._spinner_label = QLabel(_SPINNER_FRAMES[0], self)
        self._spinner_label.setObjectName("activitySpinner")
        top_row.addWidget(self._spinner_label)

        self._text_label = QLabel("", self)
        self._text_label.setObjectName("activityText")
        self._text_label.setWordWrap(True)
        top_row.addWidget(self._text_label, stretch=1)

        self._timer_label = QLabel("", self)
        self._timer_label.setObjectName("activityTimer")
        top_row.addWidget(self._timer_label)

        layout.addLayout(top_row)

        self._progress = QProgressBar(self)
        self._progress.setObjectName("activityProgress")
        self._progress.setRange(0, 0)  # Indeterminate smooth animation
        self._progress.setTextVisible(False)
        layout.addWidget(self._progress)

        self._timer = QTimer(self)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self._on_tick)

    @property
    def state(self) -> ThreadRunState:
        return self._state

    @property
    def status_text(self) -> str:
        return self._text_label.text()

    def set_activity(self, state: ThreadRunState, message: str = "") -> None:
        """Update activity state and toggle animation cleanly."""
        prev_state = self._state
        self._state = state
        self.setProperty("state", state)
        self.style().unpolish(self)
        self.style().polish(self)

        if state == "idle":
            self._timer.stop()
            self._started_at = None
            self._text_label.clear()
            self._timer_label.clear()
            self.setVisible(False)
            return

        if state == "error":
            self._timer.stop()
            self._started_at = None
            self._spinner_label.setText("✖")
            self._text_label.setText(message or "Agent turn failed")
            self._timer_label.clear()
            self._progress.setVisible(False)
            self.setVisible(True)
            return

        # running or needs_approval
        if prev_state not in {"running", "needs_approval"} or self._started_at is None:
            self._started_at = time.monotonic()
            self._frame_idx = 0

        if state == "needs_approval":
            self._spinner_label.setText("⚠")
            self._text_label.setText(message or "Waiting for your approval...")
            self._progress.setVisible(False)
        else:
            self._spinner_label.setText(_SPINNER_FRAMES[self._frame_idx])
            self._text_label.setText(message or "Agent is working...")
            self._progress.setVisible(True)

        self._update_elapsed_label()
        if not self._timer.isActive():
            self._timer.start()
        self.setVisible(True)

    def _on_tick(self) -> None:
        if self._state == "running":
            self._frame_idx = (self._frame_idx + 1) % len(_SPINNER_FRAMES)
            self._spinner_label.setText(_SPINNER_FRAMES[self._frame_idx])
        self._update_elapsed_label()

    def _update_elapsed_label(self) -> None:
        if self._started_at is None:
            self._timer_label.clear()
            return
        elapsed = max(0, int(time.monotonic() - self._started_at))
        mins, secs = divmod(elapsed, 60)
        self._timer_label.setText(f"{mins:02d}:{secs:02d}")


class CollapsibleItemWidget(QFrame):
    """Collapsible card for ReasoningItem, CommandExecutionItem, and tool outputs."""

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
        self.setFrameShape(QFrame.Shape.StyledPanel)

        self._title = title
        self._expanded = expanded

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 6, 8, 6)
        layout.setSpacing(4)

        self._toggle_btn = QPushButton(self)
        self._toggle_btn.setObjectName("cardHeader")
        self._toggle_btn.setCheckable(True)
        self._toggle_btn.setChecked(expanded)
        self._toggle_btn.toggled.connect(self._on_toggled)
        layout.addWidget(self._toggle_btn)

        self._body_edit = QPlainTextEdit(self)
        self._body_edit.setObjectName("commandOutput")
        self._body_edit.setReadOnly(True)
        self._body_edit.setMaximumHeight(240)
        if monospace:
            mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
            mono.setPointSize(9)
            self._body_edit.setFont(mono)
        self._body_edit.setPlainText(body)
        self._body_edit.setVisible(expanded)
        layout.addWidget(self._body_edit)

        self._refresh_header()

    @property
    def toggle_button(self) -> QPushButton:
        return self._toggle_btn

    @property
    def body_text(self) -> str:
        return self._body_edit.toPlainText()

    def is_expanded(self) -> bool:
        return self._expanded

    def set_expanded(self, expanded: bool) -> None:
        self._toggle_btn.setChecked(expanded)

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
        self._body_edit.ensureCursorVisible()

    def _on_toggled(self, checked: bool) -> None:
        self._expanded = checked
        self._body_edit.setVisible(checked)
        self._refresh_header()

    def _refresh_header(self) -> None:
        arrow = "▾" if self._expanded else "▸"
        self._toggle_btn.setText(f"{arrow} {self._title}")


class MessageCardWidget(QFrame):
    """Rich Markdown / text card for user, agent, and plan messages."""

    regenerate_requested = Signal(str)

    def __init__(
        self,
        role_label: str,
        text: str = "",
        *,
        use_markdown: bool = True,
        card_kind: str = "agent",
        show_regenerate_on_hover: bool = False,
        theme_mode: ThemeName = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        card_names = {
            "user": "userMessageCard",
            "agent": "agentMessageCard",
            "plan": "planCard",
            "error": "errorCard",
        }
        self.setObjectName(card_names.get(card_kind, "timelineCard"))
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self._use_markdown = use_markdown
        self._raw_text = text
        self._show_regenerate_on_hover = show_regenerate_on_hover
        self._theme_mode: ThemeName = theme_mode
        self._regenerate_enabled = True

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(4)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(6)

        self._header = QLabel(role_label, self)
        self._header.setObjectName("messageRoleLabel")
        self._header.setMinimumHeight(24)
        header_row.addWidget(self._header)
        header_row.addStretch(1)

        self._regenerate_btn: QPushButton | None = None
        if show_regenerate_on_hover:
            regen_btn = QPushButton("", self)
            regen_btn.setObjectName("regenerateButton")
            regen_btn.setFixedSize(24, 24)
            regen_btn.setIconSize(QSize(16, 16))
            regen_btn.setToolTip("Regenerate response")
            regen_btn.setVisible(False)
            regen_btn.clicked.connect(self._on_regenerate_clicked)
            self._regenerate_btn = regen_btn
            self._refresh_regenerate_icon()
            header_row.addWidget(regen_btn)

        layout.addLayout(header_row)

        self._browser = QTextBrowser(self)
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
        layout.addWidget(self._browser)

        self.set_text(text)

    @property
    def raw_text(self) -> str:
        return self._raw_text

    @property
    def regenerate_button(self) -> QPushButton | None:
        return self._regenerate_btn

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme_mode = theme
        self._refresh_regenerate_icon()

    def set_regenerate_enabled(self, enabled: bool) -> None:
        self._regenerate_enabled = enabled
        if self._regenerate_btn is not None:
            self._regenerate_btn.setEnabled(enabled)
            self._refresh_regenerate_icon()

    def _refresh_regenerate_icon(self) -> None:
        if self._regenerate_btn is None:
            return
        if not self._regenerate_enabled:
            color = "#6E7681" if self._theme_mode == "dark" else "#8C959F"
        else:
            color = "#C9D1D9" if self._theme_mode == "dark" else "#24292F"
        self._regenerate_btn.setIcon(_make_regenerate_icon(color))

    def _on_regenerate_clicked(self) -> None:
        text = self._raw_text.strip()
        if text and self._regenerate_enabled:
            self.regenerate_requested.emit(text)

    def enterEvent(self, event: QEnterEvent) -> None:
        if self._regenerate_btn is not None:
            self._regenerate_btn.setVisible(True)
        super().enterEvent(event)

    def leaveEvent(self, event: QEvent) -> None:
        if self._regenerate_btn is not None:
            self._regenerate_btn.setVisible(False)
        super().leaveEvent(event)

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
        self._browser.setFixedHeight(max(28, doc_height + 10))


class ApprovalCardWidget(QFrame):
    """Interactive approval prompt with 4 decision actions and optional redirect hint."""

    decision_made = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("approvalCard")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setVisible(False)

        self._request_id: str | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        self._title_label = QLabel("Approval Required", self)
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

        # Optional redirect hint input
        redirect_row = QHBoxLayout()
        redirect_row.setContentsMargins(0, 0, 0, 0)
        redirect_row.setSpacing(6)

        self._redirect_input = QLineEdit(self)
        self._redirect_input.setObjectName("approvalRedirectInput")
        self._redirect_input.setPlaceholderText(
            "Optional redirect hint (e.g. alternative command)..."
        )
        redirect_row.addWidget(self._redirect_input, stretch=1)

        self._redirect_btn = QPushButton("Redirect", self)
        self._redirect_btn.setObjectName("secondaryButton")
        self._redirect_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.REDIRECT.value)
        )
        redirect_row.addWidget(self._redirect_btn)
        layout.addLayout(redirect_row)

        # Primary 4 approval buttons
        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 0, 0, 0)
        btn_row.setSpacing(6)

        self._accept_btn = QPushButton("Allow once", self)
        self._accept_btn.setObjectName("approveButton")
        self._accept_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.ACCEPT.value)
        )

        self._accept_session_btn = QPushButton("Allow for session", self)
        self._accept_session_btn.setObjectName("approveSessionButton")
        self._accept_session_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.ACCEPT_FOR_SESSION.value)
        )

        self._decline_btn = QPushButton("Decline", self)
        self._decline_btn.setObjectName("declineButton")
        self._decline_btn.clicked.connect(
            lambda: self._emit_decision(ApprovalDecision.DECLINE.value)
        )

        self._cancel_btn = QPushButton("Cancel", self)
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
        """Display the approval card for a pending ApprovalRequestedEvent."""
        self._request_id = event.request_id
        self._title_label.setText(f"⚠ Approval Required — {event.kind}")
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
        """Hide the card if request_id matches the current pending approval (or is None)."""
        if request_id is not None and self._request_id != request_id:
            return
        self._request_id = None
        self._summary_label.clear()
        self._details_label.clear()
        self._details_label.setVisible(False)
        self._redirect_input.clear()
        self.setVisible(False)

    def _emit_decision(self, decision_value: str) -> None:
        if self._request_id is None:
            return
        req_id = self._request_id
        self.decision_made.emit(req_id, decision_value)


def _format_user_item_text(item: UserMessageItem) -> str:
    parts: list[str] = []
    for entry in item.content:
        if entry.type == "text":
            parts.append(entry.text)
        elif entry.type == "localImage":
            parts.append(f"[Image: {entry.path}]")
        elif entry.type == "image":
            parts.append(f"[Image URL: {entry.url}]")
        elif entry.type == "mention":
            parts.append(f"@{entry.target}")
        elif entry.type == "skill":
            parts.append(f"/{entry.name} {entry.arguments}".strip())
        elif entry.type == "externalMessage":
            parts.append(f"[{entry.tool_name}] {entry.content}")
    return "\n".join(p for p in parts if p)


def _format_command_title(item: CommandExecutionItem) -> str:
    exit_info = f", exit={item.exit_code}" if item.exit_code is not None else ""
    return f"Command: {item.command} [{item.execution_status.value}{exit_info}]"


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
    """Return the first pending ApprovalRequestedEvent for this thread, if any."""
    if not model.pending_approvals:
        return None
    first = next(iter(model.pending_approvals.values()))
    return first.event


class ChatPanelWidget(QWidget):
    """Center panel: scrollable conversation log, approval card, and prompt composer."""

    prompt_submitted = Signal(str, list)
    regenerate_requested = Signal(str)
    interrupt_requested = Signal()
    approval_decided = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("chatPanel")

        self._active_thread_id: str | None = None
        self._workspace_cwd: str | None = None
        self._attachments: list[str] = []
        self._item_widgets: dict[str, QWidget] = {}
        self._is_running = False
        self._theme_mode: ThemeName = "dark"

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(8)

        # Header
        self._thread_header = QLabel("No active thread", self)
        self._thread_header.setObjectName("panelTitle")
        root.addWidget(self._thread_header)

        # Scrollable conversation area
        self._scroll_area = QScrollArea(self)
        self._scroll_area.setObjectName("chatScrollArea")
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setFrameShape(QFrame.Shape.NoFrame)

        self._messages_container = QWidget(self._scroll_area)
        self._messages_layout = QVBoxLayout(self._messages_container)
        self._messages_layout.setContentsMargins(4, 4, 4, 4)
        self._messages_layout.setSpacing(8)
        self._messages_layout.addStretch(1)

        self._scroll_area.setWidget(self._messages_container)
        root.addWidget(self._scroll_area, stretch=1)

        # Live activity indicator banner (animated spinner + status + elapsed timer)
        self._activity_banner = ActivityIndicatorWidget(self)
        root.addWidget(self._activity_banner)

        # Dedicated approval card
        self._approval_card = ApprovalCardWidget(self)
        self._approval_card.decision_made.connect(self._on_approval_decision)
        root.addWidget(self._approval_card)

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
        self._attachments_bar.setVisible(False)
        composer_layout.addWidget(self._attachments_bar)

        self._prompt_edit = _PromptTextEdit(composer_frame)
        self._prompt_edit.setObjectName("promptInput")
        self._prompt_edit.setPlaceholderText(
            "Ask Codex anything... (Enter to send, Shift+Enter for new line, @file)"
        )
        self._prompt_edit.setFixedHeight(88)
        self._prompt_edit.submit_requested.connect(self._on_send_clicked)
        composer_layout.addWidget(self._prompt_edit)

        controls_row = QHBoxLayout()
        controls_row.setContentsMargins(0, 0, 0, 0)
        controls_row.setSpacing(6)

        self._attach_btn = QPushButton("", composer_frame)
        self._attach_btn.setObjectName("iconButton")
        self._attach_btn.setFixedSize(36, 36)
        self._attach_btn.setIconSize(QSize(20, 20))
        self._attach_btn.setToolTip("Attach file or image")
        self._attach_btn.clicked.connect(self._on_attach_clicked)
        controls_row.addWidget(self._attach_btn)

        self._mention_btn = QPushButton("@file", composer_frame)
        self._mention_btn.setObjectName("secondaryButton")
        self._mention_btn.setToolTip("Insert an @file reference into the prompt")
        self._mention_btn.clicked.connect(self._on_mention_file_clicked)
        controls_row.addWidget(self._mention_btn)

        self._clear_attachments_btn = QPushButton("Clear Attachments", composer_frame)
        self._clear_attachments_btn.setObjectName("secondaryButton")
        self._clear_attachments_btn.setVisible(False)
        self._clear_attachments_btn.clicked.connect(self._clear_attachments)
        controls_row.addWidget(self._clear_attachments_btn)

        controls_row.addStretch(1)

        self._stop_btn = QPushButton("", composer_frame)
        self._stop_btn.setObjectName("interruptButton")
        self._stop_btn.setFixedSize(34, 34)
        self._stop_btn.setIconSize(QSize(16, 16))
        self._stop_btn.setToolTip("Stop agent")
        self._stop_btn.setEnabled(False)
        self._stop_btn.clicked.connect(self.interrupt_requested.emit)
        controls_row.addWidget(self._stop_btn)

        self._send_btn = QPushButton("", composer_frame)
        self._send_btn.setObjectName("sendButton")
        self._send_btn.setFixedSize(34, 34)
        self._send_btn.setIconSize(QSize(18, 18))
        self._send_btn.setToolTip("Send message (Enter)")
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
    def attach_button(self) -> QPushButton:
        return self._attach_btn

    @property
    def activity_banner(self) -> ActivityIndicatorWidget:
        return self._activity_banner

    @property
    def send_button(self) -> QPushButton:
        return self._send_btn

    @property
    def stop_button(self) -> QPushButton:
        return self._stop_btn

    @property
    def item_widgets(self) -> dict[str, QWidget]:
        return self._item_widgets

    def set_workspace_cwd(self, cwd: str | None) -> None:
        self._workspace_cwd = cwd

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
        """Remove all rendered item widgets from the conversation log."""
        self._item_widgets.clear()
        while self._messages_layout.count() > 1:
            child = self._messages_layout.takeAt(0)
            if child is not None:
                widget = child.widget()
                if widget is not None:
                    widget.deleteLater()

    def render_thread(self, model: ThreadUiModel) -> None:
        """Render the complete UI state for a thread model."""
        thread_id = model.thread.id
        title = model.thread.title or "New thread"
        if model.thread.cwd:
            self._workspace_cwd = model.thread.cwd

        self._active_thread_id = thread_id
        header_meta = f"{model.thread.provider} / {model.thread.model}"
        self._thread_header.setText(f"{title}  •  {header_meta}")
        is_active = model.run_state in {"running", "needs_approval"}
        self.set_running(is_active)

        if model.run_state == "error":
            self._activity_banner.set_activity(
                "error",
                f"Error: {model.last_error}" if model.last_error else "Agent turn failed",
            )
        else:
            self._activity_banner.set_activity(model.run_state, model.activity_text)

        self.clear_conversation()
        for item in _extract_model_items(model):
            widget = self._build_item_widget(item)
            self._insert_item_widget(item.id, widget)

        if model.last_error:
            err_widget = MessageCardWidget(
                "Error",
                model.last_error,
                use_markdown=False,
                card_kind="error",
                parent=self._messages_container,
            )
            self._insert_item_widget("__last_error__", err_widget)

        pending_event = _extract_pending_approval_event(model)
        if pending_event is not None:
            self.show_approval(pending_event)
        else:
            self._approval_card.clear_request()

        self._scroll_to_bottom()

    def apply_delta_batch(
        self,
        deltas: dict[tuple[str, str, str], str],
        active_thread_id: str | None,
    ) -> None:
        """Apply coalesced streaming deltas incrementally to rendered item widgets."""
        if not deltas or active_thread_id is None:
            return

        updated = False
        for (thread_id, item_id, field), chunk in deltas.items():
            if thread_id != active_thread_id or not chunk:
                continue
            updated = True
            widget = self._item_widgets.get(item_id)
            if widget is None:
                widget = self._create_streaming_widget(field)
                self._insert_item_widget(item_id, widget)

            if isinstance(widget, MessageCardWidget):
                widget.append_text(chunk)
            elif isinstance(widget, CollapsibleItemWidget):
                if field == "stderr":
                    widget.append_body(f"[stderr] {chunk}")
                else:
                    widget.append_body(chunk)

        if updated:
            self._scroll_to_bottom()

    def show_approval(self, event: ApprovalRequestedEvent) -> None:
        """Show the dedicated interactive approval card."""
        self._approval_card.show_request(event)

    def clear_approval(self, request_id: str) -> None:
        """Clear the approval card if it matches request_id."""
        self._approval_card.clear_request(request_id)

    def insert_inline_comment(self, file_path: str, line_range: str, selected_text: str) -> None:
        """Inject an inline diff comment reference directly into the prompt box."""
        snippet = (
            f"Regarding `{file_path}` ({line_range}):\n"
            f"```diff\n{selected_text}\n```\n"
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

    def _create_streaming_widget(self, field: str) -> QWidget:
        if field == "summary":
            return CollapsibleItemWidget(
                "Reasoning",
                "",
                monospace=False,
                expanded=False,
                parent=self._messages_container,
            )
        if field in {"stdout", "stderr"}:
            return CollapsibleItemWidget(
                "Command Output",
                "",
                monospace=True,
                expanded=False,
                parent=self._messages_container,
            )
        if field == "markdown":
            return MessageCardWidget(
                "Plan",
                "",
                use_markdown=True,
                card_kind="plan",
                parent=self._messages_container,
            )
        return MessageCardWidget(
            "Codex",
            "",
            use_markdown=True,
            card_kind="agent",
            parent=self._messages_container,
        )

    def _build_item_widget(self, item: ThreadItem) -> QWidget:
        if isinstance(item, UserMessageItem):
            card = MessageCardWidget(
                "You",
                _format_user_item_text(item),
                use_markdown=False,
                card_kind="user",
                show_regenerate_on_hover=True,
                theme_mode=self._theme_mode,
                parent=self._messages_container,
            )
            card.set_regenerate_enabled(not self._is_running)
            card.regenerate_requested.connect(self._on_regenerate_requested)
            return card
        if isinstance(item, AgentMessageItem):
            label = "Codex" if item.phase == "final_answer" else f"Codex ({item.phase})"
            return MessageCardWidget(
                label,
                item.text,
                use_markdown=True,
                card_kind="agent",
                parent=self._messages_container,
            )
        if isinstance(item, PlanItem):
            return MessageCardWidget(
                "Plan",
                item.markdown,
                use_markdown=True,
                card_kind="plan",
                parent=self._messages_container,
            )
        if isinstance(item, ReasoningItem):
            body = item.summary or (item.raw or "")
            return CollapsibleItemWidget(
                "Reasoning",
                body,
                monospace=False,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, CommandExecutionItem):
            return CollapsibleItemWidget(
                _format_command_title(item),
                _format_command_body(item),
                monospace=True,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, FileChangeItem):
            paths = ", ".join(c.path for c in item.changes) or "files"
            body = "\n\n".join(c.diff or f"[{c.kind}] {c.path}" for c in item.changes)
            return CollapsibleItemWidget(
                f"File Changes: {paths} [{item.execution_status.value}]",
                body,
                monospace=True,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, McpToolCallItem):
            body = f"args: {json.dumps(item.arguments, indent=2)}\n\nresult:\n{item.result}"
            return CollapsibleItemWidget(
                f"MCP Tool: {item.server}.{item.tool} [{item.execution_status.value}]",
                body,
                monospace=True,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, CollabToolCallItem):
            body = f"prompt:\n{item.prompt}\n\nresult:\n{item.result}"
            return CollapsibleItemWidget(
                f"Subagent: {item.agent_role} [{item.execution_status.value}]",
                body,
                monospace=False,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, WebSearchItem):
            body = json.dumps(item.results, indent=2, ensure_ascii=False)
            return CollapsibleItemWidget(
                f"Web Search: {item.query}",
                body,
                monospace=True,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, ContextCompactionItem):
            return CollapsibleItemWidget(
                f"Context Compacted ({item.tokens_before} -> {item.tokens_after} tokens)",
                item.summary,
                monospace=False,
                expanded=False,
                parent=self._messages_container,
            )
        if isinstance(item, FunctionCallOutputItem):
            return CollapsibleItemWidget(
                f"Tool Output: {item.tool_name}",
                item.output,
                monospace=True,
                expanded=False,
                parent=self._messages_container,
            )
        return MessageCardWidget(
            "Event",
            str(item),
            use_markdown=False,
            card_kind="system",
            parent=self._messages_container,
        )

    def _scroll_to_bottom(self) -> None:
        scrollbar = self._scroll_area.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def _on_attach_clicked(self) -> None:
        start_dir = self._workspace_cwd or str(Path.cwd())
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Attach File or Image",
            start_dir,
            "All Files (*);;Images (*.png *.jpg *.jpeg *.webp *.gif)",
        )
        if file_path:
            self._attachments.append(file_path)
            self._refresh_attachments_bar()

    def _on_mention_file_clicked(self) -> None:
        start_dir = self._workspace_cwd or str(Path.cwd())
        file_path, _ = QFileDialog.getOpenFileName(self, "Reference File (@file)", start_dir)
        if not file_path:
            return
        display_path = file_path
        if self._workspace_cwd:
            try:
                rel = Path(file_path).resolve().relative_to(Path(self._workspace_cwd).resolve())
                display_path = str(rel)
            except ValueError:
                display_path = file_path
        self._prompt_edit.insertPlainText(f"@{display_path} ")
        self._prompt_edit.setFocus()

    def _clear_attachments(self) -> None:
        self._attachments.clear()
        self._refresh_attachments_bar()

    def _refresh_attachments_bar(self) -> None:
        if not self._attachments:
            self._attachments_bar.clear()
            self._attachments_bar.setVisible(False)
            self._clear_attachments_btn.setVisible(False)
            return
        names = ", ".join(Path(p).name for p in self._attachments)
        self._attachments_bar.setText(f"Attachments ({len(self._attachments)}): {names}")
        self._attachments_bar.setVisible(True)
        self._clear_attachments_btn.setVisible(True)

    def _on_send_clicked(self) -> None:
        if self._is_running:
            return
        text = self._prompt_edit.toPlainText().strip()
        attachments = list(self._attachments)
        if not text and not attachments:
            return
        self._prompt_edit.clear()
        self._clear_attachments()
        self.prompt_submitted.emit(text, attachments)

    def _on_regenerate_requested(self, text: str) -> None:
        if self._is_running or not text.strip():
            return
        self.regenerate_requested.emit(text.strip())

    def _on_approval_decision(self, request_id: str, decision_value: str) -> None:
        self._approval_card.clear_request(request_id)
        self.approval_decided.emit(request_id, decision_value)
