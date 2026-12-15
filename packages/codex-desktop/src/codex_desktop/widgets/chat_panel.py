"""Central native chat panel with Markdown cards, collapsible blocks, and approvals."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase, QKeyEvent
from PySide6.QtWidgets import (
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

from codex_desktop.state import ThreadUiModel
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


class _PromptTextEdit(QPlainTextEdit):
    """Multi-line prompt input that emits submit_requested on Ctrl+Enter / Cmd+Enter."""

    submit_requested = Signal()

    def keyPressEvent(self, event: QKeyEvent) -> None:
        modifiers = event.modifiers()
        if event.key() in {Qt.Key.Key_Return, Qt.Key.Key_Enter} and (
            modifiers & (Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.MetaModifier)
        ):
            self.submit_requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)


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

    def __init__(
        self,
        role_label: str,
        text: str = "",
        *,
        use_markdown: bool = True,
        card_kind: str = "agent",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        card_names = {
            "user": "userMessageCard",
            "agent": "agentMessageCard",
            "plan": "planCard",
        }
        self.setObjectName(card_names.get(card_kind, "timelineCard"))
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self._use_markdown = use_markdown
        self._raw_text = text

        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(4)

        self._header = QLabel(role_label, self)
        self._header.setObjectName("messageRoleLabel")
        layout.addWidget(self._header)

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
    interrupt_requested = Signal()
    approval_decided = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("chatPanel")

        self._active_thread_id: str | None = None
        self._workspace_cwd: str | None = None
        self._attachments: list[str] = []
        self._item_widgets: dict[str, QWidget] = {}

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
            "Ask Codex anything... (Ctrl+Enter to send, @file to reference files)"
        )
        self._prompt_edit.setFixedHeight(88)
        self._prompt_edit.submit_requested.connect(self._on_send_clicked)
        composer_layout.addWidget(self._prompt_edit)

        controls_row = QHBoxLayout()
        controls_row.setContentsMargins(0, 0, 0, 0)
        controls_row.setSpacing(6)

        self._attach_btn = QPushButton("+ Attach File/Image", composer_frame)
        self._attach_btn.setObjectName("secondaryButton")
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

        self._stop_btn = QPushButton("Stop", composer_frame)
        self._stop_btn.setObjectName("interruptButton")
        self._stop_btn.setEnabled(False)
        self._stop_btn.clicked.connect(self.interrupt_requested.emit)
        controls_row.addWidget(self._stop_btn)

        self._send_btn = QPushButton("Send", composer_frame)
        self._send_btn.setObjectName("sendButton")
        self._send_btn.clicked.connect(self._on_send_clicked)
        controls_row.addWidget(self._send_btn)

        composer_layout.addLayout(controls_row)
        root.addWidget(composer_frame)

    @property
    def prompt_edit(self) -> QPlainTextEdit:
        return self._prompt_edit

    @property
    def approval_card(self) -> ApprovalCardWidget:
        return self._approval_card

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

    def set_running(self, running: bool) -> None:
        self._stop_btn.setEnabled(running)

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
        self._thread_header.setText(f"{title}  ({thread_id})" if thread_id else title)
        self.set_running(model.run_state in {"running", "needs_approval"})

        self.clear_conversation()
        for item in _extract_model_items(model):
            widget = self._build_item_widget(item)
            self._insert_item_widget(item.id, widget)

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
            return MessageCardWidget(
                "You",
                _format_user_item_text(item),
                use_markdown=False,
                card_kind="user",
                parent=self._messages_container,
            )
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
        text = self._prompt_edit.toPlainText().strip()
        attachments = list(self._attachments)
        if not text and not attachments:
            return
        self._prompt_edit.clear()
        self._clear_attachments()
        self.prompt_submitted.emit(text, attachments)

    def _on_approval_decision(self, request_id: str, decision_value: str) -> None:
        self._approval_card.clear_request(request_id)
        self.approval_decided.emit(request_id, decision_value)
