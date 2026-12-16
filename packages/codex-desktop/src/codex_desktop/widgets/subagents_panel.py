"""Native PySide6 Subagents panel with top list and bottom live activity viewer."""

from __future__ import annotations

import html
from collections.abc import Sequence
from dataclasses import dataclass

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from codex_desktop.i18n import tr
from codex_desktop.state import ThreadRunState, ThreadUiModel
from codex_desktop.theme import THEME_PALETTES, ThemeName
from codex_protocol import (
    AgentMessageItem,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
    FileChangeItem,
    FunctionCallOutputItem,
    McpToolCallItem,
    PlanItem,
    ReasoningItem,
    TextInput,
    ThreadItem,
    UserMessageItem,
    WebSearchActionType,
    WebSearchItem,
    WorkflowUpdateItem,
)

_ROLE_CHILD_ID = Qt.ItemDataRole.UserRole


@dataclass(slots=True)
class SubagentSummary:
    """Compact UI snapshot for a single subagent belonging to the active thread."""

    child_thread_id: str
    role: str
    title: str
    prompt: str = ""
    result: str = ""
    run_state: ThreadRunState = "idle"
    provider: str = ""
    model: str = ""
    worktree_path: str | None = None
    activity_text: str = ""
    last_error: str | None = None


def _status_visual(
    state: ThreadRunState,
    *,
    theme: ThemeName,
) -> tuple[str, str, str]:
    """Return ``(icon, localized_label, color_hex)`` for a subagent run state."""
    p = THEME_PALETTES[theme]
    if state == "running":
        return ("▶", tr("subagents.status.running"), p.status_running_fg)
    if state == "needs_approval":
        return ("⏸", tr("subagents.status.needs_approval"), p.status_approval_fg)
    if state == "error":
        return ("✖", tr("subagents.status.failed"), p.status_error_fg)
    return ("✓", tr("subagents.status.completed"), p.diff_add_fg)


def _escape_pre(text: str, *, max_chars: int = 8000) -> str:
    clipped = text if len(text) <= max_chars else f"{text[:max_chars]}\n… [truncated]"
    return html.escape(clipped)


def _render_subagent_item_html(
    item: ThreadItem,
    *,
    theme: ThemeName,
) -> str | None:
    """Render a single child-thread ``ThreadItem`` as a clean theme-aware HTML card."""
    p = THEME_PALETTES[theme]
    card_bg = p.bg_elevated
    border = p.border_subtle
    muted = p.fg_muted
    fg = p.fg_primary
    accent = p.accent_primary
    err_fg = p.status_error_fg
    ok_fg = p.diff_add_fg

    if isinstance(item, UserMessageItem):
        # Task prompt is already shown in the top prompt card; skip duplicate initial prompt
        # unless there are follow-up messages (handled by caller).
        text_parts = [entry.text for entry in item.content if isinstance(entry, TextInput)]
        body = "\n".join(part for part in text_parts if part.strip()).strip()
        if not body:
            return None
        return (
            f"<div style='margin:6px 0;padding:8px 10px;background:{card_bg};"
            f"border-left:3px solid {accent};border-radius:4px;'>"
            f"<div style='font-size:11px;color:{muted};font-weight:600;margin-bottom:3px;'>"
            f"{html.escape(tr('subagents.section.prompt'))}</div>"
            f"<div style='white-space:pre-wrap;color:{fg};'>{_escape_pre(body)}</div>"
            f"</div>"
        )

    if isinstance(item, ReasoningItem):
        summary = item.summary.strip()
        if not summary:
            return None
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-size:11px;color:{muted};font-weight:600;margin-bottom:3px;'>"
            f"💭 {html.escape(tr('subagents.section.reasoning'))}</div>"
            f"<div style='white-space:pre-wrap;color:{muted};font-size:12px;'>"
            f"{_escape_pre(summary, max_chars=3000)}</div>"
            f"</div>"
        )

    if isinstance(item, CommandExecutionItem):
        exit_part = (
            f" (exit {item.exit_code})" if item.exit_code is not None else ""
        )
        cmd_color = err_fg if (item.exit_code not in {None, 0}) else accent
        out_parts: list[str] = []
        if item.stdout.strip():
            out_parts.append(item.stdout.strip())
        if item.stderr.strip():
            out_parts.append(f"[stderr]\n{item.stderr.strip()}")
        output_html = ""
        if out_parts:
            joined_out = "\n".join(out_parts)
            output_html = (
                f"<pre style='margin:4px 0 0 0;padding:6px;background:{p.bg_canvas};"
                f"border-radius:4px;font-family:Consolas,monospace;font-size:11px;"
                f"white-space:pre-wrap;color:{fg};'>"
                f"{_escape_pre(joined_out, max_chars=4000)}</pre>"
            )
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-family:Consolas,monospace;font-size:12px;color:{cmd_color};"
            f"font-weight:600;'>$ {html.escape(item.command.strip())}{html.escape(exit_part)}"
            f"</div>{output_html}</div>"
        )

    if isinstance(item, FileChangeItem):
        paths = ", ".join(c.path for c in item.changes) or tr("chat.step.files_fallback")
        diffs = "\n\n".join(c.diff or f"[{c.kind}] {c.path}" for c in item.changes).strip()
        diff_html = ""
        if diffs:
            diff_html = (
                f"<pre style='margin:4px 0 0 0;padding:6px;background:{p.bg_canvas};"
                f"border-radius:4px;font-family:Consolas,monospace;font-size:11px;"
                f"white-space:pre-wrap;color:{fg};'>{_escape_pre(diffs, max_chars=4000)}</pre>"
            )
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-size:12px;color:{ok_fg};font-weight:600;'>"
            f"✎ {html.escape(tr('chat.step.edited', paths=paths))}</div>"
            f"{diff_html}</div>"
        )

    if isinstance(item, WebSearchItem):
        if item.action == WebSearchActionType.OPEN_PAGE and item.url:
            title = tr("chat.step.search_open", url=item.url)
        elif item.action == WebSearchActionType.FIND_IN_PAGE and item.pattern and item.url:
            title = tr("chat.step.search_find", pattern=item.pattern, url=item.url)
        elif item.query:
            title = tr("chat.step.search", query=item.query)
        else:
            title = tr("chat.step.search_generic")
        body_text = item.output.strip()
        body_html = (
            f"<div style='margin-top:4px;white-space:pre-wrap;font-size:12px;color:{muted};'>"
            f"{_escape_pre(body_text, max_chars=2500)}</div>"
            if body_text
            else ""
        )
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-size:12px;color:{accent};font-weight:600;'>"
            f"🌐 {html.escape(title)}</div>{body_html}</div>"
        )

    if isinstance(item, FunctionCallOutputItem):
        out = item.output.strip()
        out_html = (
            f"<pre style='margin:4px 0 0 0;padding:6px;background:{p.bg_canvas};"
            f"border-radius:4px;font-family:Consolas,monospace;font-size:11px;"
            f"white-space:pre-wrap;color:{muted};'>{_escape_pre(out, max_chars=3000)}</pre>"
            if out
            else ""
        )
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-size:12px;color:{fg};font-weight:600;'>"
            f"⚙ {html.escape(tr('chat.step.tool', name=item.tool_name))}</div>"
            f"{out_html}</div>"
        )

    if isinstance(item, McpToolCallItem):
        res = item.result.strip()
        res_html = (
            f"<pre style='margin:4px 0 0 0;padding:6px;background:{p.bg_canvas};"
            f"border-radius:4px;font-family:Consolas,monospace;font-size:11px;"
            f"white-space:pre-wrap;color:{muted};'>{_escape_pre(res, max_chars=2500)}</pre>"
            if res
            else ""
        )
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-size:12px;color:{fg};font-weight:600;'>"
            f"🔌 {html.escape(tr('chat.step.mcp', server=item.server, tool=item.tool))}</div>"
            f"{res_html}</div>"
        )

    if isinstance(item, CollabToolCallItem):
        sub_body = (item.result or item.prompt).strip()
        sub_html = (
            f"<div style='margin-top:4px;white-space:pre-wrap;font-size:12px;color:{muted};'>"
            f"{_escape_pre(sub_body, max_chars=2000)}</div>"
            if sub_body
            else ""
        )
        return (
            f"<div style='margin:6px 0;padding:6px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='font-size:12px;color:{accent};font-weight:600;'>"
            f"🤖 {html.escape(tr('chat.step.subagent', role=item.agent_role))}</div>"
            f"{sub_html}</div>"
        )

    if isinstance(item, AgentMessageItem):
        text = item.text.strip()
        if not text:
            return None
        return (
            f"<div style='margin:8px 0;padding:8px 10px;background:{card_bg};"
            f"border-left:3px solid {ok_fg};border-radius:4px;'>"
            f"<div style='font-size:11px;color:{muted};font-weight:600;margin-bottom:3px;'>"
            f"{html.escape(tr('subagents.section.response'))}</div>"
            f"<div style='white-space:pre-wrap;color:{fg};'>{_escape_pre(text)}</div>"
            f"</div>"
        )

    if isinstance(item, PlanItem) and item.markdown.strip():
        return (
            f"<div style='margin:6px 0;padding:8px 10px;background:{card_bg};"
            f"border:1px solid {border};border-radius:4px;'>"
            f"<div style='white-space:pre-wrap;color:{fg};'>"
            f"{_escape_pre(item.markdown.strip(), max_chars=4000)}</div></div>"
        )

    if isinstance(item, ContextCompactionItem):
        title = tr(
            "chat.step.compacted",
            before=item.tokens_before,
            after=item.tokens_after,
        )
        return (
            f"<div style='margin:6px 0;padding:5px 8px;color:{muted};font-size:11px;'>"
            f"🗜 {html.escape(title)}</div>"
        )

    if isinstance(item, WorkflowUpdateItem) and item.summary.strip():
        return (
            f"<div style='margin:6px 0;padding:5px 8px;color:{muted};font-size:11px;'>"
            f"• [{html.escape(item.phase.value)}] {html.escape(item.summary.strip())}</div>"
        )

    return None


class SubagentsPanelWidget(QWidget):
    """Right-hand tab showing subagents for the current chat and a live activity viewer below."""

    subagent_selected = Signal(str)  # child_thread_id
    refresh_requested = Signal(str)  # child_thread_id

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self.setObjectName("subagentsPane")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        self._theme: ThemeName = theme
        self._entries: dict[str, SubagentSummary] = {}
        self._entry_order: list[str] = []
        self._selected_child_id: str | None = None
        self._selected_child_model: ThreadUiModel | None = None

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(6)

        # Header row: Subagents (N) + running count + reload button
        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(6)

        self._header_label = QLabel(tr("subagents.header", count=0), self)
        self._header_label.setObjectName("panelTitle")
        header_row.addWidget(self._header_label)

        self._active_badge = QLabel("", self)
        self._active_badge.setObjectName("subagentsActiveBadge")
        self._active_badge.hide()
        header_row.addWidget(self._active_badge)

        header_row.addStretch(1)

        self._refresh_button = QPushButton("↻", self)
        self._refresh_button.setObjectName("projectActionButton")
        self._refresh_button.setFixedWidth(26)
        self._refresh_button.setToolTip(tr("subagents.refresh_tooltip"))
        self._refresh_button.setEnabled(False)
        self._refresh_button.clicked.connect(self._on_refresh_clicked)
        header_row.addWidget(self._refresh_button)
        root_layout.addLayout(header_row)

        # Vertical splitter mirroring NativeDiffPanelWidget (list top, activity viewer bottom)
        self._splitter = QSplitter(Qt.Orientation.Vertical, self)

        self._subagents_list = QListWidget(self._splitter)
        self._subagents_list.setObjectName("subagentsList")
        self._subagents_list.setAlternatingRowColors(False)
        self._subagents_list.currentItemChanged.connect(self._on_current_item_changed)
        self._subagents_list.itemClicked.connect(self._on_item_clicked)

        # Bottom container: compact metadata header + activity viewer
        bottom_pane = QWidget(self._splitter)
        bottom_layout = QVBoxLayout(bottom_pane)
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        bottom_layout.setSpacing(6)

        self._meta_card = QFrame(bottom_pane)
        self._meta_card.setObjectName("subagentMetaCard")
        meta_layout = QVBoxLayout(self._meta_card)
        meta_layout.setContentsMargins(8, 6, 8, 6)
        meta_layout.setSpacing(2)

        meta_top = QHBoxLayout()
        meta_top.setContentsMargins(0, 0, 0, 0)
        meta_top.setSpacing(6)
        self._meta_title_label = QLabel("", self._meta_card)
        self._meta_title_label.setObjectName("subagentMetaTitle")
        self._meta_title_label.setWordWrap(True)
        meta_top.addWidget(self._meta_title_label, stretch=1)

        self._meta_status_label = QLabel("", self._meta_card)
        self._meta_status_label.setObjectName("subagentMetaStatus")
        meta_top.addWidget(self._meta_status_label)
        meta_layout.addLayout(meta_top)

        self._meta_detail_label = QLabel("", self._meta_card)
        self._meta_detail_label.setObjectName("subagentMetaDetail")
        self._meta_detail_label.setProperty("muted", True)
        self._meta_detail_label.setWordWrap(True)
        meta_layout.addWidget(self._meta_detail_label)
        self._meta_card.hide()
        bottom_layout.addWidget(self._meta_card)

        self._activity_view = QTextBrowser(bottom_pane)
        self._activity_view.setObjectName("subagentActivityViewer")
        self._activity_view.setOpenExternalLinks(True)
        self._activity_view.setReadOnly(True)
        self._activity_view.setPlaceholderText(tr("subagents.placeholder_select"))
        bottom_layout.addWidget(self._activity_view, stretch=1)

        self._splitter.addWidget(self._subagents_list)
        self._splitter.addWidget(bottom_pane)
        self._splitter.setStretchFactor(0, 1)
        self._splitter.setStretchFactor(1, 3)
        self._splitter.setSizes([155, 360])
        root_layout.addWidget(self._splitter, stretch=1)

    @property
    def subagents_list(self) -> QListWidget:
        return self._subagents_list

    @property
    def activity_viewer(self) -> QTextBrowser:
        return self._activity_view

    @property
    def selected_child_id(self) -> str | None:
        return self._selected_child_id

    def set_theme_mode(self, theme: ThemeName) -> None:
        """Apply updated light/dark theme colors to list items and activity viewer."""
        self._theme = theme
        self._refresh_list_visuals()
        self._render_selected_activity()

    def retranslate_ui(self) -> None:
        """Refresh all visible strings after a runtime language switch."""
        self._refresh_button.setToolTip(tr("subagents.refresh_tooltip"))
        self._refresh_header_labels()
        self._refresh_list_visuals()
        if self._selected_child_id is None:
            self._activity_view.setPlaceholderText(
                tr("subagents.empty")
                if not self._entry_order
                else tr("subagents.placeholder_select")
            )
        else:
            self._render_selected_activity()

    def set_subagents(
        self,
        entries: Sequence[SubagentSummary],
        *,
        child_models: dict[str, ThreadUiModel] | None = None,
    ) -> None:
        """Update the list of subagents for the active thread while preserving selection."""
        previous_selected = self._selected_child_id
        self._entries = {entry.child_thread_id: entry for entry in entries}
        self._entry_order = [entry.child_thread_id for entry in entries]

        self._refresh_header_labels()

        self._subagents_list.blockSignals(True)
        try:
            self._subagents_list.clear()
            selected_row = -1
            for idx, cid in enumerate(self._entry_order):
                entry = self._entries[cid]
                item = QListWidgetItem()
                item.setData(_ROLE_CHILD_ID, cid)
                self._apply_item_visuals(item, entry)
                self._subagents_list.addItem(item)
                if previous_selected is not None and cid == previous_selected:
                    selected_row = idx
            if selected_row >= 0:
                self._subagents_list.setCurrentRow(selected_row)
        finally:
            self._subagents_list.blockSignals(False)

        if not self._entry_order:
            self._selected_child_id = None
            self._selected_child_model = None
            self._meta_card.hide()
            self._activity_view.clear()
            self._activity_view.setPlaceholderText(tr("subagents.empty"))
            self._refresh_button.setEnabled(False)
            return

        if previous_selected is not None and previous_selected in self._entries:
            self._selected_child_id = previous_selected
            self._selected_child_model = (
                child_models.get(previous_selected) if child_models is not None else None
            )
            self._refresh_button.setEnabled(True)
            self._render_selected_activity()
        else:
            # Wait for the user to click a subagent to open its activity viewer below.
            self._selected_child_id = None
            self._selected_child_model = None
            self._meta_card.hide()
            self._activity_view.clear()
            self._activity_view.setPlaceholderText(tr("subagents.placeholder_select"))
            self._refresh_button.setEnabled(False)

    def select_subagent(
        self,
        child_thread_id: str,
        *,
        child_model: ThreadUiModel | None = None,
        emit_signal: bool = True,
    ) -> bool:
        """Select a subagent by ``child_thread_id`` and display its activity viewer below."""
        if child_thread_id not in self._entries:
            return False

        self._selected_child_id = child_thread_id
        if child_model is not None:
            self._selected_child_model = child_model
        self._refresh_button.setEnabled(True)

        self._subagents_list.blockSignals(True)
        try:
            for row in range(self._subagents_list.count()):
                item = self._subagents_list.item(row)
                if item is not None and item.data(_ROLE_CHILD_ID) == child_thread_id:
                    self._subagents_list.setCurrentRow(row)
                    break
        finally:
            self._subagents_list.blockSignals(False)

        self._render_selected_activity()
        if emit_signal:
            self.subagent_selected.emit(child_thread_id)
        return True

    def set_selected_child_model(self, child_model: ThreadUiModel) -> None:
        """Update the live ``ThreadUiModel`` for the currently viewed subagent."""
        if self._selected_child_id != child_model.thread.id:
            return
        self._selected_child_model = child_model
        self._render_selected_activity()

    def _refresh_header_labels(self) -> None:
        total = len(self._entry_order)
        running = sum(
            1 for entry in self._entries.values() if entry.run_state == "running"
        )
        self._header_label.setText(tr("subagents.header", count=total))
        if running > 0:
            p = THEME_PALETTES[self._theme]
            badge_text = tr(
                "subagents.active_one" if running == 1 else "subagents.active_many",
                n=running,
            )
            self._active_badge.setText(f"● {badge_text}")
            self._active_badge.setStyleSheet(
                f"color: {p.accent_primary}; font-weight: 600; font-size: 11px;"
            )
            self._active_badge.show()
        else:
            self._active_badge.hide()

    def _apply_item_visuals(self, item: QListWidgetItem, entry: SubagentSummary) -> None:
        icon, status_label, color_hex = _status_visual(entry.run_state, theme=self._theme)
        title_clean = entry.title.strip() or entry.prompt.strip() or entry.child_thread_id
        role_prefix = f"[{entry.role}]"
        if title_clean.lower().startswith(role_prefix.lower()):
            display_title = title_clean
        else:
            display_title = f"{role_prefix} {title_clean}"
        if len(display_title) > 68:
            display_title = f"{display_title[:65]}..."
        item.setText(f"{icon} {display_title}")
        item.setForeground(QBrush(QColor(color_hex)))

        tip_parts = [f"{role_prefix} {status_label} ({entry.child_thread_id})"]
        if entry.provider or entry.model:
            tip_parts.append(f"{entry.provider} / {entry.model}".strip(" /"))
        if entry.worktree_path:
            tip_parts.append(tr("subagents.meta.worktree", path=entry.worktree_path))
        if entry.prompt:
            tip_parts.append(entry.prompt[:300])
        item.setToolTip("\n".join(tip_parts))

    def _refresh_list_visuals(self) -> None:
        self._refresh_header_labels()
        for row in range(self._subagents_list.count()):
            item = self._subagents_list.item(row)
            if item is None:
                continue
            cid = item.data(_ROLE_CHILD_ID)
            if isinstance(cid, str) and cid in self._entries:
                self._apply_item_visuals(item, self._entries[cid])

    def _render_selected_activity(self) -> None:
        cid = self._selected_child_id
        if cid is None or cid not in self._entries:
            self._meta_card.hide()
            return

        entry = self._entries[cid]
        child_model = self._selected_child_model
        p = THEME_PALETTES[self._theme]
        icon, status_label, color_hex = _status_visual(entry.run_state, theme=self._theme)

        self._meta_title_label.setText(f"[{entry.role}] {entry.title or cid}")
        self._meta_status_label.setText(f"{icon} {status_label}")
        self._meta_status_label.setStyleSheet(
            f"color: {color_hex}; font-weight: 600; font-size: 11px;"
        )

        detail_bits: list[str] = []
        if entry.provider or entry.model:
            detail_bits.append(f"{entry.provider} / {entry.model}".strip(" /"))
        if entry.worktree_path:
            detail_bits.append(tr("subagents.meta.worktree", path=entry.worktree_path))
        live_act = (
            (child_model.activity_text if child_model is not None else "")
            or entry.activity_text
        ).strip()
        if live_act and entry.run_state == "running":
            detail_bits.append(live_act)
        self._meta_detail_label.setText(" · ".join(detail_bits))
        self._meta_detail_label.setVisible(bool(detail_bits))
        self._meta_card.show()

        # Preserve scroll position unless user is already near the bottom.
        vbar = self._activity_view.verticalScrollBar()
        was_at_bottom = vbar is None or (vbar.maximum() - vbar.value() <= 24)
        saved_scroll = vbar.value() if vbar is not None else 0

        blocks: list[str] = []
        child_items: list[ThreadItem] = (
            child_model.ordered_items() if child_model is not None else []
        )

        # Always show task prompt first if child thread doesn't already start with a UserMessageItem
        has_user_item = any(isinstance(it, UserMessageItem) for it in child_items)
        if entry.prompt.strip() and not has_user_item:
            blocks.append(
                f"<div style='margin:6px 0;padding:8px 10px;background:{p.bg_elevated};"
                f"border-left:3px solid {p.accent_primary};border-radius:4px;'>"
                f"<div style='font-size:11px;color:{p.fg_muted};font-weight:600;"
                f"margin-bottom:3px;'>{html.escape(tr('subagents.section.prompt'))}</div>"
                f"<div style='white-space:pre-wrap;color:{p.fg_primary};'>"
                f"{_escape_pre(entry.prompt.strip())}</div></div>"
            )

        for item in child_items:
            rendered = _render_subagent_item_html(item, theme=self._theme)
            if rendered:
                blocks.append(rendered)

        has_agent_answer = any(
            isinstance(it, AgentMessageItem) and it.text.strip() for it in child_items
        )
        if not has_agent_answer and entry.result.strip():
            blocks.append(
                f"<div style='margin:8px 0;padding:8px 10px;background:{p.bg_elevated};"
                f"border-left:3px solid {p.diff_add_fg};border-radius:4px;'>"
                f"<div style='font-size:11px;color:{p.fg_muted};font-weight:600;"
                f"margin-bottom:3px;'>{html.escape(tr('subagents.section.result'))}</div>"
                f"<div style='white-space:pre-wrap;color:{p.fg_primary};'>"
                f"{_escape_pre(entry.result.strip())}</div></div>"
            )

        error_text = (
            (child_model.last_error if child_model is not None else None)
            or entry.last_error
        )
        if error_text:
            blocks.append(
                f"<div style='margin:8px 0;padding:8px 10px;background:{p.bg_elevated};"
                f"border-left:3px solid {p.status_error_fg};border-radius:4px;'>"
                f"<div style='font-size:11px;color:{p.status_error_fg};font-weight:600;"
                f"margin-bottom:3px;'>{html.escape(tr('subagents.section.error'))}</div>"
                f"<div style='white-space:pre-wrap;color:{p.fg_primary};'>"
                f"{_escape_pre(error_text)}</div></div>"
            )

        if not blocks:
            blocks.append(
                f"<div style='color:{p.fg_muted};padding:8px 4px;'>"
                f"{html.escape(tr('subagents.section.activity_empty'))}</div>"
            )

        doc_html = (
            f"<html><body style='margin:0;padding:0;color:{p.fg_primary};"
            f"font-size:12.5px;line-height:1.45;'>"
            + "".join(blocks)
            + "</body></html>"
        )
        self._activity_view.setHtml(doc_html)

        if vbar is not None:
            if was_at_bottom:
                vbar.setValue(vbar.maximum())
            else:
                vbar.setValue(min(saved_scroll, vbar.maximum()))

    def _on_current_item_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            return
        cid = current.data(_ROLE_CHILD_ID)
        if isinstance(cid, str) and cid != self._selected_child_id:
            self.select_subagent(cid, emit_signal=True)

    def _on_item_clicked(self, item: QListWidgetItem) -> None:
        cid = item.data(_ROLE_CHILD_ID)
        if isinstance(cid, str):
            self.select_subagent(cid, emit_signal=True)

    def _on_refresh_clicked(self) -> None:
        if self._selected_child_id:
            self.refresh_requested.emit(self._selected_child_id)
