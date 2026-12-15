"""Native PySide6 diff viewer with syntax highlighting and inline comment support."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextDocument,
)
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from codex_protocol import FileChangeEntry

_KIND_BADGES: dict[str, str] = {
    "create": "[A]",
    "modify": "[M]",
    "delete": "[D]",
    "rename": "[R]",
}


class DiffSyntaxHighlighter(QSyntaxHighlighter):
    """Syntax highlighter for unified diffs inside a native QPlainTextEdit."""

    def __init__(self, parent: QTextDocument) -> None:
        super().__init__(parent)

        self._header_format = QTextCharFormat()
        self._header_format.setFontWeight(QFont.Weight.Bold)
        self._header_format.setForeground(QColor("#e2e8f0"))

        self._meta_format = QTextCharFormat()
        self._meta_format.setFontWeight(QFont.Weight.Bold)
        self._meta_format.setForeground(QColor("#94a3b8"))

        self._hunk_format = QTextCharFormat()
        self._hunk_format.setForeground(QColor("#38bdf8"))
        self._hunk_format.setFontWeight(QFont.Weight.Bold)

        self._added_format = QTextCharFormat()
        self._added_format.setForeground(QColor("#4ade80"))
        self._added_format.setBackground(QColor(34, 197, 94, 28))

        self._removed_format = QTextCharFormat()
        self._removed_format.setForeground(QColor("#f87171"))
        self._removed_format.setBackground(QColor(239, 68, 68, 28))

    def highlightBlock(self, text: str) -> None:
        if not text:
            return
        if text.startswith("+++") or text.startswith("---"):
            self.setFormat(0, len(text), self._header_format)
        elif text.startswith("@@"):
            self.setFormat(0, len(text), self._hunk_format)
        elif text.startswith("+"):
            self.setFormat(0, len(text), self._added_format)
        elif text.startswith("-"):
            self.setFormat(0, len(text), self._removed_format)
        elif text.startswith(("diff --git", "index ")):
            self.setFormat(0, len(text), self._meta_format)


class NativeDiffPanelWidget(QWidget):
    """Right-hand panel displaying changed files and a native syntax-highlighted diff."""

    inline_comment_requested = Signal(str, str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("reviewPane")

        self._changes: dict[str, FileChangeEntry] = {}
        self._current_file: str | None = None

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(6)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        self._header_label = QLabel("Changed Files (0)", self)
        self._header_label.setObjectName("panelTitle")
        header_row.addWidget(self._header_label)
        header_row.addStretch(1)

        self._comment_button = QPushButton("Comment on Selection -> Chat", self)
        self._comment_button.setObjectName("secondaryButton")
        self._comment_button.setToolTip(
            "Insert the selected diff lines as an inline comment into the chat prompt"
        )
        self._comment_button.setEnabled(False)
        self._comment_button.clicked.connect(self._on_comment_clicked)
        header_row.addWidget(self._comment_button)
        root_layout.addLayout(header_row)

        splitter = QSplitter(Qt.Orientation.Vertical, self)

        self._file_list = QListWidget(splitter)
        self._file_list.setObjectName("diffFileList")
        self._file_list.setAlternatingRowColors(False)
        self._file_list.currentItemChanged.connect(self._on_current_item_changed)

        self._diff_view = QPlainTextEdit(splitter)
        self._diff_view.setObjectName("diffViewer")
        self._diff_view.setReadOnly(True)
        self._diff_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._diff_view.setPlaceholderText("Select a modified file to inspect its unified diff.")

        mono_font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        mono_font.setPointSize(10)
        self._diff_view.setFont(mono_font)

        self._highlighter = DiffSyntaxHighlighter(self._diff_view.document())

        splitter.addWidget(self._file_list)
        splitter.addWidget(self._diff_view)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([140, 420])

        root_layout.addWidget(splitter, stretch=1)

    @property
    def file_list(self) -> QListWidget:
        return self._file_list

    @property
    def diff_view(self) -> QPlainTextEdit:
        return self._diff_view

    @property
    def comment_button(self) -> QPushButton:
        return self._comment_button

    @property
    def current_file_path(self) -> str | None:
        return self._current_file

    def set_changes(self, changes: dict[str, FileChangeEntry]) -> None:
        """Replace the displayed file changes while preserving current selection when possible."""
        previous_path = self._current_file
        self._changes = dict(changes)
        self._header_label.setText(f"Changed Files ({len(self._changes)})")

        self._file_list.blockSignals(True)
        try:
            self._file_list.clear()
            for path, entry in self._changes.items():
                badge = _KIND_BADGES.get(entry.kind, "[M]")
                item = QListWidgetItem(f"{badge} {path}")
                item.setData(Qt.ItemDataRole.UserRole, path)
                item.setToolTip(f"{entry.kind}: {path}")
                self._file_list.addItem(item)
        finally:
            self._file_list.blockSignals(False)

        if not self._changes:
            self._current_file = None
            self._diff_view.setPlainText("")
            self._comment_button.setEnabled(False)
            return

        if previous_path is not None and previous_path in self._changes:
            self.select_file(previous_path)
        else:
            first_path = next(iter(self._changes))
            self.select_file(first_path)

    def select_file(self, path: str) -> None:
        """Select a file by path and render its unified diff."""
        entry = self._changes.get(path)
        if entry is None:
            return
        self._current_file = path
        self._comment_button.setEnabled(True)

        self._file_list.blockSignals(True)
        try:
            for row in range(self._file_list.count()):
                item = self._file_list.item(row)
                if item is not None and item.data(Qt.ItemDataRole.UserRole) == path:
                    self._file_list.setCurrentRow(row)
                    break
        finally:
            self._file_list.blockSignals(False)

        diff_text = entry.diff
        if not diff_text:
            diff_text = f"--- a/{entry.path}\n+++ b/{entry.path}\n(no textual diff available)"
        self._diff_view.setPlainText(diff_text)

    def _on_current_item_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            self._current_file = None
            self._diff_view.setPlainText("")
            self._comment_button.setEnabled(False)
            return
        path = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(path, str) and path in self._changes:
            self.select_file(path)

    def _on_comment_clicked(self) -> None:
        if self._current_file is None:
            return

        cursor = self._diff_view.textCursor()
        doc = self._diff_view.document()

        if cursor.hasSelection():
            selected = cursor.selectedText().replace("\u2029", "\n")
            start_pos = cursor.selectionStart()
            end_pos = cursor.selectionEnd()
            start_block = doc.findBlock(start_pos)
            end_block = doc.findBlock(end_pos)
            start_line = start_block.blockNumber() + 1
            end_line = end_block.blockNumber() + 1
            if end_line > start_line and end_block.position() == end_pos:
                end_line -= 1
        else:
            block = cursor.block()
            selected = block.text()
            start_line = block.blockNumber() + 1
            end_line = start_line

        cleaned = selected.strip("\r\n")
        if not cleaned:
            return

        line_range = f"L{start_line}-L{end_line}"
        self.inline_comment_requested.emit(self._current_file, line_range, cleaned)
