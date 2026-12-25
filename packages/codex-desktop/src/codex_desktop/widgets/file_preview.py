"""Closable right-pane previews for files, read ranges, images, and captured diffs."""

from __future__ import annotations

import html
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QMouseEvent,
    QPixmap,
    QTextCharFormat,
    QTextCursor,
    QTextFormat,
)
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QScrollArea,
    QStackedWidget,
    QTabBar,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from codex_desktop.i18n import tr
from codex_desktop.theme import THEME_PALETTES, ThemeName
from codex_desktop.widgets.diff_viewer import DiffSyntaxHighlighter

_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}


@dataclass(frozen=True, slots=True)
class FilePreviewRequest:
    """Description of a file or captured diff to open in the right pane."""

    path: str
    start_line: int | None = None
    end_line: int | None = None
    diff: str | None = None
    display_name: str | None = None
    content: str | None = None


def file_display_name(path: str) -> str:
    """Extract the final path component across POSIX and Windows separators."""
    cleaned = path.rstrip("/\\")
    if not cleaned:
        return path
    return cleaned.replace("\\", "/").rsplit("/", 1)[-1]


def file_link_html(path: str) -> str:
    """Return a recognizable underlined file link for rich-text labels/browsers."""
    url = html.escape(QUrl.fromLocalFile(path).toString(), quote=True)
    name = html.escape(file_display_name(path))
    return f'<a href="{url}" style="text-decoration: underline;">📄 {name}</a>'


def local_path_from_link(link: str) -> str:
    """Convert a ``file:`` anchor back into a local path."""
    url = QUrl(link)
    return url.toLocalFile() if url.isLocalFile() else link


class MiddleClickClosingTabBar(QTabBar):
    """Tab bar emitting a close request when a tab is middle-clicked."""

    middle_click_requested = Signal(int)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.MiddleButton:
            index = self.tabAt(event.position().toPoint())
            if index >= 0:
                self.middle_click_requested.emit(index)
                event.accept()
                return
        super().mouseReleaseEvent(event)


class FilePreviewWidget(QWidget):
    """Read-only file/diff viewer with green highlighting for captured read ranges."""

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self.setObjectName("reviewPane")
        self._theme = theme
        self._request = FilePreviewRequest("")
        self._mode = "file"

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(6)
        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        self._path_label = QLabel(self)
        self._path_label.setObjectName("panelTitle")
        self._path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        header_row.addWidget(self._path_label, stretch=1)
        root.addLayout(header_row)

        self._stack = QStackedWidget(self)
        self._text_editor = QPlainTextEdit(self._stack)
        self._text_editor.setObjectName("filePreviewEditor")
        self._text_editor.setReadOnly(True)
        self._text_editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._text_editor.setFont(self._mono_font())
        self._stack.addWidget(self._text_editor)

        self._diff_editor = QPlainTextEdit(self._stack)
        self._diff_editor.setObjectName("diffViewer")
        self._diff_editor.setReadOnly(True)
        self._diff_editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._diff_editor.setFont(self._mono_font())
        self._diff_highlighter = DiffSyntaxHighlighter(self._diff_editor.document(), theme=theme)
        self._stack.addWidget(self._diff_editor)

        self._image_scroll = QScrollArea(self._stack)
        self._image_scroll.setWidgetResizable(True)
        self._image_label = QLabel(self._image_scroll)
        self._image_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._image_label.setScaledContents(False)
        self._image_scroll.setWidget(self._image_label)
        self._stack.addWidget(self._image_scroll)
        root.addWidget(self._stack, stretch=1)

    @staticmethod
    def _mono_font() -> QFont:
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        font.setPointSize(10)
        return font

    @property
    def request(self) -> FilePreviewRequest:
        return self._request

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def text_editor(self) -> QPlainTextEdit:
        return self._text_editor

    @property
    def diff_editor(self) -> QPlainTextEdit:
        return self._diff_editor

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme = theme
        self._diff_highlighter.set_theme_mode(theme)
        self._apply_read_highlight()

    def retranslate_ui(self) -> None:
        self.set_request(self._request)

    def set_request(self, request: FilePreviewRequest) -> None:
        self._request = request
        range_suffix = ""
        if request.start_line is not None and request.diff is None and request.content is None:
            range_suffix = tr(
                "preview.lines_range",
                start=request.start_line,
                end=request.end_line if request.end_line is not None else "EOF",
            )
        display_name = request.display_name or request.path
        self._path_label.setText(f"{display_name}{range_suffix}")
        self._text_editor.setExtraSelections([])

        if request.diff is not None:
            self._mode = "diff"
            self._diff_editor.setPlainText(request.diff or tr("preview.no_diff"))
            self._stack.setCurrentWidget(self._diff_editor)
            self._scroll_to_first_diff_line()
            return

        path = Path(request.path)
        if request.content is None and path.suffix.lower() in _IMAGE_EXTENSIONS and path.is_file():
            pixmap = QPixmap(str(path))
            if not pixmap.isNull():
                self._mode = "image"
                self._image_label.setPixmap(
                    pixmap.scaled(
                        1400,
                        1400,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                )
                self._stack.setCurrentWidget(self._image_scroll)
                return

        self._mode = "file"
        if request.content is not None:
            content = request.content
        else:
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                content = tr("preview.read_error", path=request.path, error=exc)
        self._text_editor.setPlainText(content)
        self._stack.setCurrentWidget(self._text_editor)
        self._apply_read_highlight()
        self._scroll_to_read_start()

    def _apply_read_highlight(self) -> None:
        request = self._request
        if request.start_line is None or request.diff is not None:
            self._text_editor.setExtraSelections([])
            return
        first = max(1, request.start_line)
        last = min(
            max(first, request.end_line or self._text_editor.blockCount()),
            self._text_editor.blockCount(),
        )
        color = QColor(THEME_PALETTES[self._theme].diff_add_fg)
        color.setAlpha(52)
        selections: list[QTextEdit.ExtraSelection] = []
        for line_number in range(first, last + 1):
            block = self._text_editor.document().findBlockByNumber(line_number - 1)
            if not block.isValid():
                continue
            char_format = QTextCharFormat()
            char_format.setBackground(color)
            char_format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            selection = QTextEdit.ExtraSelection()
            selection.format = char_format
            selection.cursor = QTextCursor(block)
            selection.cursor.clearSelection()
            selections.append(selection)
        self._text_editor.setExtraSelections(selections)

    def _scroll_to_read_start(self) -> None:
        start_line = self._request.start_line
        if start_line is None:
            self._text_editor.moveCursor(QTextCursor.MoveOperation.Start)
            return

        def _scroll() -> None:
            block = self._text_editor.document().findBlockByNumber(start_line - 1)
            if block.isValid():
                self._text_editor.setTextCursor(QTextCursor(block))
                self._text_editor.centerCursor()

        QTimer.singleShot(0, _scroll)

    def _scroll_to_first_diff_line(self) -> None:
        for block_number in range(self._diff_editor.blockCount()):
            block = self._diff_editor.document().findBlockByNumber(block_number)
            if block.text().startswith(("+", "-")) and not block.text().startswith(("+++", "---")):
                self._diff_editor.setTextCursor(QTextCursor(block))
                self._diff_editor.centerCursor()
                return
