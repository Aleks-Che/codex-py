"""Native PySide6 diff viewer with minimap scrollbar, line gutter, file stats & AI commit block."""

from __future__ import annotations

from enum import IntEnum
from html import escape as html_escape

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontDatabase,
    QFontMetrics,
    QIcon,
    QPainter,
    QPaintEvent,
    QPen,
    QPixmap,
    QResizeEvent,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
    QTextFormat,
)
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QScrollBar,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTextEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from codex_core import (
    DiffLineType,
    ParsedDiffLine,
    cluster_indices_to_blocks,
    count_diff_line_stats,
    parse_diff_lines,
)
from codex_desktop.i18n import tr
from codex_desktop.theme import THEME_PALETTES, ThemeName
from codex_protocol import FileChangeEntry

ExtraSelection = QTextEdit.ExtraSelection

_ROLE_PATH = Qt.ItemDataRole.UserRole
_ROLE_KIND = Qt.ItemDataRole.UserRole + 1
_ROLE_ADDED = Qt.ItemDataRole.UserRole + 2
_ROLE_REMOVED = Qt.ItemDataRole.UserRole + 3

_KIND_BADGE_SPEC: dict[str, tuple[str, str]] = {
    "create": ("A", "#3FB950"),
    "modify": ("M", "#E3B341"),
    "delete": ("D", "#F85149"),
    "rename": ("R", "#58A6FF"),
}

_GUTTER_RIGHT_PADDING_CHARS = 3
_SCROLLBAR_WIDTH = 21
_MAX_RENDERED_DIFF_LINES = 20_000
_MAX_RENDERED_DIFF_CHARS = 1_000_000
_MAX_RENDERED_LINE_CHARS = 4_000


class DiffViewMode(IntEnum):
    """Display mode for the native diff viewer."""

    CHANGES_ONLY = 0
    FULL_DOCUMENT = 1


def _sparkles_icon(color_hex: str = "#58A6FF", size: int = 16) -> QIcon:
    """Paint a crisp vector sparkle icon for the AI commit generator action."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color_hex), 1.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    painter.setPen(pen)
    cx, cy = size * 0.48, size * 0.52
    r = size * 0.34
    painter.drawLine(int(cx), int(cy - r), int(cx), int(cy + r))
    painter.drawLine(int(cx - r), int(cy), int(cx + r), int(cy))
    d = r * 0.45
    painter.drawLine(int(cx - d), int(cy - d), int(cx + d), int(cy + d))
    painter.drawLine(int(cx - d), int(cy + d), int(cx + d), int(cy - d))
    # Small accent star top-right
    sx, sy = size * 0.80, size * 0.22
    sr = size * 0.12
    painter.drawLine(int(sx), int(sy - sr), int(sx), int(sy + sr))
    painter.drawLine(int(sx - sr), int(sy), int(sx + sr), int(sy))
    painter.end()
    return QIcon(pix)


def _spinner_icon(angle_deg: int, color_hex: str = "#58A6FF", size: int = 16) -> QIcon:
    """Paint a small rotating arc spinner icon for active AI commit generation."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color_hex), 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    painter.setPen(pen)
    margin = 3
    painter.drawArc(
        QRect(margin, margin, size - margin * 2, size - margin * 2),
        angle_deg * 16,
        240 * 16,
    )
    painter.end()
    return QIcon(pix)


class DiffSyntaxHighlighter(QSyntaxHighlighter):
    """Syntax highlighter preserving codex-py's crisp foreground colors for unified diffs."""

    def __init__(self, parent: QTextDocument, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self._header_format = QTextCharFormat()
        self._meta_format = QTextCharFormat()
        self._hunk_format = QTextCharFormat()
        self._added_format = QTextCharFormat()
        self._removed_format = QTextCharFormat()
        self.set_theme_mode(theme)

    def set_theme_mode(self, theme: ThemeName) -> None:
        if theme == "light":
            self._header_format.setFontWeight(QFont.Weight.Bold)
            self._header_format.setForeground(QColor("#1F2328"))
            self._meta_format.setFontWeight(QFont.Weight.Bold)
            self._meta_format.setForeground(QColor("#57606A"))
            self._hunk_format.setFontWeight(QFont.Weight.Bold)
            self._hunk_format.setForeground(QColor("#0969DA"))
            self._added_format.setForeground(QColor("#1A7F37"))
            self._removed_format.setForeground(QColor("#CF222E"))
        else:
            self._header_format.setFontWeight(QFont.Weight.Bold)
            self._header_format.setForeground(QColor("#e2e8f0"))
            self._meta_format.setFontWeight(QFont.Weight.Bold)
            self._meta_format.setForeground(QColor("#94a3b8"))
            self._hunk_format.setFontWeight(QFont.Weight.Bold)
            self._hunk_format.setForeground(QColor("#38bdf8"))
            self._added_format.setForeground(QColor("#4ade80"))
            self._removed_format.setForeground(QColor("#f87171"))
        self.rehighlight()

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


class _DiffScrollBar(QScrollBar):
    """Minimap-style vertical scrollbar (red deletions on left, green additions on right)."""

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(Qt.Orientation.Vertical, parent)
        self.setObjectName("diffMinimapScrollBar")
        self._deletion_blocks: list[tuple[float, float]] = []
        self._addition_blocks: list[tuple[float, float]] = []
        self._theme: ThemeName = theme
        self.setFixedWidth(_SCROLLBAR_WIDTH)

    @property
    def deletion_blocks(self) -> list[tuple[float, float]]:
        return list(self._deletion_blocks)

    @property
    def addition_blocks(self) -> list[tuple[float, float]]:
        return list(self._addition_blocks)

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme = theme
        self.update()

    def sizeHint(self) -> QSize:
        return QSize(_SCROLLBAR_WIDTH, super().sizeHint().height())

    def minimumSizeHint(self) -> QSize:
        return QSize(_SCROLLBAR_WIDTH, super().minimumSizeHint().height())

    def set_diff_blocks(
        self,
        deletions: list[tuple[float, float]],
        additions: list[tuple[float, float]],
    ) -> None:
        self._deletion_blocks = [
            (max(0.0, min(1.0, float(s))), max(0.0, min(1.0, float(e)))) for s, e in deletions
        ]
        self._addition_blocks = [
            (max(0.0, min(1.0, float(s))), max(0.0, min(1.0, float(e)))) for s, e in additions
        ]
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.contentsRect()

        if self._theme == "light":
            bg = QColor(240, 243, 246, 230)
            divider = QColor(208, 215, 222, 220)
            thumb_col = QColor(110, 119, 129, 110)
            del_col = QColor(207, 34, 46, 220)
            add_col = QColor(26, 127, 55, 220)
        else:
            bg = QColor(11, 15, 20, 215)
            divider = QColor(48, 54, 61, 210)
            thumb_col = QColor(177, 186, 196, 120)
            del_col = QColor(248, 113, 113, 230)
            add_col = QColor(74, 222, 128, 230)

        painter.fillRect(rect, bg)

        half_w = rect.width() // 2
        left_rect = QRect(rect.left(), rect.top(), half_w, rect.height())
        right_rect = QRect(
            rect.left() + half_w + 1,
            rect.top(),
            rect.width() - half_w - 1,
            rect.height(),
        )
        divider_x = rect.left() + half_w

        pad = 3
        usable_top = rect.top() + pad
        usable_height = rect.height() - 2 * pad
        if usable_height <= 0:
            painter.end()
            return

        for start, end in self._deletion_blocks:
            y_start = int(usable_top + start * usable_height)
            y_end = int(usable_top + end * usable_height)
            block_h = max(y_end - y_start, 3)
            painter.fillRect(left_rect.left(), y_start, left_rect.width(), block_h, del_col)

        for start, end in self._addition_blocks:
            y_start = int(usable_top + start * usable_height)
            y_end = int(usable_top + end * usable_height)
            block_h = max(y_end - y_start, 3)
            painter.fillRect(right_rect.left(), y_start, right_rect.width(), block_h, add_col)

        painter.fillRect(divider_x, rect.top(), 1, rect.height(), divider)

        thumb_rect = self._compute_thumb_rect(rect, pad)
        if not thumb_rect.isNull() and thumb_rect.isValid():
            painter.fillRect(thumb_rect, thumb_col)

        painter.end()

    def _compute_thumb_rect(self, rect: QRect, pad: int) -> QRect:
        slider_min = self.minimum()
        slider_max = self.maximum()
        slider_range = slider_max - slider_min
        usable_height = rect.height() - 2 * pad
        if usable_height <= 0 or slider_range <= 0:
            return QRect()
        page_step = max(1, self.pageStep())
        thumb_height = max(
            24,
            min(
                int(page_step / (page_step + slider_range) * usable_height),
                usable_height,
            ),
        )
        if thumb_height >= usable_height:
            return QRect(rect.left(), rect.top() + pad, rect.width(), thumb_height)
        travel = usable_height - thumb_height
        value = max(slider_min, min(slider_max, self.value()))
        offset = int((value - slider_min) / slider_range * travel)
        return QRect(rect.left(), rect.top() + pad + offset, rect.width(), thumb_height)


class _LineNumberArea(QWidget):
    """Left gutter painting actual file line numbers for every diff row."""

    def __init__(self, editor: _DiffCodeEditor) -> None:
        super().__init__(editor)
        self._editor = editor

    def sizeHint(self) -> QSize:
        return QSize(self._editor.gutter_width(), 0)

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        palette = THEME_PALETTES[self._editor.theme_mode]
        painter.fillRect(event.rect(), QColor(palette.bg_code))
        # Subtle right separator line between gutter and code
        painter.fillRect(
            self.width() - 1,
            event.rect().top(),
            1,
            event.rect().height(),
            QColor(palette.border_subtle),
        )

        block = self._editor.firstVisibleBlock()
        top = round(
            self._editor.blockBoundingGeometry(block).translated(self._editor.contentOffset()).top()
        )
        bottom = top + round(self._editor.blockBoundingRect(block).height())
        fm = self._editor.fontMetrics()
        number_width = max(0, self.width() - fm.horizontalAdvance("9") - 4)
        line_info = self._editor.line_info
        fg = QColor(palette.fg_muted)
        painter.setFont(self._editor.font())

        while block.isValid() and top <= event.rect().bottom():
            if block.isVisible() and bottom >= event.rect().top():
                block_num = block.blockNumber()
                line_number = (
                    line_info[block_num].line_number if block_num < len(line_info) else None
                )
                if line_number is not None:
                    painter.setPen(fg)
                    painter.drawText(
                        0,
                        top,
                        number_width,
                        fm.height(),
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                        str(line_number),
                    )
            block = block.next()
            top = bottom
            bottom = top + round(self._editor.blockBoundingRect(block).height())
        painter.end()


class _DiffCodeEditor(QPlainTextEdit):
    """Native monospace diff editor with real file line-number gutter & minimap scrollbar."""

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self.setObjectName("diffViewer")
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)

        mono_font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        mono_font.setPointSize(10)
        self.setFont(mono_font)
        self.setTabStopDistance(40)

        self._theme: ThemeName = theme
        self._line_info: list[ParsedDiffLine] = []
        self._line_number_area = _LineNumberArea(self)
        self._diff_scrollbar = _DiffScrollBar(self, theme=theme)
        self.setVerticalScrollBar(self._diff_scrollbar)
        self._highlighter = DiffSyntaxHighlighter(self.document(), theme=theme)

        self.blockCountChanged.connect(self._update_gutter_width)
        self.updateRequest.connect(self._update_line_number_area)
        self._update_gutter_width()

    @property
    def theme_mode(self) -> ThemeName:
        return self._theme

    @property
    def line_info(self) -> list[ParsedDiffLine]:
        return self._line_info

    @property
    def minimap_scrollbar(self) -> _DiffScrollBar:
        return self._diff_scrollbar

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme = theme
        self._highlighter.set_theme_mode(theme)
        self._diff_scrollbar.set_theme_mode(theme)
        self._apply_row_backgrounds(self._line_info)
        self._line_number_area.update()

    def gutter_width(self) -> int:
        max_block = max(self.blockCount(), 1)
        max_line = max(
            (info.line_number for info in self._line_info if info.line_number is not None),
            default=0,
        )
        digits = max(2, len(str(max(max_block, max_line))))
        fm = self.fontMetrics()
        return fm.horizontalAdvance("9") * (digits + _GUTTER_RIGHT_PADDING_CHARS) + 4

    def set_parsed_diff(self, line_info: list[ParsedDiffLine]) -> None:
        self._line_info = list(line_info)
        self.setPlainText("\n".join(item.text for item in self._line_info))
        self._update_gutter_width()
        self._apply_row_backgrounds(self._line_info)
        self._update_minimap_markers(self._line_info)

    def clear_diff(self) -> None:
        self._line_info = []
        self.setPlainText("")
        self.setExtraSelections([])
        self._diff_scrollbar.set_diff_blocks([], [])
        self._update_gutter_width()

    def scroll_to_first_change(self) -> int | None:
        """Scroll and center the first added or removed diff line in the viewport."""
        target_idx: int | None = None
        for idx, info in enumerate(self._line_info):
            if info.line_type in (DiffLineType.ADDITION, DiffLineType.DELETION):
                target_idx = idx
                break
        if target_idx is None:
            return None

        def _do_scroll(line_idx: int = target_idx) -> None:
            block = self.document().findBlockByNumber(line_idx)
            if not block.isValid():
                return
            cursor = QTextCursor(block)
            self.setTextCursor(cursor)
            self.centerCursor()

        QTimer.singleShot(0, _do_scroll)
        return target_idx

    def _apply_row_backgrounds(self, line_info: list[ParsedDiffLine]) -> None:
        if self._theme == "light":
            add_bg = QColor(26, 127, 55, 24)
            del_bg = QColor(207, 34, 46, 24)
            hunk_bg = QColor(9, 105, 218, 18)
        else:
            add_bg = QColor(34, 197, 94, 28)
            del_bg = QColor(239, 68, 68, 28)
            hunk_bg = QColor(56, 189, 248, 20)

        doc = self.document()
        selections: list[ExtraSelection] = []
        for idx, info in enumerate(line_info):
            if info.line_type == DiffLineType.ADDITION:
                bg = add_bg
            elif info.line_type == DiffLineType.DELETION:
                bg = del_bg
            elif info.line_type == DiffLineType.HUNK:
                bg = hunk_bg
            else:
                continue
            block = doc.findBlockByNumber(idx)
            if not block.isValid():
                continue
            sel = ExtraSelection()
            fmt = QTextCharFormat()
            fmt.setBackground(bg)
            fmt.setProperty(QTextFormat.Property.FullWidthSelection, True)
            sel.format = fmt
            cursor = QTextCursor(block)
            cursor.clearSelection()
            sel.cursor = cursor
            selections.append(sel)
        self.setExtraSelections(selections)

    def _update_minimap_markers(self, line_info: list[ParsedDiffLine]) -> None:
        total = len(line_info)
        if total == 0:
            self._diff_scrollbar.set_diff_blocks([], [])
            return
        del_indices = [
            i for i, info in enumerate(line_info) if info.line_type == DiffLineType.DELETION
        ]
        add_indices = [
            i for i, info in enumerate(line_info) if info.line_type == DiffLineType.ADDITION
        ]
        if not del_indices and not add_indices:
            self._diff_scrollbar.set_diff_blocks([], [])
            return
        self._diff_scrollbar.set_diff_blocks(
            cluster_indices_to_blocks(del_indices, total),
            cluster_indices_to_blocks(add_indices, total),
        )

    def _update_gutter_width(self, _new_block_count: int = 0) -> None:
        self.setViewportMargins(self.gutter_width(), 0, 0, 0)

    def _update_line_number_area(self, rect: QRect, dy: int) -> None:
        if dy:
            self._line_number_area.scroll(0, dy)
        else:
            self._line_number_area.update(
                0,
                rect.y(),
                self._line_number_area.width(),
                rect.height(),
            )
        if rect.contains(self.viewport().rect()):
            self._update_gutter_width()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        cr = self.contentsRect()
        self._line_number_area.setGeometry(cr.left(), cr.top(), self.gutter_width(), cr.height())


class _ChangedFileDelegate(QStyledItemDelegate):
    """Paints each changed file row: status badge | elided path | [-removed | +added] columns."""

    ROW_HEIGHT = 26
    BADGE_SIZE = 16
    MARGIN = 6
    STATS_GAP = 10

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self._theme: ThemeName = theme
        self._del_col_width: int = 0
        self._add_col_width: int = 0

    @staticmethod
    def stats_font() -> QFont:
        font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        font.setPointSize(9)
        return font

    def set_theme_mode(self, theme: ThemeName) -> None:
        self._theme = theme

    def set_column_widths(self, del_col_width: int, add_col_width: int) -> None:
        """Set fixed per-column pixel widths for aligned left ``-removed`` and right ``+added``."""
        self._del_col_width = max(0, del_col_width)
        self._add_col_width = max(0, add_col_width)

    @property
    def del_col_width(self) -> int:
        return self._del_col_width

    @property
    def add_col_width(self) -> int:
        return self._add_col_width

    def compute_stat_column_rects(
        self,
        rect: QRect,
        del_text: str,
        add_text: str,
    ) -> tuple[QRect, QRect, int]:
        """Compute fixed left (deletions) and right (additions) column rects for a row.

        Returns ``(del_rect, add_rect, total_stats_w)``. When there are no stats to display
        across the list and in this row, returns two empty rects and ``0``.
        """
        stats_fm = QFontMetrics(self.stats_font())
        min_col = stats_fm.horizontalAdvance("-99")
        has_any_stats = (
            self._del_col_width > 0
            or self._add_col_width > 0
            or bool(del_text)
            or bool(add_text)
        )
        if not has_any_stats:
            return QRect(), QRect(), 0

        del_col_w = max(
            self._del_col_width,
            stats_fm.horizontalAdvance(del_text) if del_text else 0,
            min_col,
        )
        add_col_w = max(
            self._add_col_width,
            stats_fm.horizontalAdvance(add_text) if add_text else 0,
            min_col,
        )
        total_stats_w = del_col_w + self.STATS_GAP + add_col_w
        right_edge = rect.right() - self.MARGIN
        add_x = right_edge - add_col_w
        del_x = add_x - self.STATS_GAP - del_col_w
        return (
            QRect(del_x, rect.top(), del_col_w, rect.height()),
            QRect(add_x, rect.top(), add_col_w, rect.height()),
            total_stats_w,
        )

    def sizeHint(
        self,
        option: QStyleOptionViewItem,
        index: QModelIndex | QPersistentModelIndex,
    ) -> QSize:
        del index
        return QSize(option.rect.width(), self.ROW_HEIGHT)

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: QModelIndex | QPersistentModelIndex,
    ) -> None:
        path = index.data(_ROLE_PATH)
        if not isinstance(path, str):
            super().paint(painter, option, index)
            return

        kind = str(index.data(_ROLE_KIND) or "modify")
        raw_added = index.data(_ROLE_ADDED)
        raw_removed = index.data(_ROLE_REMOVED)
        added = raw_added if isinstance(raw_added, int) else 0
        removed = raw_removed if isinstance(raw_removed, int) else 0

        palette = THEME_PALETTES[self._theme]
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = option.rect

        # Row background
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(rect, QColor(palette.bg_selected))
        elif option.state & QStyle.StateFlag.State_MouseOver:
            painter.fillRect(rect, QColor(palette.bg_hover))

        x = rect.left() + self.MARGIN
        badge_y = rect.top() + (rect.height() - self.BADGE_SIZE) // 2

        # Status badge (A/M/D/R)
        letter, badge_hex = _KIND_BADGE_SPEC.get(kind, ("M", "#E3B341"))
        badge_rect = QRect(x, badge_y, self.BADGE_SIZE, self.BADGE_SIZE)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(QColor(badge_hex)))
        painter.drawRoundedRect(badge_rect, 3, 3)

        badge_font = QFont(option.font)
        badge_font.setPointSize(8)
        badge_font.setBold(True)
        painter.setFont(badge_font)
        painter.setPen(QColor("#FFFFFF"))
        painter.drawText(badge_rect, Qt.AlignmentFlag.AlignCenter, letter)

        # Two strict right-aligned columns matching the diff scrollbar below:
        #   Left column:  deletions (-removed, red)
        #   Right column: additions (+added, green)
        stats_font = self.stats_font()
        del_text = f"-{removed}" if removed > 0 else ""
        add_text = f"+{added}" if added > 0 else ""
        del_rect, add_rect, total_stats_w = self.compute_stat_column_rects(
            rect,
            del_text,
            add_text,
        )

        if total_stats_w > 0:
            divider_x = add_rect.left() - self.STATS_GAP // 2

            divider_color = QColor(palette.border_subtle)
            divider_color.setAlpha(110)
            painter.setPen(divider_color)
            painter.drawLine(divider_x, rect.top() + 5, divider_x, rect.bottom() - 5)

            painter.setFont(stats_font)
            if del_text:
                painter.setPen(QColor(palette.diff_del_fg))
                painter.drawText(
                    del_rect,
                    Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                    del_text,
                )
            if add_text:
                painter.setPen(QColor(palette.diff_add_fg))
                painter.drawText(
                    add_rect,
                    Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                    add_text,
                )

        # File path
        path_x = x + self.BADGE_SIZE + self.MARGIN
        reserved_right = (total_stats_w + self.MARGIN * 2) if total_stats_w > 0 else self.MARGIN
        path_w = max(0, rect.right() - path_x - reserved_right)
        path_rect = QRect(path_x, rect.top(), path_w, rect.height())

        path_font = QFont(option.font)
        path_font.setPointSize(9)
        painter.setFont(path_font)
        if kind == "create":
            path_color = QColor(palette.diff_add_fg)
        elif kind == "delete":
            path_color = QColor(palette.diff_del_fg)
        else:
            path_color = QColor(palette.fg_primary)
        painter.setPen(path_color)
        path_fm = QFontMetrics(path_font)
        elided = path_fm.elidedText(path, Qt.TextElideMode.ElideMiddle, path_rect.width())
        painter.drawText(
            path_rect,
            Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            elided,
        )
        painter.restore()


class NativeDiffPanelWidget(QWidget):
    """Right-hand panel displaying changed files (+A/-D), human-friendly diff, and AI Git Commit."""

    inline_comment_requested = Signal(str, str, str)
    file_selected = Signal(str)
    refresh_git_requested = Signal()
    generate_commit_requested = Signal()
    commit_requested = Signal(str, str)

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self.setObjectName("reviewPane")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        self._theme: ThemeName = theme
        self._changes: dict[str, FileChangeEntry] = {}
        self._line_stats: dict[str, tuple[int, int]] = {}
        self._diff_pairs: dict[str, tuple[str, str]] = {}
        self._current_file: str | None = None
        self._view_mode: DiffViewMode = DiffViewMode.FULL_DOCUMENT
        self._git_available: bool = False
        self._commit_busy: bool = False
        self._commit_status_is_default: bool = False
        self._override_file_count: int | None = None
        self._spinner_angle: int = 0

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(6)

        # Header: Changed Files (N) + total (+A -D) + Refresh + Comment button
        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(6)

        self._header_label = QLabel(tr("diff.header", count=0), self)
        self._header_label.setObjectName("panelTitle")
        header_row.addWidget(self._header_label)

        self._total_stats_label = QLabel("", self)
        self._total_stats_label.setObjectName("diffTotalStats")
        self._total_stats_label.setTextFormat(Qt.TextFormat.RichText)
        self._total_stats_label.setToolTip(tr("diff.total_stats_tooltip"))
        self._total_stats_label.hide()
        header_row.addWidget(self._total_stats_label)

        header_row.addStretch(1)

        self._refresh_button = QPushButton("↻", self)
        self._refresh_button.setObjectName("projectActionButton")
        self._refresh_button.setFixedWidth(26)
        self._refresh_button.setToolTip(tr("diff.refresh_tooltip"))
        self._refresh_button.clicked.connect(self.refresh_git_requested.emit)
        header_row.addWidget(self._refresh_button)

        self._comment_button = QPushButton(tr("diff.comment_btn"), self)
        self._comment_button.setObjectName("projectActionButton")
        self._comment_button.setToolTip(tr("diff.comment_tooltip"))
        self._comment_button.setEnabled(False)
        self._comment_button.clicked.connect(self._on_comment_clicked)
        header_row.addWidget(self._comment_button)
        root_layout.addLayout(header_row)

        splitter = QSplitter(Qt.Orientation.Vertical, self)

        # File list with custom delegate showing per-file +added / -removed
        self._file_list = QListWidget(splitter)
        self._file_list.setObjectName("diffFileList")
        self._file_list.setAlternatingRowColors(False)
        self._file_delegate = _ChangedFileDelegate(self._file_list, theme=theme)
        self._file_list.setItemDelegate(self._file_delegate)
        self._file_list.currentItemChanged.connect(self._on_current_item_changed)
        self._file_list.itemClicked.connect(self._on_item_clicked)

        # Full-document human-friendly diff view directly in splitter
        self._diff_view = _DiffCodeEditor(splitter, theme=theme)
        self._diff_view.setPlaceholderText(tr("diff.placeholder_select"))

        splitter.addWidget(self._file_list)
        splitter.addWidget(self._diff_view)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([145, 360])
        root_layout.addWidget(splitter, stretch=1)

        # Sticky collapsible Git Commit block (with AI Commit Generator from git-py)
        self._commit_frame = QFrame(self)
        self._commit_frame.setObjectName("commitBlock")
        commit_outer = QVBoxLayout(self._commit_frame)
        commit_outer.setContentsMargins(8, 6, 8, 8)
        commit_outer.setSpacing(6)

        commit_hdr = QHBoxLayout()
        commit_hdr.setContentsMargins(0, 0, 0, 0)
        commit_hdr.setSpacing(6)

        self._commit_toggle = QToolButton(self._commit_frame)
        self._commit_toggle.setObjectName("commitToggleButton")
        self._commit_toggle.setCheckable(True)
        self._commit_toggle.setChecked(True)
        self._commit_toggle.setArrowType(Qt.ArrowType.DownArrow)
        self._commit_toggle.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self._commit_toggle.setText(tr("diff.commit.toggle"))
        self._commit_toggle.toggled.connect(self._on_commit_block_toggled)
        commit_hdr.addWidget(self._commit_toggle)

        self._commit_branch_label = QLabel("", self._commit_frame)
        self._commit_branch_label.setProperty("muted", True)
        commit_hdr.addWidget(self._commit_branch_label)
        commit_hdr.addStretch(1)
        commit_outer.addLayout(commit_hdr)

        self._commit_body = QWidget(self._commit_frame)
        body_layout = QVBoxLayout(self._commit_body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(5)

        self._commit_summary_edit = QLineEdit(self._commit_body)
        self._commit_summary_edit.setObjectName("commitSummaryEdit")
        self._commit_summary_edit.setPlaceholderText(tr("diff.commit.summary_placeholder"))
        self._commit_summary_edit.setClearButtonEnabled(True)
        self._generate_commit_action = self._commit_summary_edit.addAction(
            _sparkles_icon(),
            QLineEdit.ActionPosition.TrailingPosition,
        )
        self._generate_commit_action.setText(tr("diff.commit.generate_action"))
        self._generate_commit_action.setToolTip(tr("diff.commit.generate_tooltip"))
        self._generate_commit_action.triggered.connect(self._on_generate_commit_clicked)
        self._commit_summary_edit.textChanged.connect(self._refresh_commit_button_state)
        body_layout.addWidget(self._commit_summary_edit)

        self._commit_description_edit = QPlainTextEdit(self._commit_body)
        self._commit_description_edit.setObjectName("commitDescriptionEdit")
        self._commit_description_edit.setPlaceholderText(tr("diff.commit.description_placeholder"))
        self._commit_description_edit.setTabChangesFocus(True)
        self._commit_description_edit.setMaximumHeight(82)
        self._commit_description_edit.textChanged.connect(self._refresh_commit_button_state)
        body_layout.addWidget(self._commit_description_edit)

        self._commit_status_label = QLabel("", self._commit_body)
        self._commit_status_label.setObjectName("commitStatusLabel")
        self._commit_status_label.setWordWrap(True)
        self._commit_status_label.setProperty("muted", True)
        self._commit_status_label.hide()
        body_layout.addWidget(self._commit_status_label)

        commit_btn_row = QHBoxLayout()
        commit_btn_row.setContentsMargins(0, 0, 0, 0)
        commit_btn_row.setSpacing(6)

        self._generate_commit_btn = QPushButton(tr("diff.commit.ai_btn"), self._commit_body)
        self._generate_commit_btn.setObjectName("projectActionButton")
        self._generate_commit_btn.setToolTip(tr("diff.commit.ai_btn_tooltip"))
        self._generate_commit_btn.clicked.connect(self._on_generate_commit_clicked)
        commit_btn_row.addWidget(self._generate_commit_btn)

        self._commit_button = QPushButton(tr("diff.commit.btn"), self._commit_body)
        self._commit_button.setObjectName("approveButton")
        self._commit_button.setEnabled(False)
        self._commit_button.clicked.connect(self._on_commit_clicked)
        commit_btn_row.addWidget(self._commit_button, stretch=1)
        body_layout.addLayout(commit_btn_row)

        commit_outer.addWidget(self._commit_body)
        root_layout.addWidget(self._commit_frame)

        self._spinner_timer = QTimer(self)
        self._spinner_timer.setInterval(80)
        self._spinner_timer.timeout.connect(self._tick_spinner)
        self._refresh_commit_button_state()

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def file_list(self) -> QListWidget:
        return self._file_list

    @property
    def diff_view(self) -> _DiffCodeEditor:
        return self._diff_view

    @property
    def comment_button(self) -> QPushButton:
        return self._comment_button

    @property
    def total_stats_label(self) -> QLabel:
        return self._total_stats_label

    @property
    def commit_summary_edit(self) -> QLineEdit:
        return self._commit_summary_edit

    @property
    def commit_description_edit(self) -> QPlainTextEdit:
        return self._commit_description_edit

    @property
    def commit_button(self) -> QPushButton:
        return self._commit_button

    @property
    def generate_commit_button(self) -> QPushButton:
        return self._generate_commit_btn

    @property
    def commit_status_label(self) -> QLabel:
        return self._commit_status_label

    @property
    def current_file_path(self) -> str | None:
        return self._current_file

    @property
    def view_mode(self) -> DiffViewMode:
        return self._view_mode

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def retranslate_ui(self) -> None:
        """Refresh all user-facing strings for the active desktop UI language."""
        self._header_label.setText(tr("diff.header", count=len(self._changes)))
        self._total_stats_label.setToolTip(tr("diff.total_stats_tooltip"))
        self._refresh_button.setToolTip(tr("diff.refresh_tooltip"))
        self._comment_button.setText(tr("diff.comment_btn"))
        self._comment_button.setToolTip(tr("diff.comment_tooltip"))
        self._commit_toggle.setText(tr("diff.commit.toggle"))
        self._commit_summary_edit.setPlaceholderText(tr("diff.commit.summary_placeholder"))
        self._generate_commit_action.setText(tr("diff.commit.generate_action"))
        self._generate_commit_action.setToolTip(tr("diff.commit.generate_tooltip"))
        self._commit_description_edit.setPlaceholderText(tr("diff.commit.description_placeholder"))
        self._generate_commit_btn.setText(tr("diff.commit.ai_btn"))
        self._generate_commit_btn.setToolTip(tr("diff.commit.ai_btn_tooltip"))
        if self._commit_busy and self._commit_status_is_default:
            self._commit_status_label.setText(tr("diff.commit.generating_default"))
        self._refresh_commit_button_state()
        if self._current_file is not None:
            self._render_current_diff(auto_scroll=False)
        else:
            self._diff_view.setPlaceholderText(tr("diff.placeholder_select"))

    def set_theme_mode(self, theme: ThemeName) -> None:
        """Update diff editor, gutter, scrollbar minimap, and file delegate colors."""
        self._theme = theme
        self._diff_view.set_theme_mode(theme)
        self._file_delegate.set_theme_mode(theme)
        self._file_list.viewport().update()
        self._refresh_total_stats_label()
        if not self._commit_busy:
            accent = THEME_PALETTES[theme].accent_primary
            self._generate_commit_action.setIcon(_sparkles_icon(accent))

    def set_view_mode(self, mode: DiffViewMode) -> None:
        """Switch between ``CHANGES_ONLY`` and ``FULL_DOCUMENT`` and re-render."""
        if mode == self._view_mode:
            return
        self._view_mode = mode
        if self._current_file is not None:
            self._render_current_diff(auto_scroll=True)

    def set_changes(
        self,
        changes: dict[str, FileChangeEntry],
        *,
        line_stats: dict[str, tuple[int, int]] | None = None,
        diff_pairs: dict[str, tuple[str, str]] | None = None,
    ) -> None:
        """Replace displayed file changes, computing per-file & total ``+added/-removed``."""
        previous_path = self._current_file
        self._changes = dict(changes)
        self._line_stats = {}
        self._diff_pairs = dict(diff_pairs) if diff_pairs is not None else {}

        for path, entry in self._changes.items():
            if line_stats is not None and path in line_stats:
                self._line_stats[path] = line_stats[path]
            else:
                self._line_stats[path] = count_diff_line_stats(entry.diff)

        # Compute uniform two-column widths across all files so left (-removed)
        # and right (+added) numbers stay strictly aligned vertically.
        max_added = max((a for a, _ in self._line_stats.values()), default=0)
        max_removed = max((r for _, r in self._line_stats.values()), default=0)
        if max_added > 0 or max_removed > 0:
            fm = QFontMetrics(self._file_delegate.stats_font())
            min_col = fm.horizontalAdvance("-99")
            del_col_w = max(
                min_col,
                fm.horizontalAdvance(f"-{max_removed}") if max_removed > 0 else 0,
            )
            add_col_w = max(
                min_col,
                fm.horizontalAdvance(f"+{max_added}") if max_added > 0 else 0,
            )
            self._file_delegate.set_column_widths(del_col_w, add_col_w)
        else:
            self._file_delegate.set_column_widths(0, 0)

        self._override_file_count = None
        self._header_label.setText(tr("diff.header", count=len(self._changes)))
        self._refresh_total_stats_label()

        self._file_list.blockSignals(True)
        try:
            self._file_list.clear()
            for path, entry in self._changes.items():
                added, removed = self._line_stats.get(path, (0, 0))
                item = QListWidgetItem(path)
                item.setData(_ROLE_PATH, path)
                item.setData(_ROLE_KIND, entry.kind)
                item.setData(_ROLE_ADDED, added)
                item.setData(_ROLE_REMOVED, removed)
                stats_tip = f" (-{removed} / +{added})" if (added or removed) else ""
                item.setToolTip(f"{entry.kind}: {path}{stats_tip}")
                self._file_list.addItem(item)
        finally:
            self._file_list.blockSignals(False)

        self._refresh_commit_button_state()

        if not self._changes:
            self._current_file = None
            self._diff_view.clear_diff()
            self._diff_view.setPlaceholderText(tr("diff.placeholder_select"))
            self._comment_button.setEnabled(False)
            return

        if previous_path is not None and previous_path in self._changes:
            self.select_file(previous_path, emit_signal=False)
        else:
            first_path = next(iter(self._changes))
            self.select_file(first_path, emit_signal=True)

    def set_file_diff_pair(
        self,
        path: str,
        changes_only_diff: str,
        full_document_diff: str,
    ) -> None:
        """Cache and display ``(changes_only, full_document)`` diff variants for ``path``."""
        self._diff_pairs[path] = (changes_only_diff, full_document_diff)
        if path in self._changes and not self._changes[path].diff and changes_only_diff:
            self._changes[path] = self._changes[path].model_copy(update={"diff": changes_only_diff})
        if self._current_file == path:
            self._render_current_diff(auto_scroll=True)

    def select_file(self, path: str, *, emit_signal: bool = True) -> None:
        """Select a file by path, render its clean diff, and auto-scroll to the first change."""
        entry = self._changes.get(path)
        if entry is None:
            return
        self._current_file = path
        self._comment_button.setEnabled(True)

        self._file_list.blockSignals(True)
        try:
            for row in range(self._file_list.count()):
                item = self._file_list.item(row)
                if item is not None and item.data(_ROLE_PATH) == path:
                    self._file_list.setCurrentRow(row)
                    break
        finally:
            self._file_list.blockSignals(False)

        self._render_current_diff(auto_scroll=True)
        if emit_signal:
            self.file_selected.emit(path)

    def set_git_commit_available(
        self,
        available: bool,
        *,
        branch: str = "",
        file_count: int | None = None,
    ) -> None:
        """Enable/disable the sticky Git Commit block based on repository availability."""
        self._git_available = available
        self._override_file_count = file_count
        self._commit_frame.setVisible(available)
        self._commit_branch_label.setText(f"[{branch}]" if branch else "")
        self._refresh_commit_button_state(override_file_count=file_count)

    def set_commit_generating(self, busy: bool, status_text: str = "") -> None:
        """Toggle busy spinner while AI commit message generation is running."""
        self._commit_busy = busy
        if busy:
            self._spinner_timer.start()
            self._tick_spinner()
            use_default = not status_text
            self.set_commit_status(status_text or tr("diff.commit.generating_default"))
            self._commit_status_is_default = use_default
        else:
            self._spinner_timer.stop()
            self._commit_status_is_default = False
            accent = THEME_PALETTES[self._theme].accent_primary
            self._generate_commit_action.setIcon(_sparkles_icon(accent))
            if status_text:
                self.set_commit_status(status_text)
            else:
                self._commit_status_label.hide()
        self._refresh_commit_button_state()

    def set_commit_message(self, summary: str, description: str) -> None:
        """Populate commit summary and description inputs (e.g. from AI generation)."""
        self._commit_summary_edit.setText(summary)
        self._commit_description_edit.setPlainText(description)
        self._refresh_commit_button_state()

    def set_commit_status(self, text: str, *, is_error: bool = False) -> None:
        """Display status or error feedback inside the commit block."""
        self._commit_status_is_default = False
        cleaned = text.strip()
        if not cleaned:
            self._commit_status_label.hide()
            return
        palette = THEME_PALETTES[self._theme]
        color = palette.status_error_fg if is_error else palette.fg_muted
        self._commit_status_label.setStyleSheet(f"color: {color}; font-size: 11px;")
        self._commit_status_label.setText(cleaned)
        self._commit_status_label.show()

    def clear_commit_inputs(self) -> None:
        """Clear commit summary and description after a successful commit."""
        self._commit_summary_edit.clear()
        self._commit_description_edit.clear()
        self._refresh_commit_button_state()

    # ------------------------------------------------------------------
    # Internal rendering & slots
    # ------------------------------------------------------------------

    def _refresh_total_stats_label(self) -> None:
        total_added = sum(a for a, _ in self._line_stats.values())
        total_removed = sum(r for _, r in self._line_stats.values())
        if total_added == 0 and total_removed == 0:
            self._total_stats_label.hide()
            self._total_stats_label.setText("")
            return
        palette = THEME_PALETTES[self._theme]
        self._total_stats_label.setText(
            f'<span style="color: {html_escape(palette.diff_del_fg)}; font-weight: 600;">'
            f"-{total_removed}</span> "
            f'<span style="color: {html_escape(palette.diff_add_fg)}; font-weight: 600;">'
            f"+{total_added}</span>"
        )
        self._total_stats_label.show()

    def _render_current_diff(self, *, auto_scroll: bool) -> None:
        if self._current_file is None:
            self._diff_view.clear_diff()
            self._diff_view.setPlaceholderText(tr("diff.placeholder_select"))
            return
        entry = self._changes.get(self._current_file)
        if entry is None:
            self._diff_view.clear_diff()
            self._diff_view.setPlaceholderText(tr("diff.placeholder_select"))
            return

        pair = self._diff_pairs.get(self._current_file)
        if pair is not None:
            short_diff, full_diff = pair
            raw_text = (
                (full_diff or short_diff)
                if self._view_mode == DiffViewMode.FULL_DOCUMENT
                else (short_diff or full_diff)
            )
        else:
            raw_text = entry.diff

        if not raw_text or not raw_text.strip():
            self._diff_view.clear_diff()
            self._diff_view.setPlaceholderText(tr("diff.placeholder_no_diff"))
            return

        self._diff_view.setPlaceholderText("")
        truncated_chars = len(raw_text) > _MAX_RENDERED_DIFF_CHARS
        text = raw_text
        if truncated_chars:
            prefix = text[:_MAX_RENDERED_DIFF_CHARS]
            text = prefix.rsplit("\n", 1)[0] if "\n" in prefix else ""

        lines = text.split("\n", _MAX_RENDERED_DIFF_LINES + 1)
        if len(lines) > _MAX_RENDERED_DIFF_LINES:
            total = text.count("\n") + 1
            lines = lines[:_MAX_RENDERED_DIFF_LINES]
            lines.append(
                tr("diff.truncated_lines", shown=_MAX_RENDERED_DIFF_LINES, total=total)
            )
        if truncated_chars:
            lines.append(tr("diff.truncated_large"))

        parsed = parse_diff_lines("\n".join(lines))
        # Drop redundant file-level diff headers (diff --git, index, ---, +++, modes, etc.)
        kept: list[ParsedDiffLine] = []
        for parsed_line in parsed:
            if parsed_line.line_type == DiffLineType.HEADER:
                continue
            if len(parsed_line.text) > _MAX_RENDERED_LINE_CHARS:
                kept.append(
                    ParsedDiffLine(
                        line_type=DiffLineType.CONTEXT,
                        text=tr("diff.truncated_line"),
                        line_number=None,
                    )
                )
            else:
                kept.append(parsed_line)

        self._diff_view.set_parsed_diff(kept)
        if auto_scroll:
            self._diff_view.scroll_to_first_change()

    def _on_current_item_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            self._current_file = None
            self._diff_view.clear_diff()
            self._diff_view.setPlaceholderText(tr("diff.placeholder_select"))
            self._comment_button.setEnabled(False)
            return
        path = current.data(_ROLE_PATH)
        if isinstance(path, str) and path in self._changes:
            self.select_file(path, emit_signal=True)

    def _on_item_clicked(self, item: QListWidgetItem) -> None:
        path = item.data(_ROLE_PATH)
        if isinstance(path, str) and path == self._current_file:
            # Clicking the already-selected file jumps back to the first change.
            self._diff_view.scroll_to_first_change()

    def _on_commit_block_toggled(self, checked: bool) -> None:
        self._commit_body.setVisible(checked)
        self._commit_toggle.setArrowType(
            Qt.ArrowType.DownArrow if checked else Qt.ArrowType.RightArrow
        )

    def _on_generate_commit_clicked(self) -> None:
        if self._commit_busy or not self._git_available:
            return
        self.generate_commit_requested.emit()

    def _on_commit_clicked(self) -> None:
        if self._commit_busy or not self._git_available:
            return
        summary = self._commit_summary_edit.text().strip()
        description = self._commit_description_edit.toPlainText().strip()
        if not summary:
            return
        self.commit_requested.emit(summary, description)

    def _tick_spinner(self) -> None:
        self._spinner_angle = (self._spinner_angle - 30) % 360
        accent = THEME_PALETTES[self._theme].accent_primary
        self._generate_commit_action.setIcon(_spinner_icon(self._spinner_angle, accent))

    def _refresh_commit_button_state(self, *, override_file_count: int | None = None) -> None:
        effective = (
            override_file_count if override_file_count is not None else self._override_file_count
        )
        count = effective if effective is not None else len(self._changes)
        if count <= 0:
            self._commit_button.setText(tr("diff.commit.btn"))
        elif count == 1:
            self._commit_button.setText(tr("diff.commit.btn_one", count=count))
        else:
            self._commit_button.setText(tr("diff.commit.btn_many", count=count))
        has_summary = bool(self._commit_summary_edit.text().strip())
        self._commit_button.setEnabled(
            self._git_available and not self._commit_busy and count > 0 and has_summary
        )
        self._generate_commit_btn.setEnabled(
            self._git_available and not self._commit_busy and count > 0
        )
        self._generate_commit_action.setEnabled(
            self._git_available and not self._commit_busy and count > 0
        )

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
            start_idx = start_block.blockNumber()
            end_idx = end_block.blockNumber()
            if end_idx > start_idx and end_block.position() == end_pos:
                end_idx -= 1
        else:
            block = cursor.block()
            selected = block.text()
            start_idx = block.blockNumber()
            end_idx = start_idx

        cleaned = selected.strip("\r\n")
        if not cleaned:
            return

        line_info = self._diff_view.line_info
        start_line = (
            line_info[start_idx].line_number
            if start_idx < len(line_info) and line_info[start_idx].line_number is not None
            else start_idx + 1
        )
        end_line = (
            line_info[end_idx].line_number
            if end_idx < len(line_info) and line_info[end_idx].line_number is not None
            else end_idx + 1
        )
        line_range = f"L{start_line}-L{end_line}"
        self.inline_comment_requested.emit(self._current_file, line_range, cleaned)
