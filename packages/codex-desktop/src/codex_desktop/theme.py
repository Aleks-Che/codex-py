"""Dark and light Qt Style Sheets (QSS) for the codex-desktop application."""

from __future__ import annotations

import contextlib
import sys
from dataclasses import dataclass
from typing import Literal

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QWidget

ThemeName = Literal["dark", "light"]


@dataclass(frozen=True, slots=True)
class ThemePalette:
    """Semantic color tokens used to render a desktop QSS theme."""

    bg_canvas: str
    bg_surface: str
    bg_elevated: str
    bg_input: str
    bg_hover: str
    bg_selected: str
    bg_code: str
    border_subtle: str
    border_strong: str
    fg_primary: str
    fg_secondary: str
    fg_muted: str
    accent_primary: str
    accent_primary_hover: str
    accent_on_primary: str
    status_idle_bg: str
    status_idle_fg: str
    status_running_bg: str
    status_running_fg: str
    status_approval_bg: str
    status_approval_fg: str
    status_error_bg: str
    status_error_fg: str
    approve_bg: str
    approve_hover: str
    approve_session_bg: str
    approve_session_hover: str
    decline_bg: str
    decline_hover: str
    diff_add_fg: str
    diff_del_fg: str
    scrollbar_handle: str
    scrollbar_handle_hover: str


DARK_PALETTE = ThemePalette(
    bg_canvas="#0D1117",
    bg_surface="#161B22",
    bg_elevated="#1C2128",
    bg_input="#0F141B",
    bg_hover="#21262D",
    bg_selected="#1F3A5F",
    bg_code="#0B0F14",
    border_subtle="#30363D",
    border_strong="#484F58",
    fg_primary="#E6EDF3",
    fg_secondary="#B1BAC4",
    fg_muted="#8B949E",
    accent_primary="#2F81F7",
    accent_primary_hover="#4493F8",
    accent_on_primary="#FFFFFF",
    status_idle_bg="#21262D",
    status_idle_fg="#8B949E",
    status_running_bg="#132D4B",
    status_running_fg="#58A6FF",
    status_approval_bg="#3B2B08",
    status_approval_fg="#E3B341",
    status_error_bg="#3D1719",
    status_error_fg="#F85149",
    approve_bg="#238636",
    approve_hover="#2EA043",
    approve_session_bg="#1F6FEB",
    approve_session_hover="#388BFD",
    decline_bg="#B62324",
    decline_hover="#DA3633",
    diff_add_fg="#3FB950",
    diff_del_fg="#F85149",
    scrollbar_handle="#30363D",
    scrollbar_handle_hover="#484F58",
)

LIGHT_PALETTE = ThemePalette(
    bg_canvas="#F6F8FA",
    bg_surface="#FFFFFF",
    bg_elevated="#F0F3F6",
    bg_input="#FFFFFF",
    bg_hover="#EAEEF2",
    bg_selected="#DDF4FF",
    bg_code="#F6F8FA",
    border_subtle="#D0D7DE",
    border_strong="#AFB8C1",
    fg_primary="#1F2328",
    fg_secondary="#424A53",
    fg_muted="#656D76",
    accent_primary="#0969DA",
    accent_primary_hover="#0550AE",
    accent_on_primary="#FFFFFF",
    status_idle_bg="#EAEEF2",
    status_idle_fg="#57606A",
    status_running_bg="#DDF4FF",
    status_running_fg="#0969DA",
    status_approval_bg="#FFF8C5",
    status_approval_fg="#9A6700",
    status_error_bg="#FFEBE9",
    status_error_fg="#CF222E",
    approve_bg="#1F883D",
    approve_hover="#1A7F37",
    approve_session_bg="#0969DA",
    approve_session_hover="#0550AE",
    decline_bg="#CF222E",
    decline_hover="#A40E26",
    diff_add_fg="#1A7F37",
    diff_del_fg="#CF222E",
    scrollbar_handle="#D0D7DE",
    scrollbar_handle_hover="#8C959F",
)

THEME_PALETTES: dict[ThemeName, ThemePalette] = {
    "dark": DARK_PALETTE,
    "light": LIGHT_PALETTE,
}


def _render_qss(p: ThemePalette) -> str:
    return f"""
/* === Global Base === */
QWidget {{
    color: {p.fg_primary};
    font-family: "Segoe UI", "Inter", "SF Pro Text", "Helvetica Neue", sans-serif;
    font-size: 13px;
}}

QMainWindow, QDialog {{
    background-color: {p.bg_canvas};
    color: {p.fg_primary};
}}

QLabel {{
    color: {p.fg_primary};
    background: transparent;
}}

QLabel[muted="true"] {{
    color: {p.fg_muted};
}}

QLabel[secondary="true"] {{
    color: {p.fg_secondary};
}}

/* === Layout Containers & Splitters === */
QFrame#sidebar, QWidget#sidebar {{
    background-color: {p.bg_surface};
    border-right: 1px solid {p.border_subtle};
}}

QFrame#topBar, QWidget#topBar {{
    background-color: {p.bg_surface};
    border-bottom: 1px solid {p.border_subtle};
}}

QFrame#workflowBar, QWidget#workflowBar {{
    background-color: {p.bg_elevated};
    border-bottom: 1px solid {p.border_subtle};
    color: {p.fg_primary};
}}

QFrame#workflowBar QLabel {{
    color: {p.fg_secondary};
    font-size: 12px;
    font-weight: 500;
}}

QFrame#workflowBar QCheckBox {{
    color: {p.fg_primary};
    font-size: 12px;
    spacing: 5px;
}}

QFrame#workflowBar QComboBox,
QFrame#workflowBar QLineEdit,
QFrame#workflowBar QSpinBox {{
    background-color: {p.bg_input};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 5px;
    padding: 3px 8px;
    min-height: 22px;
    font-size: 12px;
}}

QFrame#workflowBar QComboBox:disabled {{
    background-color: {p.bg_surface};
    color: {p.fg_muted};
}}

QFrame#reviewPane, QWidget#reviewPane {{
    background-color: {p.bg_surface};
    border-left: 1px solid {p.border_subtle};
}}

QFrame#composer, QWidget#composer {{
    background-color: {p.bg_surface};
    border-top: 1px solid {p.border_subtle};
}}

QWidget#chatPanel,
QScrollArea#chatScrollArea,
QWidget#chatMessagesContainer {{
    background-color: {p.bg_canvas};
}}

QSplitter {{
    background-color: {p.bg_canvas};
}}

QSplitter::handle {{
    background-color: {p.border_subtle};
}}

QSplitter::handle:horizontal {{
    width: 1px;
}}

QSplitter::handle:vertical {{
    height: 1px;
}}

QScrollArea {{
    background-color: transparent;
    border: none;
}}

QScrollArea > QWidget > QWidget {{
    background-color: transparent;
}}

QHeaderView::section {{
    background-color: {p.bg_elevated};
    color: {p.fg_secondary};
    border: none;
    border-bottom: 1px solid {p.border_subtle};
    padding: 4px 8px;
}}

QRadioButton {{
    color: {p.fg_primary};
    spacing: 8px;
    padding: 2px 0px;
}}

QRadioButton::indicator {{
    width: 15px;
    height: 15px;
    border-radius: 8px;
    border: 1px solid {p.border_strong};
    background-color: {p.bg_input};
}}

QRadioButton::indicator:checked {{
    border: 4px solid {p.accent_primary};
    background-color: {p.bg_surface};
}}

/* === Trees & Lists === */
QTreeWidget, QListWidget, QListView, QTreeView {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    outline: none;
    padding: 4px;
}}

QTreeWidget::item, QListWidget::item {{
    padding: 6px 8px;
    border-radius: 5px;
    margin: 1px 0px;
}}

QTreeWidget::item:hover, QListWidget::item:hover {{
    background-color: {p.bg_hover};
}}

QTreeWidget::item:selected, QListWidget::item:selected {{
    background-color: {p.bg_selected};
    color: {p.fg_primary};
}}

/* === Inputs & Combos === */
QLineEdit, QPlainTextEdit, QTextEdit {{
    background-color: {p.bg_input};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 6px 10px;
    selection-background-color: {p.accent_primary};
    selection-color: {p.accent_on_primary};
}}

QLineEdit {{
    padding: 3px 8px;
    min-height: 20px;
}}

QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{
    border: 1px solid {p.accent_primary};
}}

QLineEdit:read-only {{
    background-color: {p.bg_elevated};
    color: {p.fg_secondary};
}}

QSpinBox, QDoubleSpinBox {{
    background-color: {p.bg_input};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 2px 8px;
    min-height: 20px;
    selection-background-color: {p.accent_primary};
    selection-color: {p.accent_on_primary};
}}

QSpinBox:focus, QDoubleSpinBox:focus {{
    border: 1px solid {p.accent_primary};
}}

QSpinBox::up-button, QSpinBox::down-button,
QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {{
    background-color: {p.bg_elevated};
    border-left: 1px solid {p.border_subtle};
    width: 18px;
}}

QSpinBox::up-button:hover, QSpinBox::down-button:hover,
QDoubleSpinBox::up-button:hover, QDoubleSpinBox::down-button:hover {{
    background-color: {p.bg_hover};
}}

QCheckBox {{
    color: {p.fg_primary};
    spacing: 8px;
    padding: 2px 0px;
}}

QCheckBox:disabled {{
    color: {p.fg_muted};
}}

QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid {p.border_strong};
    background-color: {p.bg_input};
}}

QCheckBox::indicator:hover {{
    border-color: {p.accent_primary};
}}

QCheckBox::indicator:checked {{
    background-color: {p.accent_primary};
    border-color: {p.accent_primary};
}}

QCheckBox::indicator:disabled {{
    background-color: {p.bg_elevated};
    border-color: {p.border_subtle};
}}

QGroupBox {{
    color: {p.fg_secondary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    margin-top: 10px;
    padding: 10px 10px 8px 10px;
    font-weight: 600;
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 10px;
    padding: 0 4px;
    color: {p.fg_secondary};
}}

QPlainTextEdit#promptInput {{
    background-color: {p.bg_input};
    border: 1px solid {p.border_strong};
    border-radius: 8px;
    padding: 8px 12px;
    font-size: 13px;
}}

QComboBox {{
    background-color: {p.bg_elevated};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 2px 8px;
    min-height: 20px;
}}

QComboBox:hover {{
    border-color: {p.border_strong};
    background-color: {p.bg_hover};
}}

QComboBox::drop-down {{
    border: none;
    width: 20px;
}}

QComboBox QAbstractItemView {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border: 1px solid {p.border_strong};
    selection-background-color: {p.bg_selected};
    selection-color: {p.fg_primary};
}}

/* === Buttons === */
QPushButton, QToolButton {{
    background-color: {p.bg_elevated};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 4px 10px;
    font-weight: 500;
}}

QPushButton:hover, QToolButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
}}

QPushButton:pressed, QToolButton:pressed {{
    background-color: {p.bg_selected};
}}

QPushButton:disabled, QToolButton:disabled {{
    color: {p.fg_muted};
    border-color: {p.border_subtle};
}}

QPushButton#settingsButton {{
    background-color: {p.bg_elevated};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 6px 12px;
    font-weight: 600;
}}

QPushButton#settingsButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.accent_primary};
    color: {p.fg_primary};
}}

QPushButton#settingsButton:pressed {{
    background-color: {p.bg_selected};
}}

QPushButton#sendButton, QPushButton[role="primary"] {{
    background-color: {p.accent_primary};
    color: {p.accent_on_primary};
    border: 1px solid {p.accent_primary};
    border-radius: 8px;
    padding: 4px;
    font-weight: 600;
}}

QPushButton#sendButton:hover, QPushButton[role="primary"]:hover {{
    background-color: {p.accent_primary_hover};
    border-color: {p.accent_primary_hover};
}}

QPushButton#sendButton:disabled {{
    background-color: {p.bg_elevated};
    color: {p.fg_muted};
    border: 1px solid {p.border_subtle};
}}

QPushButton#iconButton {{
    background-color: {p.bg_elevated};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
    padding: 0px;
}}

QPushButton#iconButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
}}

QPushButton#iconButton:disabled {{
    color: {p.fg_muted};
    background-color: {p.bg_surface};
}}

QPushButton#regenerateButton {{
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 0px;
}}

QPushButton#regenerateButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
}}

QPushButton#projectActionButton {{
    background-color: {p.bg_elevated};
    color: {p.fg_secondary};
    border: 1px solid {p.border_subtle};
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 500;
}}

QPushButton#projectActionButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
    color: {p.fg_primary};
}}

QPushButton#projectDeleteButton {{
    background-color: transparent;
    color: {p.status_error_fg};
    border: 1px solid {p.border_subtle};
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 500;
}}

QPushButton#projectDeleteButton:hover {{
    background-color: {p.status_error_bg};
    border-color: {p.status_error_fg};
}}

QPushButton#projectDeleteButton:disabled {{
    color: {p.fg_muted};
    border-color: {p.border_subtle};
    background-color: transparent;
}}

QPushButton#yoloToggle {{
    background-color: {p.bg_elevated};
    color: {p.fg_secondary};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 11px;
    font-weight: 600;
}}

QPushButton#yoloToggle:hover {{
    border-color: {p.border_strong};
    color: {p.fg_primary};
}}

QPushButton#yoloToggle:checked {{
    background-color: {p.status_approval_bg};
    color: {p.status_approval_fg};
    border: 1px solid {p.status_approval_fg};
}}

QPushButton#approveButton, QPushButton[role="approve"] {{
    background-color: {p.approve_bg};
    color: {p.accent_on_primary};
    border: 1px solid {p.approve_bg};
    font-weight: 600;
}}

QPushButton#approveButton:hover, QPushButton[role="approve"]:hover {{
    background-color: {p.approve_hover};
    border-color: {p.approve_hover};
}}

QPushButton#approveSessionButton, QPushButton[role="approve_session"] {{
    background-color: {p.approve_session_bg};
    color: {p.accent_on_primary};
    border: 1px solid {p.approve_session_bg};
    font-weight: 600;
}}

QPushButton#approveSessionButton:hover, QPushButton[role="approve_session"]:hover {{
    background-color: {p.approve_session_hover};
    border-color: {p.approve_session_hover};
}}

QPushButton#declineButton,
QPushButton#interruptButton,
QPushButton[role="decline"],
QPushButton[role="danger"] {{
    background-color: {p.decline_bg};
    color: {p.accent_on_primary};
    border: 1px solid {p.decline_bg};
    font-weight: 600;
}}

QPushButton#declineButton:hover,
QPushButton#interruptButton:hover,
QPushButton[role="decline"]:hover,
QPushButton[role="danger"]:hover {{
    background-color: {p.decline_hover};
    border-color: {p.decline_hover};
}}

QPushButton#interruptButton {{
    border-radius: 8px;
    padding: 4px;
}}

QPushButton#interruptButton:disabled,
QPushButton#approveButton:disabled,
QPushButton#approveSessionButton:disabled,
QPushButton#declineButton:disabled,
QPushButton[role="primary"]:disabled,
QPushButton[role="danger"]:disabled {{
    background-color: {p.bg_elevated};
    color: {p.fg_muted};
    border: 1px solid {p.border_subtle};
}}

/* === Status Badges === */
QLabel#statusBadge, QLabel[badge="true"] {{
    border-radius: 9px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 600;
    background-color: {p.status_idle_bg};
    color: {p.status_idle_fg};
    border: 1px solid {p.border_subtle};
}}

QLabel[status="idle"] {{
    background-color: {p.status_idle_bg};
    color: {p.status_idle_fg};
}}

QLabel[status="running"] {{
    background-color: {p.status_running_bg};
    color: {p.status_running_fg};
    border: 1px solid {p.status_running_fg};
}}

QLabel[status="needs_approval"] {{
    background-color: {p.status_approval_bg};
    color: {p.status_approval_fg};
    border: 1px solid {p.status_approval_fg};
}}

QLabel[status="error"] {{
    background-color: {p.status_error_bg};
    color: {p.status_error_fg};
    border: 1px solid {p.status_error_fg};
}}

/* === Flat Codex-Style Chat Messages & Grouped Work Steps === */
QFrame#agentMessageFlat,
QFrame#commentaryMessageFlat,
QFrame#userMessageContainer,
QFrame#planFlat {{
    background-color: transparent;
    border: none;
    padding: 2px 4px;
}}

QFrame#commentaryMessageFlat QTextBrowser#messageBody {{
    color: {p.fg_secondary};
    font-size: 12.5px;
}}

QFrame#userMessageBubble {{
    background-color: {p.bg_elevated};
    border: none;
    border-radius: 10px;
    padding: 8px 12px;
}}

QWidget#stepGroup {{
    background-color: transparent;
    border: none;
}}

QPushButton#stepGroupHeader {{
    background-color: transparent;
    border: none;
    border-radius: 6px;
    color: {p.fg_secondary};
    text-align: left;
    padding: 5px 8px;
    font-size: 12px;
    font-weight: 600;
}}

QPushButton#stepGroupHeader:hover {{
    background-color: {p.bg_hover};
    color: {p.fg_primary};
}}

QFrame#stepGroupBody {{
    background-color: transparent;
    border: none;
    border-left: 2px solid {p.border_subtle};
    margin-left: 12px;
    padding-left: 10px;
}}

QLabel#stepItemTitle {{
    color: {p.fg_secondary};
    font-size: 12px;
    font-weight: 600;
    padding: 2px 0px;
}}

QPushButton#stepItemToggle {{
    background-color: transparent;
    border: none;
    border-radius: 5px;
    color: {p.fg_secondary};
    text-align: left;
    padding: 3px 6px;
    font-size: 12px;
    font-weight: 500;
}}

QPushButton#stepItemToggle:hover {{
    background-color: {p.bg_hover};
    color: {p.fg_primary};
}}

QPushButton#stepItemToggle:checked {{
    color: {p.fg_primary};
    font-weight: 600;
}}

QPushButton#stepItemToggle:disabled {{
    background-color: transparent;
    border: none;
    color: {p.fg_muted};
}}

QPushButton#stepItemToggle[status="error"],
QPushButton#stepItemToggle[status="error"]:hover,
QPushButton#stepItemToggle[status="error"]:checked,
QPushButton#stepItemToggle[status="error"]:disabled {{
    color: {p.status_error_fg};
}}

QLabel#stepItemDiffStats {{
    font-size: 11px;
    font-weight: 600;
    padding: 3px 1px;
}}

QPushButton#fileLinkButton {{
    background-color: transparent;
    color: {p.accent_primary};
    border: none;
    border-radius: 4px;
    padding: 3px 2px;
    text-align: left;
    font-size: 12px;
}}

QPushButton#fileLinkButton:hover {{
    background-color: {p.bg_hover};
    color: {p.accent_primary_hover};
}}

QPlainTextEdit#stepItemDetail {{
    background-color: transparent;
    color: {p.fg_muted};
    border: none;
    border-left: 1px solid {p.border_subtle};
    margin-left: 10px;
    padding: 2px 4px 4px 10px;
    font-size: 11px;
}}

QTextBrowser#messageBody {{
    background-color: transparent;
    border: none;
    padding: 0px;
}}

QFrame#timelineCard,
QFrame#toolCard,
QFrame#reasoningCard,
QFrame#diffCard,
QFrame[card="true"] {{
    background-color: {p.bg_surface};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
    padding: 8px;
}}

QFrame#approvalCard {{
    background-color: {p.status_approval_bg};
    border: 1px solid {p.status_approval_fg};
    border-radius: 8px;
    padding: 10px;
}}

QFrame#planApprovalCard {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.accent_primary};
    border-radius: 8px;
    padding: 10px;
}}

QLabel#planApprovalTitle {{
    color: {p.fg_primary};
    font-size: 13px;
    font-weight: 700;
}}

QLabel#planApprovalSummary {{
    color: {p.fg_secondary};
    font-size: 12px;
}}

QLabel#planApprovalQuestions {{
    background-color: {p.status_approval_bg};
    color: {p.status_approval_fg};
    border: 1px solid {p.status_approval_fg};
    border-radius: 6px;
    padding: 6px 8px;
    font-size: 12px;
}}

QFrame#missionHeaderCard {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
}}

QFrame#errorCard {{
    background-color: {p.status_error_bg};
    border: 1px solid {p.status_error_fg};
    border-radius: 8px;
    padding: 8px 10px;
}}

QWidget#activityInline {{
    background-color: transparent;
    border: none;
}}

QLabel#activitySpinner {{
    color: {p.fg_secondary};
    font-size: 13px;
    font-weight: 700;
}}

QWidget#activityInline[state="needs_approval"] QLabel#activitySpinner,
QWidget#activityInline[state="needs_approval"] QLabel#activityTimer {{
    color: {p.status_approval_fg};
}}

QWidget#activityInline[state="error"] QLabel#activitySpinner,
QWidget#activityInline[state="error"] QLabel#activityTimer {{
    color: {p.status_error_fg};
}}

QLabel#activityTimer {{
    color: {p.fg_muted};
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", monospace;
    font-size: 11px;
    font-weight: 600;
}}

QLabel#turnMetricsFooter {{
    color: {p.fg_muted};
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", monospace;
    font-size: 11px;
    padding: 0px 4px 6px 4px;
}}

QPushButton#cardHeader, QToolButton#collapseButton {{
    background-color: transparent;
    border: none;
    color: {p.fg_secondary};
    text-align: left;
    padding: 4px 6px;
    font-weight: 600;
}}

QPushButton#cardHeader:hover, QToolButton#collapseButton:hover {{
    background-color: {p.bg_hover};
    border-radius: 4px;
}}

/* === Diff Viewer, Terminal & Monospace Surfaces === */
QPlainTextEdit#diffViewer,
QTextEdit#diffViewer,
QPlainTextEdit#commandOutput,
QTextEdit#commandOutput,
QTextBrowser#codeBrowser,
QPlainTextEdit[monospace="true"],
QTextEdit[monospace="true"] {{
    background-color: {p.bg_code};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 8px;
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", "SF Mono", "Menlo", monospace;
    font-size: 12px;
}}

QLabel[diff="add"] {{
    color: {p.diff_add_fg};
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", "SF Mono", "Menlo", monospace;
}}

QLabel[diff="del"] {{
    color: {p.diff_del_fg};
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", "SF Mono", "Menlo", monospace;
}}

/* === Context Meter / Progress Bar === */
QProgressBar {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 5px;
    text-align: center;
    color: {p.fg_primary};
    font-size: 11px;
    min-height: 16px;
}}

QProgressBar::chunk {{
    background-color: {p.accent_primary};
    border-radius: 4px;
}}

/* === Tabs, Menus & Status Bar === */
QTabWidget::pane {{
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    background-color: {p.bg_surface};
    top: -1px;
}}

QTabBar::tab {{
    background-color: {p.bg_elevated};
    color: {p.fg_secondary};
    border: 1px solid {p.border_subtle};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    padding: 7px 14px;
    margin-right: 3px;
}}

QTabBar::tab:hover:!selected {{
    background-color: {p.bg_hover};
    color: {p.fg_primary};
}}

QTabBar::tab:selected {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border-bottom: 2px solid {p.accent_primary};
    font-weight: 600;
}}

QTabWidget#rightPaneTabs::pane {{
    border: none;
    border-top: 1px solid {p.border_subtle};
    border-left: 1px solid {p.border_subtle};
    border-radius: 0px;
    background-color: {p.bg_surface};
    top: 0px;
}}

QTabWidget#rightPaneTabs QTabBar::tab {{
    background-color: {p.bg_elevated};
    color: {p.fg_secondary};
    border: 1px solid {p.border_subtle};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    padding: 6px 14px;
    margin-right: 2px;
}}

QTabWidget#rightPaneTabs QTabBar::tab:hover:!selected {{
    background-color: {p.bg_hover};
    color: {p.fg_primary};
}}

QTabWidget#rightPaneTabs QTabBar::tab:selected {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border-bottom: 2px solid {p.accent_primary};
    font-weight: 600;
}}

QTabWidget#rightPaneTabs QTabBar::tab:disabled {{
    background-color: {p.bg_canvas};
    color: {p.fg_muted};
    border-color: {p.border_subtle};
}}

QListWidget#subagentsList {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 2px;
    outline: none;
}}

QListWidget#subagentsList::item {{
    padding: 5px 8px;
    border-radius: 4px;
}}

QListWidget#subagentsList::item:selected {{
    background-color: {p.bg_selected};
    color: {p.fg_primary};
}}

QListWidget#subagentsList::item:hover:!selected {{
    background-color: {p.bg_hover};
}}

QTextBrowser#subagentActivityViewer {{
    background-color: {p.bg_canvas};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 8px;
}}

QFrame#subagentMetaCard {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
}}

QMenu {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border: 1px solid {p.border_strong};
    border-radius: 6px;
    padding: 4px;
}}

QMenu::item {{
    padding: 6px 22px 6px 14px;
    border-radius: 4px;
}}

QMenu::item:selected {{
    background-color: {p.bg_selected};
}}

QMenu::item:disabled {{
    color: {p.fg_muted};
    font-weight: 600;
    padding: 4px 12px;
}}

QMenu::separator {{
    height: 1px;
    background-color: {p.border_subtle};
    margin: 4px 8px;
}}

QToolButton#modelPickerButton {{
    background-color: {p.bg_elevated};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 4px 12px;
    min-height: 24px;
    text-align: left;
}}

QToolButton#modelPickerButton:hover {{
    border-color: {p.border_strong};
    background-color: {p.bg_hover};
}}

QToolButton#modelPickerButton::menu-indicator {{
    subcontrol-origin: padding;
    subcontrol-position: right center;
    right: 6px;
}}

QToolTip {{
    background-color: {p.bg_elevated};
    color: {p.fg_primary};
    border: 1px solid {p.border_strong};
    border-radius: 4px;
    padding: 4px 8px;
}}

QStatusBar {{
    background-color: {p.bg_surface};
    color: {p.fg_muted};
    border-top: 1px solid {p.border_subtle};
}}

QPushButton#statusTokenButton {{
    background-color: transparent;
    border: none;
    border-radius: 4px;
    color: {p.fg_secondary};
    padding: 2px 6px;
    font-size: 11px;
    font-weight: 500;
}}

QPushButton#statusTokenButton:hover {{
    background-color: {p.bg_hover};
    color: {p.fg_primary};
}}

QPushButton#forkBannerButton {{
    background-color: transparent;
    border: none;
    border-radius: 5px;
    color: {p.fg_muted};
    text-align: left;
    padding: 3px 6px;
    font-size: 11px;
    font-weight: 500;
}}

QPushButton#forkBannerButton:hover {{
    background-color: {p.bg_hover};
    color: {p.fg_primary};
}}

QFrame#worktreeBanner {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 3px 8px;
}}

QLabel#worktreeBannerLabel {{
    color: {p.fg_secondary};
    font-size: 11px;
    font-weight: 600;
}}

/* === Diff Viewer Stats & Git Commit Block === */
QLabel#diffTotalStats {{
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", "SF Mono", "Menlo", monospace;
    font-size: 11px;
    padding: 1px 4px;
}}

QFrame#commitBlock {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
}}

QToolButton#commitToggleButton {{
    background-color: transparent;
    border: none;
    color: {p.fg_primary};
    font-weight: 600;
    font-size: 12px;
    padding: 2px 0px;
}}

QToolButton#commitToggleButton:hover {{
    color: {p.accent_primary};
}}

QScrollBar#diffMinimapScrollBar:vertical {{
    width: 21px;
    background: transparent;
    margin: 0px;
}}

/* === Scrollbars === */
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 0px;
}}

QScrollBar::handle:vertical {{
    background: {p.scrollbar_handle};
    border-radius: 5px;
    min-height: 24px;
}}

QScrollBar::handle:vertical:hover {{
    background: {p.scrollbar_handle_hover};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 0px;
}}

QScrollBar::handle:horizontal {{
    background: {p.scrollbar_handle};
    border-radius: 5px;
    min-width: 24px;
}}

QScrollBar::handle:horizontal:hover {{
    background: {p.scrollbar_handle_hover};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
}}
"""


def get_stylesheet(theme: ThemeName = "dark") -> str:
    """Return the complete Qt Style Sheet (QSS) for the requested desktop theme."""
    palette = THEME_PALETTES.get(theme)
    if palette is None:
        raise ValueError(f"Unsupported theme: {theme!r}. Expected 'dark' or 'light'.")
    return _render_qss(palette)


def build_qpalette(theme: ThemeName = "dark") -> QPalette:
    """Build a complete ``QPalette`` matching ``theme`` so no native dark brushes bleed through."""
    p = THEME_PALETTES.get(theme)
    if p is None:
        raise ValueError(f"Unsupported theme: {theme!r}. Expected 'dark' or 'light'.")

    pal = QPalette()
    bg_canvas = QColor(p.bg_canvas)
    bg_surface = QColor(p.bg_surface)
    bg_elevated = QColor(p.bg_elevated)
    bg_input = QColor(p.bg_input)
    bg_selected = QColor(p.bg_selected)
    fg_primary = QColor(p.fg_primary)
    fg_muted = QColor(p.fg_muted)
    accent = QColor(p.accent_primary)
    accent_fg = QColor(p.accent_on_primary)
    border = QColor(p.border_subtle)

    for group in (QPalette.ColorGroup.Active, QPalette.ColorGroup.Inactive):
        pal.setColor(group, QPalette.ColorRole.Window, bg_canvas)
        pal.setColor(group, QPalette.ColorRole.WindowText, fg_primary)
        pal.setColor(group, QPalette.ColorRole.Base, bg_input)
        pal.setColor(group, QPalette.ColorRole.AlternateBase, bg_surface)
        pal.setColor(group, QPalette.ColorRole.ToolTipBase, bg_elevated)
        pal.setColor(group, QPalette.ColorRole.ToolTipText, fg_primary)
        pal.setColor(group, QPalette.ColorRole.Text, fg_primary)
        pal.setColor(group, QPalette.ColorRole.Button, bg_elevated)
        pal.setColor(group, QPalette.ColorRole.ButtonText, fg_primary)
        pal.setColor(group, QPalette.ColorRole.BrightText, accent_fg)
        pal.setColor(group, QPalette.ColorRole.Link, accent)
        pal.setColor(group, QPalette.ColorRole.Highlight, bg_selected)
        pal.setColor(group, QPalette.ColorRole.HighlightedText, fg_primary)
        pal.setColor(group, QPalette.ColorRole.PlaceholderText, fg_muted)
        pal.setColor(group, QPalette.ColorRole.Mid, border)
        pal.setColor(group, QPalette.ColorRole.Dark, border)
        pal.setColor(group, QPalette.ColorRole.Light, bg_surface)

    disabled = QPalette.ColorGroup.Disabled
    pal.setColor(disabled, QPalette.ColorRole.Window, bg_canvas)
    pal.setColor(disabled, QPalette.ColorRole.WindowText, fg_muted)
    pal.setColor(disabled, QPalette.ColorRole.Base, bg_elevated)
    pal.setColor(disabled, QPalette.ColorRole.AlternateBase, bg_elevated)
    pal.setColor(disabled, QPalette.ColorRole.Text, fg_muted)
    pal.setColor(disabled, QPalette.ColorRole.Button, bg_elevated)
    pal.setColor(disabled, QPalette.ColorRole.ButtonText, fg_muted)
    pal.setColor(disabled, QPalette.ColorRole.PlaceholderText, fg_muted)
    return pal


def apply_window_titlebar_theme(window: QWidget, theme: ThemeName) -> None:
    """Sync Windows 11 native titlebar dark/light mode via DWM when running on Win32."""
    if sys.platform != "win32":
        return
    with contextlib.suppress(Exception):
        import ctypes

        hwnd = int(window.winId())
        if hwnd == 0:
            return
        value = ctypes.c_int(1 if theme == "dark" else 0)
        dwmapi = ctypes.windll.dwmapi
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Windows 10 2004+ / Windows 11)
        dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(value), ctypes.sizeof(value))
