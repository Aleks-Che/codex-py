"""Native PySide6 UI widgets for codex-desktop."""

from __future__ import annotations

from codex_desktop.widgets.chat_panel import (
    ActivityIndicatorWidget,
    ApprovalCardWidget,
    ChatPanelWidget,
    CollapsibleItemWidget,
    MessageCardWidget,
    WorkStepGroupWidget,
)
from codex_desktop.widgets.diff_viewer import DiffSyntaxHighlighter, NativeDiffPanelWidget
from codex_desktop.widgets.settings_dialog import (
    BUILTIN_PROVIDER_IDS,
    PROVIDER_PRESETS,
    SettingsDialog,
)
from codex_desktop.widgets.sidebar import ProjectSidebarWidget

__all__ = [
    "BUILTIN_PROVIDER_IDS",
    "PROVIDER_PRESETS",
    "ActivityIndicatorWidget",
    "ApprovalCardWidget",
    "ChatPanelWidget",
    "CollapsibleItemWidget",
    "DiffSyntaxHighlighter",
    "MessageCardWidget",
    "NativeDiffPanelWidget",
    "ProjectSidebarWidget",
    "SettingsDialog",
    "WorkStepGroupWidget",
]
