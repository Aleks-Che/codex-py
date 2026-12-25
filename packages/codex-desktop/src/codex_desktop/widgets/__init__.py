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
from codex_desktop.widgets.file_preview import (
    FilePreviewRequest,
    FilePreviewWidget,
    MiddleClickClosingTabBar,
    file_display_name,
)
from codex_desktop.widgets.mission_panel import MissionInspectorWidget
from codex_desktop.widgets.settings_dialog import (
    BUILTIN_PROVIDER_IDS,
    PROVIDER_PRESETS,
    SettingsDialog,
)
from codex_desktop.widgets.sidebar import ProjectDialog, ProjectSidebarWidget
from codex_desktop.widgets.subagents_panel import SubagentsPanelWidget, SubagentSummary
from codex_desktop.widgets.worktree_dialog import ForkSessionDialog, WorktreesDialog

__all__ = [
    "BUILTIN_PROVIDER_IDS",
    "PROVIDER_PRESETS",
    "ActivityIndicatorWidget",
    "ApprovalCardWidget",
    "ChatPanelWidget",
    "CollapsibleItemWidget",
    "DiffSyntaxHighlighter",
    "FilePreviewRequest",
    "FilePreviewWidget",
    "ForkSessionDialog",
    "MessageCardWidget",
    "MiddleClickClosingTabBar",
    "MissionInspectorWidget",
    "NativeDiffPanelWidget",
    "ProjectDialog",
    "ProjectSidebarWidget",
    "SettingsDialog",
    "SubagentSummary",
    "SubagentsPanelWidget",
    "WorkStepGroupWidget",
    "WorktreesDialog",
    "file_display_name",
]
