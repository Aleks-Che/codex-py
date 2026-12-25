"""Main native PySide6 window assembling Sidebar, ChatPanel, DiffViewer, and BackendController."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable, Coroutine
from functools import partial
from pathlib import Path
from typing import Any, TypeVar

from PySide6.QtCore import QStringListModel, Qt
from PySide6.QtGui import QCloseEvent, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QCompleter,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from codex_core import (
    create_git_commit,
    create_provider,
    delete_api_key,
    generate_commit_message,
    is_git_repository,
    read_file_diff_pair,
    read_workspace_git_files,
    resolve_chat_storage_root,
    save_api_key,
    subprocess_no_window_kwargs,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import (
    Language,
    get_language,
    tr,
)
from codex_desktop.i18n import (
    set_language as set_i18n_language,
)
from codex_desktop.state import ProjectWorkspace, ThreadRunState, ThreadUiModel
from codex_desktop.theme import (
    ThemeName,
    apply_window_titlebar_theme,
    build_qpalette,
    get_stylesheet,
)
from codex_desktop.widgets import (
    ChatPanelWidget,
    ForkSessionDialog,
    MissionInspectorWidget,
    NativeDiffPanelWidget,
    ProjectSidebarWidget,
    SettingsDialog,
    SubagentsPanelWidget,
    SubagentSummary,
    WorktreesDialog,
)
from codex_protocol import (
    ApprovalDecision,
    ApprovalRequestedEvent,
    CodexConfig,
    CollabToolCallItem,
    FileChangeEntry,
    InputItem,
    ItemStatus,
    LocalImageInput,
    MentionInput,
    ReasoningEffort,
    SupervisorFixPolicy,
    ToolExecutionStatus,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowPhase,
    WorkMode,
)

_T = TypeVar("_T")

_REASONING_LABEL_KEYS: dict[ReasoningEffort, str] = {
    ReasoningEffort.LOW: "reasoning.low",
    ReasoningEffort.MEDIUM: "reasoning.medium",
    ReasoningEffort.HIGH: "reasoning.high",
    ReasoningEffort.EXTRA_HIGH: "reasoning.extra_high",
}
_REASONING_CODE_KEYS: dict[ReasoningEffort, str] = {
    ReasoningEffort.LOW: "reasoning.low_code",
    ReasoningEffort.MEDIUM: "reasoning.medium_code",
    ReasoningEffort.HIGH: "reasoning.high_code",
    ReasoningEffort.EXTRA_HIGH: "reasoning.extra_high_code",
}
_ALL_REASONING_EFFORTS: tuple[ReasoningEffort, ...] = (
    ReasoningEffort.LOW,
    ReasoningEffort.MEDIUM,
    ReasoningEffort.HIGH,
    ReasoningEffort.EXTRA_HIGH,
)

_DEFAULT_MODELS: dict[str, str] = {
    "ollama": "qwen2.5-coder:14b",
    "lmstudio": "qwen2.5-coder-14b",
    "openai": "gpt-4.1",
    "fake": "fake-model",
}
_MODE_OPTIONS: tuple[tuple[str, WorkMode], ...] = (
    ("mode.default", WorkMode.DEFAULT),
    ("mode.plan", WorkMode.PLAN),
    ("mode.goal", WorkMode.GOAL),
    ("mode.workflow", WorkMode.WORKFLOW),
)
_WORKFLOW_STRATEGY_OPTIONS: tuple[tuple[str, WorkflowContextStrategy], ...] = (
    ("workflow.strategy.continuous", WorkflowContextStrategy.CONTINUOUS),
    ("workflow.strategy.ralph_loop", WorkflowContextStrategy.RALPH_LOOP),
    ("workflow.strategy.hierarchical_supervisor", WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR),
)
_SUPERVISOR_FIX_POLICY_OPTIONS: tuple[tuple[str, SupervisorFixPolicy], ...] = (
    ("workflow.fix_policy.delegate_fresh_worker", SupervisorFixPolicy.DELEGATE_FRESH_WORKER),
    ("workflow.fix_policy.supervisor_fixes", SupervisorFixPolicy.SUPERVISOR_FIXES),
    ("workflow.fix_policy.hybrid", SupervisorFixPolicy.HYBRID),
)


logger = logging.getLogger(__name__)


def _is_loop_stopped_error(exc: BaseException | None) -> bool:
    return isinstance(exc, RuntimeError) and "no running event loop" in str(exc)


def _reasoning_label(effort: ReasoningEffort) -> str:
    key = _REASONING_LABEL_KEYS.get(effort)
    return tr(key) if key is not None else effort.value


def _reasoning_code(effort: ReasoningEffort) -> str:
    key = _REASONING_CODE_KEYS.get(effort)
    return tr(key) if key is not None else effort.value
_MISSION_AUTO_FOCUS_PHASES: frozenset[WorkflowPhase] = frozenset(
    {
        WorkflowPhase.PLANNING,
        WorkflowPhase.AWAITING_APPROVAL,
        WorkflowPhase.EXECUTING,
    }
)
_IMAGE_EXTENSIONS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}
)


def _chain_callback_1(
    existing: Callable[[_T], None] | None,
    new_cb: Callable[[_T], None],
) -> Callable[[_T], None]:
    if existing is None:
        return new_cb

    def _chained(arg: _T) -> None:
        existing(arg)
        new_cb(arg)

    return _chained


def _chain_callback_2(
    existing: Callable[[str, str], None] | None,
    new_cb: Callable[[str, str], None],
) -> Callable[[str, str], None]:
    if existing is None:
        return new_cb

    def _chained(arg1: str, arg2: str) -> None:
        existing(arg1, arg2)
        new_cb(arg1, arg2)

    return _chained


def _convert_attachments(raw_attachments: list[object]) -> list[InputItem]:
    items: list[InputItem] = []
    for entry in raw_attachments:
        if isinstance(entry, (LocalImageInput, MentionInput)):
            items.append(entry)
        elif isinstance(entry, str) and entry.strip():
            path = Path(entry)
            if path.suffix.lower() in _IMAGE_EXTENSIONS:
                items.append(LocalImageInput(path=str(path)))
            else:
                items.append(MentionInput(kind="file", target=str(path)))
    return items


class CodexMainWindow(QMainWindow):
    """3-pane native PySide6 desktop window for codex-py."""

    def __init__(
        self,
        controller: DesktopBackendController | None = None,
        *,
        provider: str | None = None,
        model: str | None = None,
        cwd: str | None = None,
        theme: ThemeName = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.resize(1360, 860)

        self._default_cwd = str(Path(cwd).expanduser().resolve()) if cwd else str(Path.cwd())
        self._current_theme: ThemeName = theme
        self._active_thread_id: str | None = None
        self._thread_order: list[str] = []
        self._background_tasks: set[asyncio.Task[Any]] = set()
        self._git_refresh_task: asyncio.Task[Any] | None = None
        self._manual_prune_task: asyncio.Task[Any] | None = None
        self._shutting_down: bool = False
        self._shutdown_task: asyncio.Task[None] | None = None
        self._shutdown_completed: bool = False
        self._shutdown_waiters: set[asyncio.Task[Any]] = set()
        self._available_models: list[str] = []
        self._available_models_by_provider: dict[str, list[str]] = {}
        self._last_workflow_phase_by_thread: dict[str, WorkflowPhase | None] = {}

        if controller is None:
            self._controller = DesktopBackendController(
                on_state_changed=self._on_backend_state_changed,
                on_delta_flush=self._on_backend_delta_flush,
                on_approval_requested=self._on_backend_approval_requested,
                on_approval_resolved=self._on_backend_approval_resolved,
            )
        else:
            self._controller = controller
            self._controller._on_state_changed = _chain_callback_1(
                self._controller._on_state_changed,
                self._on_backend_state_changed,
            )
            self._controller._on_delta_flush = _chain_callback_1(
                self._controller._on_delta_flush,
                self._on_backend_delta_flush,
            )
            self._controller._on_approval_requested = _chain_callback_1(
                self._controller._on_approval_requested,
                self._on_backend_approval_requested,
            )
            self._controller._on_approval_resolved = _chain_callback_2(
                self._controller._on_approval_resolved,
                self._on_backend_approval_resolved,
            )

        cfg = self._controller.config
        self._current_language: Language = set_i18n_language(cfg.ui_language)
        self.setWindowTitle(tr("window.title"))
        resolved_provider = provider if provider is not None else cfg.model_provider
        prov_cfg = cfg.model_providers.get(resolved_provider)
        if model is not None:
            resolved_model = model
        elif provider is None or provider == cfg.model_provider:
            resolved_model = cfg.model
        elif prov_cfg is not None and prov_cfg.models:
            resolved_model = prov_cfg.models[0].id
        else:
            resolved_model = _DEFAULT_MODELS.get(resolved_provider, cfg.model)

        saved_model_cfg = cfg.get_provider_model(resolved_provider, resolved_model)
        if saved_model_cfg is not None:
            self._selected_reasoning_effort: ReasoningEffort | None = (
                saved_model_cfg.default_reasoning_effort
                if saved_model_cfg.reasoning_supported
                else None
            )
        elif prov_cfg is not None and not prov_cfg.capabilities.reasoning:
            self._selected_reasoning_effort = None
        else:
            self._selected_reasoning_effort = cfg.model_reasoning_effort
        self._model_submenus: list[QMenu] = []

        self._build_ui(provider=resolved_provider, model=resolved_model)
        self._wire_signals()

        # Restore persisted projects; add explicit --cwd or fallback to current folder if empty
        existing_projects = self._controller.list_projects()
        if cwd is not None or not existing_projects:
            self._controller.add_project(self._default_cwd)
        self._sidebar.set_projects(self._controller.list_projects())
        initial_cwd = self._controller.selected_project_cwd or self._default_cwd
        self._sidebar.select_project(initial_cwd)
        self._chat_panel.set_workspace_cwd(initial_cwd)
        self._chat_panel.set_auto_approve(self._controller.auto_approve)

        self.set_theme(theme)

    @property
    def controller(self) -> DesktopBackendController:
        return self._controller

    @property
    def sidebar(self) -> ProjectSidebarWidget:
        return self._sidebar

    @property
    def chat_panel(self) -> ChatPanelWidget:
        return self._chat_panel

    @property
    def diff_viewer(self) -> NativeDiffPanelWidget:
        return self._diff_viewer

    @property
    def mission_inspector(self) -> MissionInspectorWidget:
        return self._mission_inspector

    @property
    def subagents_panel(self) -> SubagentsPanelWidget:
        return self._subagents_panel

    @property
    def right_tabs(self) -> QTabWidget:
        return self._right_tabs

    @property
    def workflow_bar(self) -> QFrame:
        return self._workflow_bar

    @property
    def workflow_strategy_combo(self) -> QComboBox:
        return self._workflow_strategy_combo

    @property
    def workflow_fix_policy_combo(self) -> QComboBox:
        return self._workflow_fix_policy_combo

    @property
    def verify_cmd_input(self) -> QLineEdit:
        return self._verify_cmd_input

    @property
    def goal_rounds_spin(self) -> QSpinBox:
        return self._goal_rounds_spin

    @property
    def provider_combo(self) -> QComboBox:
        return self._provider_combo

    @property
    def model_input(self) -> QLineEdit:
        return self._model_input

    @property
    def model_picker_button(self) -> QToolButton:
        return self._model_picker_button

    @property
    def model_picker_menu(self) -> QMenu:
        return self._model_picker_menu

    @property
    def mode_combo(self) -> QComboBox:
        return self._mode_combo

    @property
    def context_progress(self) -> QProgressBar:
        return self._context_progress

    @property
    def token_label(self) -> QPushButton:
        return self._token_label

    @property
    def theme_button(self) -> QPushButton:
        return self._theme_button

    @property
    def settings_button(self) -> QPushButton:
        return self._settings_button

    @property
    def settings_shortcut(self) -> QShortcut:
        return self._settings_shortcut

    @property
    def available_models(self) -> list[str]:
        return list(self._available_models)

    @property
    def active_thread_id(self) -> str | None:
        return self._active_thread_id

    @property
    def current_theme(self) -> ThemeName:
        return self._current_theme

    @property
    def current_language(self) -> Language:
        return self._current_language

    def _build_ui(self, *, provider: str, model: str | None) -> None:
        central = QWidget(self)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Top toolbar (global controls: Mode, Settings, Theme; Provider/Model live in chat!)
        top_bar = QFrame(central)
        top_bar.setObjectName("topBar")
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(10, 6, 10, 6)
        top_layout.setSpacing(10)

        self._mode_label = QLabel(tr("mode.label"), top_bar)
        top_layout.addWidget(self._mode_label)
        self._mode_combo = QComboBox(top_bar)
        self._mode_combo.setObjectName("modeCombo")
        for key, mode_val in _MODE_OPTIONS:
            self._mode_combo.addItem(tr(key), mode_val.value)
        top_layout.addWidget(self._mode_combo)

        top_layout.addStretch(1)

        self._settings_button = QPushButton(tr("window.settings_btn"), top_bar)
        self._settings_button.setObjectName("settingsButton")
        self._settings_button.setToolTip(tr("window.settings_tooltip"))
        top_layout.addWidget(self._settings_button)

        self._settings_shortcut = QShortcut(QKeySequence("Ctrl+,"), self)

        self._theme_button = QPushButton(tr("window.theme_dark"), top_bar)
        self._theme_button.setObjectName("themeToggleButton")
        top_layout.addWidget(self._theme_button)

        root_layout.addWidget(top_bar)

        # Compact Goal / Long-Horizon workflow config bar (visible only for Goal / Long-Horizon)
        self._workflow_bar = QFrame(central)
        self._workflow_bar.setObjectName("workflowBar")
        self._workflow_bar.setVisible(False)
        wf_layout = QHBoxLayout(self._workflow_bar)
        wf_layout.setContentsMargins(10, 4, 10, 4)
        wf_layout.setSpacing(8)

        self._wf_strategy_label = QLabel(tr("window.wf.strategy_label"), self._workflow_bar)
        wf_layout.addWidget(self._wf_strategy_label)
        self._workflow_strategy_combo = QComboBox(self._workflow_bar)
        self._workflow_strategy_combo.setObjectName("workflowStrategyCombo")
        for key, strat_val in _WORKFLOW_STRATEGY_OPTIONS:
            self._workflow_strategy_combo.addItem(tr(key), strat_val.value)
        wf_layout.addWidget(self._workflow_strategy_combo)

        self._wf_fix_policy_label = QLabel(tr("window.wf.fix_policy_label"), self._workflow_bar)
        wf_layout.addWidget(self._wf_fix_policy_label)
        self._workflow_fix_policy_combo = QComboBox(self._workflow_bar)
        self._workflow_fix_policy_combo.setObjectName("workflowFixPolicyCombo")
        for key, policy_val in _SUPERVISOR_FIX_POLICY_OPTIONS:
            self._workflow_fix_policy_combo.addItem(tr(key), policy_val.value)
        wf_layout.addWidget(self._workflow_fix_policy_combo)

        self._verify_cmd_label = QLabel(tr("window.wf.verify_cmd_label"), self._workflow_bar)
        wf_layout.addWidget(self._verify_cmd_label)
        self._verify_cmd_input = QLineEdit(self._workflow_bar)
        self._verify_cmd_input.setObjectName("verifyCmdInput")
        self._verify_cmd_input.setPlaceholderText(tr("window.wf.verify_cmd_placeholder"))
        self._verify_cmd_input.setMinimumWidth(150)
        wf_layout.addWidget(self._verify_cmd_input, stretch=1)

        self._goal_rounds_label = QLabel(tr("window.wf.max_rounds_label"), self._workflow_bar)
        wf_layout.addWidget(self._goal_rounds_label)
        self._goal_rounds_spin = QSpinBox(self._workflow_bar)
        self._goal_rounds_spin.setObjectName("goalRoundsSpin")
        self._goal_rounds_spin.setRange(1, 50)
        self._goal_rounds_spin.setValue(3)
        wf_layout.addWidget(self._goal_rounds_spin)

        self._wf_plan_gate_check = QCheckBox(tr("window.wf.plan_gate"), self._workflow_bar)
        self._wf_plan_gate_check.setToolTip(tr("window.wf.plan_gate_tooltip"))
        wf_layout.addWidget(self._wf_plan_gate_check)

        self._wf_worktree_check = QCheckBox(tr("window.wf.worktree"), self._workflow_bar)
        self._wf_worktree_check.setToolTip(tr("window.wf.worktree_tooltip"))
        wf_layout.addWidget(self._wf_worktree_check)

        self._wf_visual_qa_check = QCheckBox(tr("window.wf.visual_qa"), self._workflow_bar)
        self._wf_visual_qa_check.setToolTip(tr("window.wf.visual_qa_tooltip"))
        wf_layout.addWidget(self._wf_visual_qa_check)

        self._wf_queues_btn = QPushButton(tr("window.wf.queues_btn"), self._workflow_bar)
        self._wf_queues_btn.setObjectName("secondaryButton")
        self._wf_queues_btn.setToolTip(tr("window.wf.queues_tooltip"))
        wf_layout.addWidget(self._wf_queues_btn)

        self._wf_attach_ref_btn = QPushButton(tr("window.wf.attach_ref_btn"), self._workflow_bar)
        self._wf_attach_ref_btn.setObjectName("secondaryButton")
        self._wf_attach_ref_btn.setToolTip(tr("window.wf.attach_ref_tooltip"))
        wf_layout.addWidget(self._wf_attach_ref_btn)

        self._sync_workflow_bar_from_config(self._controller.config)
        self._update_workflow_bar_visibility()
        root_layout.addWidget(self._workflow_bar)

        # 3-pane main splitter
        self._splitter = QSplitter(Qt.Orientation.Horizontal, central)
        self._sidebar = ProjectSidebarWidget(self._splitter)
        self._chat_panel = ChatPanelWidget(self._splitter)

        self._right_tabs = QTabWidget(self._splitter)
        self._right_tabs.setObjectName("rightPaneTabs")
        self._diff_viewer = NativeDiffPanelWidget(self._right_tabs)
        self._mission_inspector = MissionInspectorWidget(
            self._right_tabs,
            theme=self._current_theme,
        )
        self._subagents_panel = SubagentsPanelWidget(
            self._right_tabs,
            theme=self._current_theme,
        )
        self._right_tabs.addTab(self._diff_viewer, tr("window.tab.diff"))
        self._right_tabs.addTab(self._mission_inspector, tr("window.tab.mission"))
        self._right_tabs.addTab(self._subagents_panel, tr("window.tab.subagents"))
        self._right_tabs.setTabEnabled(2, False)

        # Hidden provider state backing the combined Model/Reasoning selector.
        self._provider_combo = QComboBox(self._chat_panel)
        self._provider_combo.setObjectName("providerCombo")
        self._provider_combo.setToolTip(tr("window.provider_tooltip"))
        self._provider_combo.setVisible(False)
        self._populate_provider_combo(select_provider=provider)

        self._model_picker_button = QToolButton(self._chat_panel)
        self._model_picker_button.setObjectName("modelPickerButton")
        self._model_picker_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._model_picker_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        self._model_picker_button.setMinimumWidth(190)
        self._model_picker_button.setMaximumWidth(340)
        self._model_picker_menu = QMenu(self._model_picker_button)
        self._model_picker_menu.aboutToShow.connect(self._rebuild_model_picker_menu)
        self._model_picker_button.setMenu(self._model_picker_menu)

        # Hidden synced QLineEdit preserved for programmatic access & autocomplete tests.
        self._model_input = QLineEdit(self._chat_panel)
        self._model_input.setObjectName("modelInput")
        self._model_input.setVisible(False)
        self._model_completer_model = QStringListModel(self)
        self._model_completer = QCompleter(self._model_completer_model, self)
        self._model_completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._model_completer.setFilterMode(Qt.MatchFlag.MatchContains)
        self._model_input.setCompleter(self._model_completer)
        resolved_model = model or _DEFAULT_MODELS.get(provider, self._controller.config.model)
        self._model_input.setText(resolved_model)
        self.set_available_models([resolved_model])
        self._refresh_model_picker_label()
        self._rebuild_model_picker_menu()

        self._chat_panel.attach_model_controls(self._model_picker_button)

        self._splitter.addWidget(self._sidebar)
        self._splitter.addWidget(self._chat_panel)
        self._splitter.addWidget(self._right_tabs)
        self._splitter.setStretchFactor(0, 1)
        self._splitter.setStretchFactor(1, 3)
        self._splitter.setStretchFactor(2, 2)
        self._splitter.setSizes([270, 680, 410])

        root_layout.addWidget(self._splitter, stretch=1)
        self.setCentralWidget(central)

        # Bottom status bar with context meter & token count
        status_bar = QStatusBar(self)
        self.setStatusBar(status_bar)

        self._status_message = QLabel(tr("window.status.ready"), status_bar)
        status_bar.addWidget(self._status_message, stretch=1)

        self._context_progress = QProgressBar(status_bar)
        self._context_progress.setObjectName("contextProgress")
        self._context_progress.setRange(0, 100)
        self._context_progress.setValue(0)
        self._context_progress.setFixedWidth(150)
        self._context_progress.setFormat(tr("window.status.context_format"))
        status_bar.addPermanentWidget(self._context_progress)

        ctx_window = self._controller.config.effective_context_window(provider, resolved_model)
        self._token_label = QPushButton(
            tr("window.status.tokens_count", used=0, window=ctx_window),
            status_bar,
        )
        self._token_label.setObjectName("statusTokenButton")
        self._token_label.setCursor(Qt.CursorShape.PointingHandCursor)
        self._token_label.setToolTip(tr("window.status.tokens_tooltip_default"))
        self._token_label.clicked.connect(
            lambda _checked=False: self.open_settings_dialog(initial_tab=1)
        )
        status_bar.addPermanentWidget(self._token_label)

    def _wire_signals(self) -> None:
        self._mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        self._workflow_strategy_combo.currentIndexChanged.connect(
            self._on_workflow_strategy_changed
        )
        self._wf_queues_btn.clicked.connect(
            lambda _checked=False: self.open_settings_dialog(initial_tab=3)
        )
        self._wf_attach_ref_btn.clicked.connect(
            lambda _checked=False: self._on_attach_workflow_reference()
        )
        self._provider_combo.currentTextChanged.connect(self._on_provider_changed)
        self._model_input.textChanged.connect(lambda _text: self._refresh_model_picker_label())
        self._settings_button.clicked.connect(lambda _checked=False: self.open_settings_dialog())
        self._settings_shortcut.activated.connect(lambda: self.open_settings_dialog())
        self._theme_button.clicked.connect(self.toggle_theme)

        self._sidebar.project_added.connect(self._on_project_added)
        self._sidebar.project_created.connect(self._on_project_created)
        self._sidebar.project_updated.connect(self._on_project_updated)
        self._sidebar.project_folder_added.connect(self._on_project_folder_added)
        self._sidebar.project_selected.connect(self._on_project_selected)
        self._sidebar.project_removed.connect(self._on_project_removed)
        self._sidebar.show_all_changed.connect(self._on_show_all_changed)
        self._sidebar.new_thread_requested.connect(self._on_new_thread_requested)
        self._sidebar.fork_thread_requested.connect(self._on_fork_thread_requested)
        self._sidebar.worktrees_requested.connect(self._on_worktrees_requested)
        self._sidebar.thread_selected.connect(self.select_thread)
        self._sidebar.search_changed.connect(self._on_search_changed)

        self._chat_panel.prompt_submitted.connect(self._on_prompt_submitted)
        self._chat_panel.command_requested.connect(self._on_command_requested)
        self._chat_panel.steer_requested.connect(self._on_steer_requested)
        self._chat_panel.workflow_plan_approved.connect(self._on_workflow_plan_approved)
        self._chat_panel.workflow_plan_revise_requested.connect(
            self._on_workflow_plan_revise_requested
        )
        self._chat_panel.workflow_cancel_requested.connect(self._on_workflow_cancel_requested)
        self._chat_panel.regenerate_requested.connect(self._on_regenerate_requested)
        self._chat_panel.edit_message_requested.connect(self._on_edit_message_requested)
        self._chat_panel.fork_from_item_requested.connect(self._on_fork_from_item_requested)
        self._chat_panel.copied_feedback.connect(self._status_message.setText)
        self._chat_panel.parent_thread_clicked.connect(self._on_parent_thread_clicked)
        self._chat_panel.apply_worktree_requested.connect(self._on_apply_worktree_requested)
        self._chat_panel.auto_approve_toggled.connect(self._on_auto_approve_toggled)
        self._chat_panel.interrupt_requested.connect(self._on_interrupt_requested)
        self._chat_panel.approval_decided.connect(self._on_approval_decided)

        # Mission Inspector signals -> workflow controller actions
        self._mission_inspector.pause_requested.connect(self._on_workflow_pause_requested)
        self._mission_inspector.resume_requested.connect(self._on_workflow_resume_requested)
        self._mission_inspector.cancel_requested.connect(self._on_workflow_cancel_requested)
        self._mission_inspector.rollback_requested.connect(self._on_workflow_rollback_requested)
        self._mission_inspector.attach_reference_requested.connect(
            self._on_attach_workflow_reference
        )

        # Inline diff comments -> chat prompt composer
        self._diff_viewer.inline_comment_requested.connect(
            self._chat_panel.insert_inline_comment
        )
        self._diff_viewer.file_selected.connect(self._on_diff_file_selected)
        self._diff_viewer.refresh_git_requested.connect(self._on_refresh_git_changes)
        self._diff_viewer.generate_commit_requested.connect(self._on_generate_commit_requested)
        self._diff_viewer.commit_requested.connect(self._on_commit_requested)

        # Subagents tab -> lazy history hydration & refresh
        self._subagents_panel.subagent_selected.connect(self._on_subagent_selected)
        self._subagents_panel.refresh_requested.connect(self._on_subagent_refresh_requested)

    def selected_provider(self) -> str:
        return self._provider_combo.currentText().strip() or "ollama"

    def selected_model(self) -> str:
        text = self._model_input.text().strip()
        return text or _DEFAULT_MODELS.get(self.selected_provider(), "qwen2.5-coder:14b")

    def selected_reasoning_effort(self) -> ReasoningEffort | None:
        """Return currently selected reasoning effort, or ``None`` if disabled for this model."""
        cfg = self._controller.config
        prov_id = self.selected_provider()
        model_id = self.selected_model()
        saved = cfg.get_provider_model(prov_id, model_id)
        if saved is not None:
            if not saved.reasoning_supported:
                return None
            if (
                self._selected_reasoning_effort is not None
                and (
                    not saved.supported_reasoning_efforts
                    or self._selected_reasoning_effort in saved.supported_reasoning_efforts
                )
            ):
                return self._selected_reasoning_effort
            return saved.default_reasoning_effort
        prov_cfg = cfg.model_providers.get(prov_id)
        if prov_cfg is not None and not prov_cfg.capabilities.reasoning:
            return None
        return self._selected_reasoning_effort or cfg.model_reasoning_effort

    def _refresh_model_picker_label(self) -> None:
        prov_id = self.selected_provider()
        model_id = self.selected_model()
        cfg = self._controller.config
        saved = cfg.get_provider_model(prov_id, model_id)
        label = (
            saved.display_name.strip()
            if saved is not None and saved.display_name.strip()
            else model_id
        )
        effort = self.selected_reasoning_effort()
        if effort is not None:
            effort_text = _reasoning_label(effort)
            self._model_picker_button.setText(f"{label}  ·  {effort_text}")
        else:
            self._model_picker_button.setText(label)
        ctx_window = cfg.effective_context_window(prov_id, model_id)
        reasoning_text = _reasoning_code(effort) if effort is not None else tr("reasoning.off")
        self._model_picker_button.setToolTip(
            tr(
                "window.model_picker_tooltip",
                provider=prov_id,
                model=model_id,
                ctx_window=ctx_window,
                reasoning=reasoning_text,
            )
        )

    def _add_model_menu_entry(
        self,
        parent_menu: QMenu,
        *,
        provider_id: str,
        model_id: str,
        display_name: str = "",
        context_window: int | None = None,
        reasoning_supported: bool = True,
        default_effort: ReasoningEffort = ReasoningEffort.MEDIUM,
        allowed_efforts: list[ReasoningEffort] | None = None,
    ) -> None:
        cur_provider = self.selected_provider()
        cur_model = self.selected_model()
        cur_effort = self.selected_reasoning_effort()
        is_active = provider_id == cur_provider and model_id == cur_model

        base_name = (
            f"{display_name.strip()} ({model_id})"
            if display_name.strip() and display_name.strip() != model_id
            else model_id
        )
        ctx_suffix = f" · {context_window // 1000}k" if context_window else ""
        prefix = "✓ " if is_active else ""

        if reasoning_supported:
            efforts = list(allowed_efforts) if allowed_efforts else list(_ALL_REASONING_EFFORTS)
            submenu = parent_menu.addMenu(f"{prefix}{base_name}{ctx_suffix}")
            self._model_submenus.append(submenu)
            for effort in efforts:
                effort_label = _reasoning_label(effort)
                if effort == default_effort:
                    effort_label = tr("reasoning.default_suffix", effort=effort_label)
                act = submenu.addAction(effort_label)
                act.setCheckable(True)
                act.setChecked(is_active and cur_effort == effort)
                act.triggered.connect(
                    partial(
                        self._on_model_menu_triggered,
                        provider_id,
                        model_id,
                        effort,
                    )
                )
        else:
            no_reasoning = tr("reasoning.no_reasoning")
            act = parent_menu.addAction(f"{prefix}{base_name}{ctx_suffix} · {no_reasoning}")
            act.setCheckable(True)
            act.setChecked(is_active)
            act.triggered.connect(
                partial(
                    self._on_model_menu_triggered,
                    provider_id,
                    model_id,
                    None,
                )
            )

    def _on_model_menu_triggered(
        self,
        provider_id: str,
        model_id: str,
        effort: ReasoningEffort | None,
        _checked: bool = False,
    ) -> None:
        self.select_provider_model(provider_id, model_id, reasoning_effort=effort)

    def _rebuild_model_picker_menu(self) -> None:
        self._model_picker_menu.clear()
        self._model_submenus.clear()

        cfg = self._controller.config
        cur_provider = self.selected_provider()
        cur_model = self.selected_model()
        prov_cfg = cfg.model_providers.get(cur_provider)

        header_title = (
            f"{prov_cfg.name} ({cur_provider})" if prov_cfg is not None else cur_provider
        )
        header_act = self._model_picker_menu.addAction(header_title)
        header_act.setEnabled(False)

        listed_ids: set[str] = set()
        if prov_cfg is not None:
            for model_cfg in prov_cfg.models:
                if not model_cfg.id.strip() or model_cfg.id in listed_ids:
                    continue
                listed_ids.add(model_cfg.id)
                self._add_model_menu_entry(
                    self._model_picker_menu,
                    provider_id=cur_provider,
                    model_id=model_cfg.id,
                    display_name=model_cfg.display_name,
                    context_window=model_cfg.context_window or prov_cfg.context_window,
                    reasoning_supported=model_cfg.reasoning_supported,
                    default_effort=model_cfg.default_reasoning_effort,
                    allowed_efforts=list(model_cfg.supported_reasoning_efforts),
                )

        # Ensure current model and any discovered models for this provider remain selectable.
        fallback_reasoning = prov_cfg.capabilities.reasoning if prov_cfg is not None else False
        fallback_ctx = prov_cfg.context_window if prov_cfg is not None else None
        extra_models: list[str] = []
        if cur_model and cur_model not in listed_ids:
            extra_models.append(cur_model)
        for discovered in self._available_models:
            if discovered and discovered not in listed_ids and discovered not in extra_models:
                extra_models.append(discovered)
        for extra_id in extra_models:
            listed_ids.add(extra_id)
            self._add_model_menu_entry(
                self._model_picker_menu,
                provider_id=cur_provider,
                model_id=extra_id,
                context_window=fallback_ctx,
                reasoning_supported=fallback_reasoning,
                default_effort=cfg.model_reasoning_effort,
            )

        # Other saved providers marked show_in_chat as cascading submenus.
        other_providers = [
            (pid, pcfg)
            for pid, pcfg in cfg.model_providers.items()
            if pid != cur_provider and pcfg.show_in_chat
        ]
        if other_providers:
            self._model_picker_menu.addSeparator()
            other_hdr = self._model_picker_menu.addAction(
                tr("window.model_menu.other_providers")
            )
            other_hdr.setEnabled(False)
            for other_pid, other_cfg in other_providers:
                prov_submenu = self._model_picker_menu.addMenu(
                    f"{other_cfg.name} ({other_pid})"
                )
                self._model_submenus.append(prov_submenu)
                if other_cfg.models:
                    for model_cfg in other_cfg.models:
                        if not model_cfg.id.strip():
                            continue
                        self._add_model_menu_entry(
                            prov_submenu,
                            provider_id=other_pid,
                            model_id=model_cfg.id,
                            display_name=model_cfg.display_name,
                            context_window=model_cfg.context_window or other_cfg.context_window,
                            reasoning_supported=model_cfg.reasoning_supported,
                            default_effort=model_cfg.default_reasoning_effort,
                            allowed_efforts=list(model_cfg.supported_reasoning_efforts),
                        )
                else:
                    default_id = _DEFAULT_MODELS.get(other_pid, cfg.model)
                    self._add_model_menu_entry(
                        prov_submenu,
                        provider_id=other_pid,
                        model_id=default_id,
                        context_window=other_cfg.context_window,
                        reasoning_supported=other_cfg.capabilities.reasoning,
                        default_effort=cfg.model_reasoning_effort,
                    )

        self._model_picker_menu.addSeparator()
        custom_act = self._model_picker_menu.addAction(tr("window.model_menu.custom_model"))
        custom_act.triggered.connect(lambda _checked=False: self._prompt_custom_model())
        configure_act = self._model_picker_menu.addAction(
            tr("window.model_menu.configure_models")
        )
        configure_act.triggered.connect(
            lambda _checked=False: self.open_settings_dialog(
                initial_tab=0,
                initial_provider=cur_provider,
            )
        )

    def _prompt_custom_model(self) -> None:
        current = self.selected_model()
        text, accepted = QInputDialog.getText(
            self,
            tr("window.custom_model.title"),
            tr("window.custom_model.prompt", provider=self.selected_provider()),
            text=current,
        )
        cleaned = text.strip()
        if accepted and cleaned:
            self.select_provider_model(
                self.selected_provider(),
                cleaned,
                reasoning_effort=self._selected_reasoning_effort,
            )

    def select_provider_model(
        self,
        provider_id: str,
        model_id: str,
        *,
        reasoning_effort: ReasoningEffort | None = None,
        pin_to_active_thread: bool = True,
    ) -> None:
        """Switch active chat's provider, model, and reasoning effort live from the composer."""
        cleaned_provider = provider_id.strip() or self.selected_provider()
        cleaned_model = model_id.strip() or self.selected_model()

        if self._provider_combo.findText(cleaned_provider) < 0:
            self._populate_provider_combo(select_provider=cleaned_provider)
        else:
            self._provider_combo.blockSignals(True)
            try:
                self._provider_combo.setCurrentText(cleaned_provider)
            finally:
                self._provider_combo.blockSignals(False)

        self._model_input.blockSignals(True)
        try:
            self._model_input.setText(cleaned_model)
        finally:
            self._model_input.blockSignals(False)

        cfg = self._controller.config
        saved = cfg.get_provider_model(cleaned_provider, cleaned_model)
        prov_cfg = cfg.model_providers.get(cleaned_provider)
        if saved is not None:
            if not saved.reasoning_supported:
                self._selected_reasoning_effort = None
            elif reasoning_effort is not None:
                self._selected_reasoning_effort = reasoning_effort
            else:
                self._selected_reasoning_effort = saved.default_reasoning_effort
        elif prov_cfg is not None and not prov_cfg.capabilities.reasoning:
            self._selected_reasoning_effort = None
        else:
            self._selected_reasoning_effort = (
                reasoning_effort
                if reasoning_effort is not None
                else cfg.model_reasoning_effort
            )

        if pin_to_active_thread and self._active_thread_id is not None:
            # Pin provider + model + reasoning specifically to THIS chat thread!
            pinned = self._controller.pin_thread_model(
                self._active_thread_id,
                provider=cleaned_provider,
                model=cleaned_model,
                reasoning_effort=self._selected_reasoning_effort,
            )
            if pinned is not None:
                self._update_context_status(pinned)
        else:
            eff_window = cfg.effective_context_window(cleaned_provider, cleaned_model)
            self._token_label.setText(
                tr("window.status.tokens_count", used=0, window=eff_window)
            )

        available = list(self._available_models_by_provider.get(cleaned_provider, []))
        if cleaned_model and cleaned_model not in available:
            available.insert(0, cleaned_model)
        self.set_available_models(available, provider_id=cleaned_provider)
        self._refresh_model_picker_label()
        self._rebuild_model_picker_menu()
        effort_tag = (
            f" ({_reasoning_code(self._selected_reasoning_effort)})"
            if self._selected_reasoning_effort is not None
            else ""
        )
        status_key = (
            "window.status.pinned_model"
            if (pin_to_active_thread and self._active_thread_id is not None)
            else "window.status.selected_model"
        )
        self._status_message.setText(
            tr(
                status_key,
                provider=cleaned_provider,
                model=cleaned_model,
                effort_tag=effort_tag,
            )
        )

    def _sync_composer_selection_from_thread(self, model: ThreadUiModel) -> None:
        """Restore the chat composer's provider/model/reasoning picker from ``model.thread``."""
        self.select_provider_model(
            model.thread.provider,
            model.thread.model,
            reasoning_effort=model.thread.reasoning_effort,
            pin_to_active_thread=False,
        )

    def selected_mode(self) -> WorkMode:
        raw = self._mode_combo.currentData()
        if isinstance(raw, str):
            try:
                return WorkMode(raw)
            except ValueError:
                pass
        return WorkMode.DEFAULT

    def _selected_workflow_strategy(self) -> WorkflowContextStrategy:
        raw = self._workflow_strategy_combo.currentData()
        if isinstance(raw, str):
            try:
                return WorkflowContextStrategy(raw)
            except ValueError:
                pass
        return WorkflowContextStrategy.RALPH_LOOP

    def _selected_workflow_fix_policy(self) -> SupervisorFixPolicy:
        raw = self._workflow_fix_policy_combo.currentData()
        if isinstance(raw, str):
            try:
                return SupervisorFixPolicy(raw)
            except ValueError:
                pass
        return SupervisorFixPolicy.HYBRID

    def _sync_workflow_bar_from_config(self, config: CodexConfig) -> None:
        """Populate the quick Goal/Workflow bar controls from ``config.workflow``."""
        wf = config.workflow
        strat_idx = self._workflow_strategy_combo.findData(wf.context_strategy.value)
        if strat_idx >= 0:
            self._workflow_strategy_combo.blockSignals(True)
            try:
                self._workflow_strategy_combo.setCurrentIndex(strat_idx)
            finally:
                self._workflow_strategy_combo.blockSignals(False)

        policy_idx = self._workflow_fix_policy_combo.findData(wf.supervisor_fix_policy.value)
        if policy_idx >= 0:
            self._workflow_fix_policy_combo.blockSignals(True)
            try:
                self._workflow_fix_policy_combo.setCurrentIndex(policy_idx)
            finally:
                self._workflow_fix_policy_combo.blockSignals(False)

        self._wf_plan_gate_check.setChecked(wf.require_plan_approval)
        self._wf_worktree_check.setChecked(wf.use_worktree)
        self._wf_visual_qa_check.setChecked(wf.enable_visual_qa)
        if wf.verify_commands:
            self._verify_cmd_input.setText(wf.verify_commands[0])
        self._update_workflow_bar_visibility()

    def _update_workflow_bar_visibility(self) -> None:
        """Show Goal or Long-Horizon workflow controls cleanly based on selected mode."""
        mode = self.selected_mode()
        is_goal = mode == WorkMode.GOAL
        is_workflow = mode == WorkMode.WORKFLOW
        self._workflow_bar.setVisible(is_goal or is_workflow)

        self._wf_strategy_label.setVisible(is_workflow)
        self._workflow_strategy_combo.setVisible(is_workflow)

        is_supervisor = (
            is_workflow
            and self._selected_workflow_strategy()
            == WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR
        )
        self._wf_fix_policy_label.setVisible(is_workflow)
        self._workflow_fix_policy_combo.setVisible(is_workflow)
        self._wf_fix_policy_label.setEnabled(is_supervisor)
        self._workflow_fix_policy_combo.setEnabled(is_supervisor)

        self._verify_cmd_label.setVisible(is_goal or is_workflow)
        self._verify_cmd_input.setVisible(is_goal or is_workflow)

        self._goal_rounds_label.setVisible(is_goal)
        self._goal_rounds_spin.setVisible(is_goal)

        self._wf_plan_gate_check.setVisible(is_workflow)
        self._wf_worktree_check.setVisible(is_workflow)
        self._wf_visual_qa_check.setVisible(is_workflow)
        self._wf_queues_btn.setVisible(is_workflow)
        self._wf_attach_ref_btn.setVisible(is_workflow)

    def _on_mode_changed(self, _index: int) -> None:
        self._update_workflow_bar_visibility()

    def _on_workflow_strategy_changed(self, _index: int) -> None:
        self._update_workflow_bar_visibility()

    def _build_effective_workflow_config(self) -> WorkflowConfig:
        """Build effective ``WorkflowConfig`` merging Settings defaults with quick-bar overrides."""
        wf_cfg = self._controller.config.workflow.model_copy(deep=True)
        wf_cfg.context_strategy = self._selected_workflow_strategy()
        wf_cfg.supervisor_fix_policy = self._selected_workflow_fix_policy()
        wf_cfg.require_plan_approval = self._wf_plan_gate_check.isChecked()
        wf_cfg.use_worktree = self._wf_worktree_check.isChecked()
        wf_cfg.enable_visual_qa = self._wf_visual_qa_check.isChecked()
        verify_cmd = self._verify_cmd_input.text().strip()
        if verify_cmd and (
            not wf_cfg.verify_commands or wf_cfg.verify_commands[0] != verify_cmd
        ):
            wf_cfg.verify_commands = [verify_cmd]
        return wf_cfg

    def _sync_mission_inspector(self, model: ThreadUiModel) -> None:
        """Update Mission Inspector widget and auto-focus Mission tab on active phase entry."""
        wf_state = model.workflow_state
        self._mission_inspector.set_workflow_state(wf_state)
        thread_id = model.thread.id
        new_phase = wf_state.phase if wf_state is not None else None
        prev_phase = self._last_workflow_phase_by_thread.get(thread_id)
        self._last_workflow_phase_by_thread[thread_id] = new_phase
        if new_phase in _MISSION_AUTO_FOCUS_PHASES and new_phase != prev_phase:
            self._right_tabs.setCurrentWidget(self._mission_inspector)

    @staticmethod
    def _build_subagent_summary(
        child_id: str,
        child_model: ThreadUiModel | None,
        collab_items: list[CollabToolCallItem],
    ) -> SubagentSummary:
        role = ""
        title = ""
        prompt = ""
        result = ""
        provider = ""
        model_name = ""
        worktree_path: str | None = None
        activity_text = ""
        last_error: str | None = None
        run_state: ThreadRunState = "idle"

        for ci in collab_items:
            if not role and ci.agent_role not in {
                "wait_agent",
                "send_input",
                "close_agent",
                "list_agents",
            }:
                role = ci.agent_role
            if not prompt and ci.prompt.strip():
                prompt = ci.prompt.strip()
            if ci.result.strip():
                result = ci.result.strip()

        if child_model is not None:
            role = child_model.thread.subagent_role or role or "default"
            title = child_model.thread.title.strip()
            provider = child_model.thread.provider
            model_name = child_model.thread.model
            worktree_path = child_model.thread.worktree_path
            activity_text = child_model.activity_text
            last_error = child_model.last_error
            run_state = child_model.run_state
        else:
            role = role or "default"
            if collab_items:
                last_ci = collab_items[-1]
                if last_ci.status == ItemStatus.FAILED or (
                    last_ci.execution_status == ToolExecutionStatus.FAILED
                ):
                    run_state = "error"
                elif last_ci.status == ItemStatus.IN_PROGRESS or last_ci.execution_status in {
                    ToolExecutionStatus.PLANNED,
                    ToolExecutionStatus.RUNNING,
                }:
                    run_state = "running"

        if not title:
            prompt_preview = " ".join(prompt.split())[:52] if prompt else child_id
            title = f"[{role}] {prompt_preview}"

        return SubagentSummary(
            child_thread_id=child_id,
            role=role,
            title=title,
            prompt=prompt,
            result=result,
            run_state=run_state,
            provider=provider,
            model=model_name,
            worktree_path=worktree_path,
            activity_text=activity_text,
            last_error=last_error,
        )

    def _sync_subagents_panel(self, active_model: ThreadUiModel | None) -> None:
        if active_model is None:
            self._subagents_panel.set_subagents([])
            if self._right_tabs.currentIndex() == 2:
                self._right_tabs.setCurrentIndex(0)
            self._right_tabs.setTabEnabled(2, False)
            self._right_tabs.setTabText(2, tr("window.tab.subagents"))
            return

        raw_subagents = self._controller.get_subagents_for_thread(active_model.thread.id)
        summaries: list[SubagentSummary] = []
        child_models: dict[str, ThreadUiModel] = {}
        for child_id, child_model, collab_items in raw_subagents:
            summaries.append(self._build_subagent_summary(child_id, child_model, collab_items))
            if child_model is not None:
                child_models[child_id] = child_model

        has_subagents = len(summaries) > 0
        if not has_subagents and self._right_tabs.currentIndex() == 2:
            self._right_tabs.setCurrentIndex(0)
        self._right_tabs.setTabEnabled(2, has_subagents)
        self._right_tabs.setTabText(
            2,
            tr("window.tab.subagents_count", count=len(summaries))
            if has_subagents
            else tr("window.tab.subagents"),
        )
        self._subagents_panel.set_subagents(summaries, child_models=child_models)

    def _on_subagent_selected(self, child_thread_id: str) -> None:
        child_model = self._controller.get_thread_model(child_thread_id)
        if child_model is not None:
            self._subagents_panel.set_selected_child_model(child_model)
            if (
                not child_model.items
                and child_model.thread.last_seq > 1
                and self._controller.is_started
            ):
                self._schedule_task(self._controller.load_thread_history(child_thread_id))
        elif self._controller.is_started:
            self._schedule_task(self._controller.load_thread_history(child_thread_id))

    def _on_subagent_refresh_requested(self, child_thread_id: str) -> None:
        if self._controller.is_started:
            self._schedule_task(
                self._controller.load_thread_history(child_thread_id, force=True)
            )
        else:
            child_model = self._controller.get_thread_model(child_thread_id)
            if child_model is not None:
                self._subagents_panel.set_selected_child_model(child_model)

    def set_theme(self, theme: ThemeName) -> None:
        """Apply dark or light palette, Qt color scheme, QSS, and titlebar theme."""
        self._current_theme = theme
        qss = get_stylesheet(theme)
        palette = build_qpalette(theme)
        app = QApplication.instance()
        if isinstance(app, QApplication):
            style_hints = app.styleHints()
            if hasattr(style_hints, "setColorScheme"):
                scheme = Qt.ColorScheme.Light if theme == "light" else Qt.ColorScheme.Dark
                style_hints.setColorScheme(scheme)
            app.setPalette(palette)
            app.setStyleSheet(qss)
        self.setPalette(palette)
        self.setStyleSheet(qss)
        apply_window_titlebar_theme(self, theme)
        self._theme_button.setText(
            tr("window.theme_dark") if theme == "dark" else tr("window.theme_light")
        )
        self._sidebar.set_theme_mode(theme)
        self._chat_panel.set_theme_mode(theme)
        self._diff_viewer.set_theme_mode(theme)
        self._mission_inspector.set_theme_mode(theme)
        self._subagents_panel.set_theme_mode(theme)
        style = self.style()
        if style is not None:
            style.unpolish(self)
            style.polish(self)
        self.update()

    def toggle_theme(self) -> None:
        next_theme: ThemeName = "light" if self._current_theme == "dark" else "dark"
        self.set_theme(next_theme)

    @staticmethod
    def _retranslate_combo(
        combo: QComboBox,
        options: tuple[tuple[str, object], ...],
    ) -> None:
        combo.blockSignals(True)
        try:
            for idx, (key, _value) in enumerate(options):
                if idx < combo.count():
                    combo.setItemText(idx, tr(key))
        finally:
            combo.blockSignals(False)

    def set_language(self, lang: Language) -> None:
        """Switch active UI language and immediately retranslate the entire window."""
        self._current_language = set_i18n_language(lang)
        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        """Refresh all user-facing strings across the window and all child panes."""
        self.setWindowTitle(tr("window.title"))

        # Top toolbar
        self._mode_label.setText(tr("mode.label"))
        self._retranslate_combo(self._mode_combo, _MODE_OPTIONS)
        self._settings_button.setText(tr("window.settings_btn"))
        self._settings_button.setToolTip(tr("window.settings_tooltip"))
        self._theme_button.setText(
            tr("window.theme_dark") if self._current_theme == "dark" else tr("window.theme_light")
        )

        # Workflow / Goal quick-config bar (preserving combo selections)
        self._wf_strategy_label.setText(tr("window.wf.strategy_label"))
        self._retranslate_combo(self._workflow_strategy_combo, _WORKFLOW_STRATEGY_OPTIONS)
        self._wf_fix_policy_label.setText(tr("window.wf.fix_policy_label"))
        self._retranslate_combo(self._workflow_fix_policy_combo, _SUPERVISOR_FIX_POLICY_OPTIONS)
        self._verify_cmd_label.setText(tr("window.wf.verify_cmd_label"))
        self._verify_cmd_input.setPlaceholderText(tr("window.wf.verify_cmd_placeholder"))
        self._goal_rounds_label.setText(tr("window.wf.max_rounds_label"))
        self._wf_plan_gate_check.setText(tr("window.wf.plan_gate"))
        self._wf_plan_gate_check.setToolTip(tr("window.wf.plan_gate_tooltip"))
        self._wf_worktree_check.setText(tr("window.wf.worktree"))
        self._wf_worktree_check.setToolTip(tr("window.wf.worktree_tooltip"))
        self._wf_visual_qa_check.setText(tr("window.wf.visual_qa"))
        self._wf_visual_qa_check.setToolTip(tr("window.wf.visual_qa_tooltip"))
        self._wf_queues_btn.setText(tr("window.wf.queues_btn"))
        self._wf_queues_btn.setToolTip(tr("window.wf.queues_tooltip"))
        self._wf_attach_ref_btn.setText(tr("window.wf.attach_ref_btn"))
        self._wf_attach_ref_btn.setToolTip(tr("window.wf.attach_ref_tooltip"))

        # Right pane tabs
        self._right_tabs.setTabText(0, tr("window.tab.diff"))
        self._right_tabs.setTabText(1, tr("window.tab.mission"))
        sub_count = self._subagents_panel.subagents_list.count()
        self._right_tabs.setTabText(
            2,
            tr("window.tab.subagents_count", count=sub_count)
            if sub_count > 0
            else tr("window.tab.subagents"),
        )

        # Composer provider & model picker
        self._provider_combo.setToolTip(tr("window.provider_tooltip"))
        self._refresh_model_picker_label()
        self._rebuild_model_picker_menu()

        # Status bar
        self._context_progress.setFormat(tr("window.status.context_format"))
        active_model = (
            self._controller.get_thread_model(self._active_thread_id)
            if self._active_thread_id is not None
            else None
        )
        if active_model is not None:
            self._update_context_status(active_model)
            if active_model.run_state == "idle":
                self._status_message.setText(
                    tr(
                        "window.status.ready_model",
                        provider=active_model.thread.provider,
                        model=active_model.thread.model,
                    )
                )
        else:
            eff_window = self._controller.config.effective_context_window(
                self.selected_provider(),
                self.selected_model(),
            )
            self._token_label.setText(
                tr("window.status.tokens_count", used=0, window=eff_window)
            )
            self._token_label.setToolTip(tr("window.status.tokens_tooltip_default"))
            self._context_progress.setToolTip(tr("window.status.tokens_tooltip_default"))
            if self._status_message.text() in {
                tr("window.status.ready", lang="en"),
                tr("window.status.ready", lang="ru"),
            }:
                self._status_message.setText(tr("window.status.ready"))

        # Child panes
        self._sidebar.retranslate_ui()
        self._chat_panel.retranslate_ui()
        self._diff_viewer.retranslate_ui()
        self._mission_inspector.retranslate_ui()
        self._subagents_panel.retranslate_ui()

    def set_available_models(self, models: list[str], *, provider_id: str | None = None) -> None:
        """Update model suggestions for one provider without leaking them into other providers."""
        cleaned: list[str] = []
        for entry in models:
            name = entry.strip()
            if name and name not in cleaned:
                cleaned.append(name)
        target_provider = (provider_id or self.selected_provider()).strip()
        self._available_models_by_provider[target_provider] = cleaned
        if target_provider == self.selected_provider():
            self._available_models = cleaned
            self._model_completer_model.setStringList(cleaned)

    def _populate_provider_combo(self, *, select_provider: str | None = None) -> None:
        current = (
            select_provider
            if select_provider is not None
            else self._provider_combo.currentText().strip()
        )
        all_providers = self._controller.config.model_providers
        providers: list[str] = [
            pid for pid, pcfg in all_providers.items() if pcfg.show_in_chat
        ]
        if "fake" not in providers:
            providers.append("fake")
        # Keep explicitly pinned/selected provider visible if it exists (e.g. older thread)
        if current and current not in providers:
            if current in all_providers and select_provider is None and not (
                all_providers[current].show_in_chat
            ):
                # If the user hid the currently selected provider in Settings, fall back
                # to the first visible provider instead of keeping a hidden one selected.
                current = providers[0] if providers else ""
            elif current in all_providers or current == "fake" or select_provider is not None:
                providers.append(current)

        self._provider_combo.blockSignals(True)
        try:
            self._provider_combo.clear()
            for prov in providers:
                self._provider_combo.addItem(prov, prov)
            if current and current in providers:
                self._provider_combo.setCurrentText(current)
            elif providers:
                self._provider_combo.setCurrentIndex(0)
        finally:
            self._provider_combo.blockSignals(False)

    def _apply_keyring_changes(
        self,
        new_config: CodexConfig,
        *,
        pending_api_keys: dict[str, str] | None = None,
        cleared_api_keys: set[str] | None = None,
    ) -> None:
        previous_providers = self._controller.config.model_providers
        if cleared_api_keys:
            for pid in cleared_api_keys:
                provider_cfg = new_config.model_providers.get(pid) or previous_providers.get(pid)
                if provider_cfg is not None:
                    delete_api_key(provider_cfg)
        if pending_api_keys:
            for pid, api_key in pending_api_keys.items():
                provider_cfg = new_config.model_providers.get(pid)
                if provider_cfg is not None and api_key.strip():
                    save_api_key(provider_cfg, api_key.strip())

    def _apply_config_to_ui(
        self,
        config: CodexConfig,
        *,
        discovered_models: list[str] | None = None,
        discovered_models_by_provider: dict[str, list[str]] | None = None,
    ) -> None:
        if config.ui_language != get_language() or config.ui_language != self._current_language:
            self.set_language(config.ui_language)

        active_model = (
            self._controller.get_thread_model(self._active_thread_id)
            if self._active_thread_id is not None
            else None
        )
        preferred_provider = (
            active_model.thread.provider if active_model is not None else config.model_provider
        )
        preferred_model = active_model.thread.model if active_model is not None else config.model
        pref_cfg = config.model_providers.get(preferred_provider)
        if active_model is None and pref_cfg is not None and not pref_cfg.show_in_chat:
            visible_providers = [
                pid for pid, pcfg in config.model_providers.items() if pcfg.show_in_chat
            ]
            if visible_providers:
                preferred_provider = visible_providers[0]

        self._populate_provider_combo(select_provider=preferred_provider)
        if preferred_model:
            self._model_input.setText(preferred_model)

        saved_model = config.get_provider_model(preferred_provider, preferred_model)
        if active_model is not None:
            self._selected_reasoning_effort = active_model.thread.reasoning_effort
        elif saved_model is not None:
            self._selected_reasoning_effort = (
                saved_model.default_reasoning_effort
                if saved_model.reasoning_supported
                else None
            )
        else:
            prov_cfg = config.model_providers.get(preferred_provider)
            if prov_cfg is not None and not prov_cfg.capabilities.reasoning:
                self._selected_reasoning_effort = None
            else:
                self._selected_reasoning_effort = config.model_reasoning_effort

        models_by_provider = {
            pid: list(models) for pid, models in (discovered_models_by_provider or {}).items()
        }
        if discovered_models is not None and discovered_models_by_provider is None:
            models_by_provider[preferred_provider] = [
                *models_by_provider.get(preferred_provider, []),
                *discovered_models,
            ]
        for pid, provider_cfg in config.model_providers.items():
            candidates = [
                *([preferred_model] if pid == preferred_provider else []),
                *(model.id.strip() for model in provider_cfg.models if model.id.strip()),
                *models_by_provider.get(pid, []),
                *self._available_models_by_provider.get(pid, []),
            ]
            self.set_available_models(candidates, provider_id=pid)

        if active_model is not None:
            active_model.context_window = config.effective_context_window(
                active_model.thread.provider,
                active_model.thread.model,
            )
            self._update_context_status(active_model)
        else:
            eff_window = config.effective_context_window(
                self.selected_provider(),
                self.selected_model(),
            )
            self._token_label.setText(
                tr("window.status.tokens_count", used=0, window=eff_window)
            )

        self._refresh_model_picker_label()
        self._rebuild_model_picker_menu()
        self._sync_workflow_bar_from_config(config)

        from codex_desktop.main import configure_desktop_logging

        configure_desktop_logging(enabled=config.debug_logging)

        self._status_message.setText(
            tr(
                "window.status.settings_updated",
                provider=config.model_provider,
                model=config.model,
            )
        )

    async def _sync_threads_after_storage_change(self) -> None:
        if self._controller.is_started:
            threads = await self._controller.refresh_threads()
            self._thread_order = [t.id for t in threads]
        else:
            self._thread_order = []
        self._refresh_sidebar_threads()
        if (
            self._active_thread_id is not None
            and self._controller.get_thread_model(self._active_thread_id) is None
        ):
            self._active_thread_id = None
            self._controller.set_active_thread_id(None)
            visible_ids = self._visible_thread_ids()
            if visible_ids:
                self.select_thread(visible_ids[0])
            else:
                self._chat_panel.clear_conversation()
                self._diff_viewer.set_changes({})
                self._mission_inspector.set_workflow_state(None)
                self._sync_subagents_panel(None)

    async def apply_settings(
        self,
        new_config: CodexConfig,
        *,
        pending_api_keys: dict[str, str] | None = None,
        cleared_api_keys: set[str] | None = None,
        discovered_models: list[str] | None = None,
        discovered_models_by_provider: dict[str, list[str]] | None = None,
        persist: bool = True,
    ) -> CodexConfig:
        """Persist keyring changes + config, live-reload controller, and refresh window UI."""
        prev_storage_root = resolve_chat_storage_root(self._controller.config)
        self._apply_keyring_changes(
            new_config,
            pending_api_keys=pending_api_keys,
            cleared_api_keys=cleared_api_keys,
        )
        updated = await self._controller.update_config(new_config, persist=persist)
        self._apply_config_to_ui(
            updated,
            discovered_models=discovered_models,
            discovered_models_by_provider=discovered_models_by_provider,
        )
        if resolve_chat_storage_root(updated) != prev_storage_root:
            await self._sync_threads_after_storage_change()
        return updated

    def open_settings_dialog(
        self,
        *,
        initial_tab: int = 0,
        initial_provider: str | None = None,
    ) -> None:
        """Open the native API Provider & Settings dialog and apply accepted changes live."""
        dialog = SettingsDialog(
            self._controller.config,
            cwd=self._active_workspace_cwd(),
            initial_tab=initial_tab,
            parent=self,
        )
        dialog.prune_requested.connect(partial(self._on_settings_prune_requested, dialog))
        if initial_provider:
            dialog.select_provider(initial_provider)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return

        new_cfg = dialog.result_config()
        pending_keys = dialog.pending_api_keys()
        cleared_keys = dialog.cleared_api_keys()
        discovered = dialog.discovered_models()
        discovered_by_provider = dialog.discovered_models_by_provider()

        self._apply_keyring_changes(
            new_cfg,
            pending_api_keys=pending_keys,
            cleared_api_keys=cleared_keys,
        )

        try:
            asyncio.get_running_loop()
        except RuntimeError:
            updated = asyncio.run(self._controller.update_config(new_cfg, persist=True))
            self._apply_config_to_ui(
                updated,
                discovered_models=discovered,
                discovered_models_by_provider=discovered_by_provider,
            )
            return

        self._apply_config_to_ui(
            new_cfg,
            discovered_models=discovered,
            discovered_models_by_provider=discovered_by_provider,
        )
        self._schedule_task(
            self._apply_config_async(
                new_cfg,
                discovered_models=discovered,
                discovered_models_by_provider=discovered_by_provider,
            )
        )

    async def _apply_config_async(
        self,
        new_config: CodexConfig,
        *,
        discovered_models: list[str] | None = None,
        discovered_models_by_provider: dict[str, list[str]] | None = None,
    ) -> None:
        prev_storage_root = resolve_chat_storage_root(self._controller.config)
        updated = await self._controller.update_config(new_config, persist=True)
        self._apply_config_to_ui(
            updated,
            discovered_models=discovered_models,
            discovered_models_by_provider=discovered_models_by_provider,
        )
        if resolve_chat_storage_root(updated) != prev_storage_root:
            await self._sync_threads_after_storage_change()

    @property
    def manual_prune_task(self) -> asyncio.Task[Any] | None:
        """Return the currently running manual session prune task, if any."""
        return self._manual_prune_task

    def _resolve_dialog_parent(self, candidate: QWidget | None) -> QWidget:
        if candidate is not None:
            try:
                if candidate.isVisible():
                    return candidate
            except RuntimeError:
                pass
        return self

    def _set_prune_button_enabled(self, dialog: SettingsDialog | None, enabled: bool) -> None:
        if dialog is None:
            return
        try:
            if enabled:
                dialog.prune_now_button.setEnabled(
                    dialog.retention_enabled_checkbox.isChecked()
                )
            else:
                dialog.prune_now_button.setEnabled(False)
        except RuntimeError:
            pass

    def _on_settings_prune_requested(
        self,
        dialog: SettingsDialog,
        payload: object,
    ) -> asyncio.Task[Any] | None:
        """Schedule the two-step preview -> confirm -> prune flow from SettingsDialog."""
        if self._shutting_down:
            return None
        if self._manual_prune_task is not None and not self._manual_prune_task.done():
            return self._manual_prune_task

        coro = self._run_manual_prune_flow(parent=dialog, payload=payload)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(coro)
            return None

        task = self._schedule_task(coro)
        self._manual_prune_task = task
        return task

    async def _run_manual_prune_flow(
        self,
        *,
        parent: SettingsDialog | None,
        payload: object,
    ) -> None:
        """Preview matching sessions (dry_run=True), ask confirmation, and prune on Yes."""
        raw = payload if isinstance(payload, dict) else {}
        raw_days = raw.get("retention_days")
        retention_days = (
            raw_days
            if isinstance(raw_days, int) and not isinstance(raw_days, bool) and raw_days > 0
            else None
        )
        raw_max = raw.get("max_sessions")
        max_sessions = (
            raw_max
            if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max > 0
            else None
        )
        raw_archived = raw.get("archived_only")
        archived_only = bool(raw_archived) if raw_archived is not None else None

        title = tr("settings.retention.confirm_title")
        self._set_prune_button_enabled(parent, False)
        try:
            if retention_days is None and max_sessions is None:
                QMessageBox.information(
                    self._resolve_dialog_parent(parent),
                    title,
                    tr("settings.retention.result_none"),
                )
                return

            try:
                dry_result = await self._controller.prune_threads(
                    retention_days=retention_days,
                    max_sessions=max_sessions,
                    archived_only=archived_only,
                    dry_run=True,
                )
            except Exception as exc:
                QMessageBox.warning(
                    self._resolve_dialog_parent(parent),
                    title,
                    tr("common.error_detail", error=exc),
                )
                return

            if not dry_result.pruned_thread_ids:
                QMessageBox.information(
                    self._resolve_dialog_parent(parent),
                    title,
                    tr("settings.retention.result_none"),
                )
                return

            answer = QMessageBox.question(
                self._resolve_dialog_parent(parent),
                title,
                tr(
                    "settings.retention.confirm_body",
                    count=len(dry_result.pruned_thread_ids),
                    bytes=f"{dry_result.freed_bytes:,}",
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return

            try:
                final_result = await self._controller.prune_threads(
                    retention_days=retention_days,
                    max_sessions=max_sessions,
                    archived_only=archived_only,
                    dry_run=False,
                )
            except Exception as exc:
                QMessageBox.warning(
                    self._resolve_dialog_parent(parent),
                    title,
                    tr("common.error_detail", error=exc),
                )
                return

            pruned_set = set(final_result.pruned_thread_ids)
            if self._controller.is_started:
                threads = await self._controller.refresh_threads()
                self._thread_order = [t.id for t in threads]
            elif pruned_set:
                self._thread_order = [
                    tid for tid in self._thread_order if tid not in pruned_set
                ]

            self._refresh_sidebar_threads()

            if self._active_thread_id is not None and (
                self._active_thread_id in pruned_set
                or self._controller.get_thread_model(self._active_thread_id) is None
            ):
                self._active_thread_id = None
                self._controller.set_active_thread_id(None)
                visible_ids = self._visible_thread_ids()
                if visible_ids:
                    self.select_thread(visible_ids[0])
                else:
                    self._chat_panel.clear_conversation()
                    self._chat_panel.set_activity("idle")
                    self._diff_viewer.set_changes({})
                    self._mission_inspector.set_workflow_state(None)
                    self._sync_subagents_panel(None)

            if final_result.pruned_thread_ids:
                summary_text = tr(
                    "settings.retention.result_summary",
                    count=len(final_result.pruned_thread_ids),
                    bytes=f"{final_result.freed_bytes:,}",
                )
            else:
                summary_text = tr("settings.retention.result_none")
            self._status_message.setText(summary_text)
            QMessageBox.information(
                self._resolve_dialog_parent(parent),
                title,
                summary_text,
            )
        finally:
            self._set_prune_button_enabled(parent, True)

    async def start_backend(self) -> None:
        """Start the local backend controller, restore projects, and hydrate saved chats."""
        self._status_message.setText(tr("window.status.starting_backend"))
        await self._controller.start()
        self._populate_provider_combo(select_provider=self.selected_provider())
        threads = await self._controller.refresh_threads()
        self._thread_order = [t.id for t in threads]

        # Sync any newly discovered projects from saved threads while preserving saved selection
        self._sidebar.set_projects(self._controller.list_projects())
        if self._controller.selected_project_cwd:
            self._sidebar.select_project(self._controller.selected_project_cwd)
            self._chat_panel.set_workspace_cwd(self._controller.selected_project_cwd)

        # Hydrate titles & history for recent threads so sidebar and active chat are populated
        visible_ids = self._visible_thread_ids()
        saved_tid = self._controller.saved_active_thread_id
        initial_tid: str | None = None
        if saved_tid and saved_tid in visible_ids:
            initial_tid = saved_tid
        elif visible_ids:
            initial_tid = visible_ids[0]

        for tid in visible_ids[:15]:
            await self._controller.load_thread_history(tid)

        self._refresh_sidebar_threads()
        if initial_tid is not None and self._active_thread_id is None:
            self.select_thread(initial_tid)
        else:
            self._schedule_git_diff_refresh()
        self._status_message.setText(
            tr(
                "window.status.connected",
                provider=self.selected_provider(),
                model=self.selected_model(),
            )
        )

    @property
    def shutdown_task(self) -> asyncio.Task[None] | None:
        """Return the single shared backend shutdown task once started."""
        return self._shutdown_task

    @property
    def is_shutdown_complete(self) -> bool:
        """Return ``True`` once backend shutdown has finished cleanly."""
        return self._shutdown_completed

    def needs_shutdown(self) -> bool:
        """Return ``True`` if backend shutdown has not yet completed cleanly."""
        if self._shutdown_completed:
            return False
        if self._shutdown_task is None or not self._shutdown_task.done():
            return True
        if self._shutdown_task.cancelled():
            return True
        return _is_loop_stopped_error(self._shutdown_task.exception())

    def ensure_shutdown_started(self) -> asyncio.Task[None] | None:
        """Start the single shared backend shutdown task on the running loop if needed."""
        if self._shutdown_completed:
            return self._shutdown_task
        if self._shutdown_task is not None:
            if not self._shutdown_task.done():
                return self._shutdown_task
            if self._shutdown_task.cancelled() or _is_loop_stopped_error(
                self._shutdown_task.exception()
            ):
                self._shutdown_task = None
            else:
                return self._shutdown_task

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return None

        self._shutting_down = True
        task = loop.create_task(self._perform_shutdown(), name="codex-desktop-shutdown")
        task.add_done_callback(self._on_shutdown_task_done)
        self._shutdown_task = task
        return task

    def _on_shutdown_task_done(self, task: asyncio.Task[None]) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None and not _is_loop_stopped_error(exc):
            logger.error("Desktop backend shutdown failed", exc_info=exc)

    async def _perform_shutdown(self) -> None:
        # Guard against qasync stepping a freshly scheduled task during post-exec
        # processEvents after the running loop has already been cleared.
        asyncio.get_running_loop()
        current = asyncio.current_task()
        tasks = [
            task
            for task in list(self._background_tasks)
            if task is not current
            and task not in self._shutdown_waiters
            and not task.done()
        ]
        for task in tasks:
            task.cancel()
        try:
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            await self._controller.close()
            self._shutdown_completed = True

    async def shutdown_backend(self) -> None:
        """Cancel pending UI background tasks and close the backend controller safely.

        All callers share and await the same underlying shutdown task so cleanup executes
        strictly once and never returns early while shutdown is still in flight.
        """
        asyncio.get_running_loop()
        current = asyncio.current_task()
        if current is not None:
            self._shutdown_waiters.add(current)
        try:
            task = self.ensure_shutdown_started()
            if task is None:
                return
            await asyncio.shield(task)
        finally:
            if current is not None:
                self._shutdown_waiters.discard(current)

    def _parent_title_for(self, model: ThreadUiModel) -> str | None:
        parent_id = model.thread.parent_thread_id
        if not parent_id:
            return None
        parent_model = self._controller.get_thread_model(parent_id)
        return parent_model.thread.title if parent_model is not None else None

    def select_thread(self, thread_id: str) -> None:
        """Switch the active thread shown in the center chat and right diff/mission panels."""
        self._active_thread_id = thread_id
        self._controller.set_active_thread_id(thread_id)
        self._sidebar.select_thread(thread_id)
        model = self._controller.get_thread_model(thread_id)
        if model is None:
            return
        self._sync_composer_selection_from_thread(model)
        self._chat_panel.render_thread(model, parent_title=self._parent_title_for(model))
        self._diff_viewer.set_changes(model.changed_files)
        self._sync_mission_inspector(model)
        self._sync_subagents_panel(model)
        self._schedule_git_diff_refresh(model.thread.worktree_path or model.thread.cwd)
        self._update_context_status(model)
        if not model.items and model.thread.last_seq > 1 and self._controller.is_started:
            self._schedule_task(self._controller.load_thread_history(thread_id))

    def _schedule_task(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any] | None:
        """Schedule an async task safely inside qasync or close cleanly if no loop is active."""
        if self._shutting_down:
            coro.close()
            return None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            coro.close()
            return None

        task = loop.create_task(coro)
        self._background_tasks.add(task)
        task.add_done_callback(self._on_task_done)
        return task

    def _on_task_done(self, task: asyncio.Task[Any]) -> None:
        self._background_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            self._status_message.setText(tr("common.error_detail", error=exc))

    def _on_provider_changed(self, provider: str) -> None:
        cfg = self._controller.config
        prov_cfg = cfg.model_providers.get(provider)
        current_model = self._model_input.text().strip()

        if prov_cfg is not None and prov_cfg.models:
            saved_ids = [m.id for m in prov_cfg.models if m.id.strip()]
            if saved_ids and current_model not in saved_ids:
                next_model = saved_ids[0]
            else:
                next_model = current_model or saved_ids[0]
            saved_entry = prov_cfg.find_model(next_model)
            next_effort = (
                saved_entry.default_reasoning_effort
                if saved_entry is not None and saved_entry.reasoning_supported
                else None
            )
            self.select_provider_model(provider, next_model, reasoning_effort=next_effort)
            return

        if provider in _DEFAULT_MODELS and (
            not current_model or current_model in set(_DEFAULT_MODELS.values())
        ):
            next_model = _DEFAULT_MODELS[provider]
        else:
            next_model = current_model or _DEFAULT_MODELS.get(provider, cfg.model)
        self.select_provider_model(provider, next_model)

    def _on_project_added(self, folder: str) -> None:
        workspace = self._controller.add_project(folder)
        self._activate_project_workspace(workspace, status_key="window.status.opened_project")

    def _on_project_created(self, name: str, folders: list[str]) -> None:
        if not folders:
            return
        workspace = self._controller.add_project(
            folders[0],
            name=name,
            extra_folders=list(folders[1:]),
        )
        self._activate_project_workspace(workspace, status_key="window.status.created_project")

    def _on_project_updated(self, project_id: str, name: str, folders: list[str]) -> None:
        workspace = self._controller.update_project(project_id, name=name, folders=list(folders))
        if workspace is None:
            return
        self._sidebar.set_projects(self._controller.list_projects())
        self._sidebar.select_project(workspace.id)
        self._chat_panel.set_workspace_cwd(workspace.primary_folder)
        self._refresh_sidebar_threads()
        if len(workspace.folders) > 1:
            self._status_message.setText(
                tr(
                    "window.status.updated_project_folders",
                    name=workspace.name,
                    count=len(workspace.folders),
                )
            )
        else:
            self._status_message.setText(
                tr("window.status.updated_project", name=workspace.name)
            )

    def _on_project_folder_added(self, project_id: str, folder: str) -> None:
        workspace = self._controller.add_project_folder(project_id, folder)
        if workspace is None:
            return
        self._sidebar.set_projects(self._controller.list_projects())
        self._sidebar.select_project(workspace.id)
        self._refresh_sidebar_threads()
        self._status_message.setText(
            tr(
                "window.status.added_folder",
                folder=Path(folder).name or folder,
                name=workspace.name,
                count=len(workspace.folders),
            )
        )

    def _activate_project_workspace(
        self,
        workspace: ProjectWorkspace,
        *,
        status_key: str,
    ) -> None:
        self._sidebar.set_projects(self._controller.list_projects())
        self._sidebar.select_project(workspace.id)
        self._chat_panel.set_workspace_cwd(workspace.primary_folder)
        self._refresh_sidebar_threads()
        visible_ids = self._visible_thread_ids()
        if visible_ids:
            self.select_thread(visible_ids[0])
        else:
            self._active_thread_id = None
            self._chat_panel.clear_conversation()
            self._chat_panel.set_activity("idle")
            self._mission_inspector.set_workflow_state(None)
            self._schedule_git_diff_refresh(workspace.primary_folder)
        self._status_message.setText(tr(status_key, name=workspace.name))

    def _on_project_selected(self, folder: str) -> None:
        self._controller.set_selected_project(folder)
        self._chat_panel.set_workspace_cwd(folder)
        self._refresh_sidebar_threads()
        visible_ids = self._visible_thread_ids()
        if visible_ids:
            if self._active_thread_id not in visible_ids:
                self.select_thread(visible_ids[0])
        else:
            self._active_thread_id = None
            self._chat_panel.clear_conversation()
            self._chat_panel.set_activity("idle")
            self._mission_inspector.set_workflow_state(None)
            self._schedule_git_diff_refresh(folder)

    def _on_project_removed(self, folder: str) -> None:
        if not self._controller.remove_project(folder):
            return
        self._sidebar.set_projects(self._controller.list_projects())
        next_cwd = self._sidebar.selected_project_cwd() or self._default_cwd
        self._chat_panel.set_workspace_cwd(next_cwd)
        self._refresh_sidebar_threads()
        self._status_message.setText(
            tr("window.status.removed_project", name=Path(folder).name or folder)
        )

    def _on_show_all_changed(self, _show_all: bool) -> None:
        self._refresh_sidebar_threads()

    def _on_auto_approve_toggled(self, enabled: bool) -> None:
        self._controller.set_auto_approve(enabled)
        if enabled:
            self._chat_panel.approval_card.clear_request()
        self._status_message.setText(
            tr("window.status.yolo_enabled")
            if enabled
            else tr("window.status.approval_prompts_enabled")
        )

    def _on_regenerate_requested(self, user_item_id: str, text: str) -> None:
        if self._active_thread_id is None:
            self._on_prompt_submitted(text, [])
            return
        self._chat_panel.set_running(True)
        regen_msg = tr(
            "window.status.regenerating",
            provider=self.selected_provider(),
            model=self.selected_model(),
        )
        self._chat_panel.set_activity("running", regen_msg)
        self._status_message.setText(regen_msg)
        self._schedule_task(self._regenerate_async(self._active_thread_id, user_item_id, text))

    def _on_edit_message_requested(self, user_item_id: str, edited_text: str) -> None:
        if self._active_thread_id is None:
            self._on_prompt_submitted(edited_text, [])
            return
        self._chat_panel.set_running(True)
        rerun_msg = tr(
            "window.status.rerunning_edited",
            provider=self.selected_provider(),
            model=self.selected_model(),
        )
        self._chat_panel.set_activity("running", rerun_msg)
        self._status_message.setText(rerun_msg)
        self._schedule_task(
            self._regenerate_async(self._active_thread_id, user_item_id, edited_text)
        )

    async def _regenerate_async(self, thread_id: str, user_item_id: str, text: str) -> None:
        try:
            if not self._controller.is_started:
                await self._controller.start()
            await self._controller.regenerate_from_item(
                thread_id,
                user_item_id,
                text,
                mode=self.selected_mode(),
                provider=self.selected_provider(),
                model=self.selected_model(),
                reasoning_effort=self.selected_reasoning_effort(),
            )
        except Exception as exc:
            err_msg = tr("common.error_detail", error=exc)
            self._chat_panel.set_running(False)
            self._chat_panel.set_activity("error", err_msg)
            self._status_message.setText(err_msg)
            raise

    def _on_new_thread_requested(self, cwd: str) -> None:
        self._schedule_task(self._create_and_select_thread(cwd))

    async def _create_and_select_thread(
        self,
        cwd: str,
        *,
        provider: str | None = None,
        model_id: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
    ) -> ThreadUiModel:
        if not self._controller.is_started:
            await self._controller.start()
        model = await self._controller.create_thread(
            cwd=cwd,
            provider=provider or self.selected_provider(),
            model=model_id or self.selected_model(),
            reasoning_effort=(
                reasoning_effort if provider is not None else self.selected_reasoning_effort()
            ),
            approval_policy=self._controller.config.approval_policy,
        )
        if model.thread.id not in self._thread_order:
            self._thread_order.insert(0, model.thread.id)
        self._refresh_sidebar_threads()
        self.select_thread(model.thread.id)
        self._status_message.setText(
            tr("window.status.created_thread", thread_id=model.thread.id)
        )
        return model

    def _on_search_changed(self, query: str) -> None:
        self._schedule_task(self._refresh_threads_query(query))

    async def _refresh_threads_query(self, query: str) -> None:
        if not self._controller.is_started:
            return
        cleaned = query.strip() or None
        threads = await self._controller.refresh_threads(query=cleaned)
        self._thread_order = [t.id for t in threads]
        self._refresh_sidebar_threads()

    def _on_command_requested(self, command: str) -> None:
        if command != "/compaction":
            return
        thread_id = self._active_thread_id
        if thread_id is None:
            self._status_message.setText(tr("window.status.compact_no_thread"))
            return
        model = self._controller.get_thread_model(thread_id)
        if model is not None and model.run_state in {"running", "needs_approval"}:
            self._status_message.setText(tr("window.status.compact_running"))
            return
        self._chat_panel.set_activity("running", tr("window.status.compacting"))
        self._status_message.setText(tr("window.status.compacting"))
        self._schedule_task(self._compact_thread_async(thread_id))

    async def _compact_thread_async(self, thread_id: str) -> None:
        try:
            if not self._controller.is_started:
                await self._controller.start()
            item = await self._controller.compact_thread(thread_id)
            message = tr(
                "window.status.compacted",
                before=item.tokens_before,
                after=item.tokens_after,
            )
            self._chat_panel.set_activity("idle", message)
            self._status_message.setText(message)
        except Exception as exc:
            err_msg = tr("common.error_detail", error=exc)
            self._chat_panel.set_activity("error", err_msg)
            self._status_message.setText(err_msg)

    def _on_prompt_submitted(self, text: str, raw_attachments: list[object]) -> None:
        attachments = _convert_attachments(raw_attachments)
        is_resume = not text.strip() and not attachments
        if is_resume and self._active_thread_id is None:
            return
        provider = self.selected_provider()
        model_id = self.selected_model()
        reasoning_effort = self.selected_reasoning_effort()
        self._chat_panel.set_running(True)
        activity_key = (
            "window.status.resuming_session" if is_resume else "window.status.sending_prompt"
        )
        status_key = "window.status.resuming" if is_resume else "window.status.working"
        self._chat_panel.set_activity(
            "running",
            tr(
                activity_key,
                provider=provider,
                model=model_id,
            ),
        )
        self._status_message.setText(
            tr(
                status_key,
                provider=provider,
                model=model_id,
            )
        )
        self._schedule_task(
            self._send_prompt_async(
                text,
                attachments,
                provider=provider,
                model_id=model_id,
                reasoning_effort=reasoning_effort,
            )
        )

    async def _send_prompt_async(
        self,
        text: str,
        attachments: list[InputItem],
        *,
        provider: str,
        model_id: str,
        reasoning_effort: ReasoningEffort | None,
    ) -> None:
        try:
            if not self._controller.is_started:
                await self._controller.start()

            thread_id = self._active_thread_id
            if thread_id is None:
                cwd = self._sidebar.selected_project_cwd() or self._default_cwd
                created = await self._create_and_select_thread(
                    cwd,
                    provider=provider,
                    model_id=model_id,
                    reasoning_effort=reasoning_effort,
                )
                thread_id = created.thread.id

            mode = self.selected_mode()
            goal_verify_command: str | None = None
            max_goal_rounds = 3
            workflow_config: WorkflowConfig | None = None
            if mode == WorkMode.GOAL:
                goal_verify_command = self._verify_cmd_input.text().strip() or None
                max_goal_rounds = self._goal_rounds_spin.value()
            elif mode == WorkMode.WORKFLOW:
                workflow_config = self._build_effective_workflow_config()

            await self._controller.send_prompt(
                thread_id,
                text,
                mode=mode,
                provider=provider,
                model=model_id,
                reasoning_effort=reasoning_effort,
                attachments=attachments or None,
                goal_verify_command=goal_verify_command,
                max_goal_rounds=max_goal_rounds,
                workflow_config=workflow_config,
            )
            self._status_message.setText(
                tr("window.status.running_turn", thread_id=thread_id)
            )
        except Exception as exc:
            err_msg = tr("common.error_detail", error=exc)
            self._chat_panel.set_running(False)
            self._chat_panel.set_activity("error", err_msg)
            self._status_message.setText(err_msg)
            raise

    def _on_steer_requested(self, text: str) -> None:
        cleaned = text.strip()
        if self._active_thread_id is None or not cleaned:
            return
        self._status_message.setText(
            tr("window.status.sending_steer", preview=cleaned[:50])
        )
        self._schedule_task(self._steer_active_turn_async(self._active_thread_id, cleaned))

    async def _steer_active_turn_async(self, thread_id: str, text: str) -> None:
        if not self._controller.is_started:
            return
        accepted = await self._controller.steer_active_turn(thread_id, text)
        self._status_message.setText(
            tr("window.status.steered", thread_id=thread_id)
            if accepted
            else tr("window.status.no_active_turn_steer", thread_id=thread_id)
        )

    def _on_workflow_plan_approved(self, feedback: str) -> None:
        if self._active_thread_id is None:
            return
        self._status_message.setText(tr("window.status.approving_plan"))
        self._schedule_task(
            self._approve_workflow_plan_async(
                self._active_thread_id,
                approved=True,
                feedback=feedback,
            )
        )

    def _on_workflow_plan_revise_requested(self, feedback: str) -> None:
        if self._active_thread_id is None:
            return
        self._status_message.setText(tr("window.status.revising_plan"))
        self._schedule_task(
            self._approve_workflow_plan_async(
                self._active_thread_id,
                approved=False,
                feedback=feedback,
            )
        )

    async def _approve_workflow_plan_async(
        self,
        thread_id: str,
        *,
        approved: bool,
        feedback: str,
    ) -> None:
        if not self._controller.is_started:
            return
        await self._controller.approve_workflow_plan(
            thread_id,
            approved=approved,
            feedback=feedback,
        )

    def _on_workflow_pause_requested(self) -> None:
        if self._active_thread_id is None:
            return
        self._status_message.setText(tr("window.status.pausing_workflow"))
        self._schedule_task(self._pause_workflow_async(self._active_thread_id))

    async def _pause_workflow_async(self, thread_id: str) -> None:
        if not self._controller.is_started:
            return
        await self._controller.pause_workflow(thread_id)
        self._status_message.setText(
            tr("window.status.workflow_paused", thread_id=thread_id)
        )

    def _on_workflow_resume_requested(self) -> None:
        if self._active_thread_id is None:
            return
        self._status_message.setText(tr("window.status.resuming_workflow"))
        self._schedule_task(self._resume_workflow_async(self._active_thread_id))

    async def _resume_workflow_async(self, thread_id: str) -> None:
        if not self._controller.is_started:
            return
        await self._controller.resume_workflow(thread_id)
        self._status_message.setText(
            tr("window.status.workflow_resumed", thread_id=thread_id)
        )

    def _on_workflow_cancel_requested(self) -> None:
        if self._active_thread_id is None:
            return
        self._status_message.setText(tr("window.status.cancelling_workflow"))
        self._schedule_task(self._cancel_workflow_async(self._active_thread_id))

    async def _cancel_workflow_async(self, thread_id: str) -> None:
        if not self._controller.is_started:
            return
        await self._controller.cancel_workflow(thread_id)
        self._status_message.setText(
            tr("window.status.workflow_cancelled", thread_id=thread_id)
        )

    def _on_workflow_rollback_requested(self, checkpoint_id: str) -> None:
        if self._active_thread_id is None or not checkpoint_id:
            return
        self._status_message.setText(
            tr("window.status.rolling_back", checkpoint_id=checkpoint_id)
        )
        self._schedule_task(
            self._rollback_workflow_async(self._active_thread_id, checkpoint_id)
        )

    async def _rollback_workflow_async(self, thread_id: str, checkpoint_id: str) -> None:
        if not self._controller.is_started:
            return
        restored, _state = await self._controller.rollback_workflow(thread_id, checkpoint_id)
        if restored:
            self._status_message.setText(
                tr("window.status.rolled_back", checkpoint_id=checkpoint_id)
            )
            self._schedule_git_diff_refresh()
        else:
            self._status_message.setText(
                tr("window.status.rollback_failed", checkpoint_id=checkpoint_id)
            )

    def _on_attach_workflow_reference(self) -> None:
        start_dir = self._active_workspace_cwd()
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            tr("window.attach_ref.title"),
            start_dir,
            tr("common.all_files_filter"),
        )
        if not file_path:
            return
        self._status_message.setText(
            tr("window.status.attaching_ref", name=Path(file_path).name)
        )
        self._schedule_task(self._attach_workflow_reference_async(file_path))

    async def _attach_workflow_reference_async(self, file_path: str) -> None:
        if not self._controller.is_started:
            await self._controller.start()
        thread_id = self._active_thread_id
        if thread_id is None:
            cwd = self._sidebar.selected_project_cwd() or self._default_cwd
            created = await self._create_and_select_thread(cwd)
            thread_id = created.thread.id
        attached_path, _state = await self._controller.attach_workflow_reference(
            thread_id,
            file_path,
        )
        self._status_message.setText(
            tr("window.status.attached_ref", name=Path(attached_path).name)
        )

    def _on_interrupt_requested(self) -> None:
        if self._active_thread_id is None:
            return
        self._status_message.setText(tr("window.status.stopping_agent"))
        self._schedule_task(self._interrupt_async(self._active_thread_id))

    async def _interrupt_async(self, thread_id: str) -> None:
        if not self._controller.is_started:
            return
        interrupted = await self._controller.interrupt_thread(thread_id)
        self._chat_panel.set_running(False)
        self._chat_panel.set_activity("idle")
        self._status_message.setText(
            tr("window.status.interrupted", thread_id=thread_id)
            if interrupted
            else tr("window.status.ready_thread", thread_id=thread_id)
        )

    def _on_approval_decided(self, request_id: str, decision_value: str) -> None:
        if self._active_thread_id is None:
            return
        try:
            decision = ApprovalDecision(decision_value)
        except ValueError:
            decision = ApprovalDecision.CANCEL
        resolved = self._controller.resolve_approval(
            self._active_thread_id,
            request_id,
            decision,
        )
        if resolved:
            self._status_message.setText(
                tr(
                    "window.status.approval_resolved",
                    request_id=request_id,
                    decision=decision.value,
                )
            )

    def _on_fork_thread_requested(
        self,
        thread_id: str,
        prefer_worktree: bool,
    ) -> None:
        self._schedule_task(
            self._open_fork_dialog_async(
                thread_id,
                prefer_worktree=prefer_worktree,
                after_item_id=None,
            )
        )

    def _on_fork_from_item_requested(self, item_id: str) -> None:
        if self._active_thread_id is None:
            return
        self._schedule_task(
            self._open_fork_dialog_async(
                self._active_thread_id,
                prefer_worktree=False,
                after_item_id=item_id,
            )
        )

    async def _open_fork_dialog_async(
        self,
        thread_id: str,
        *,
        prefer_worktree: bool,
        after_item_id: str | None = None,
        before_item_id: str | None = None,
    ) -> None:
        if not self._controller.is_started:
            await self._controller.start()
        source = self._controller.get_thread_model(thread_id)
        if source is None:
            return
        repo_root = self._controller.resolve_thread_project_root(source.thread)
        is_git = await self._controller.is_git_repo(repo_root)
        default_title = tr(
            "window.fork.default_title",
            title=source.thread.title or tr("window.fork.chat_fallback"),
        )
        cutoff_label: str | None = None
        if after_item_id:
            cutoff_label = tr("window.fork.cutoff_after", item_id=after_item_id)
        elif before_item_id:
            cutoff_label = tr("window.fork.cutoff_before", item_id=before_item_id)
        dialog = ForkSessionDialog(
            default_title=default_title,
            is_git_repo=is_git,
            prefer_worktree=prefer_worktree,
            cutoff_label=cutoff_label,
            parent=self,
        )
        if dialog.exec() != int(QDialog.DialogCode.Accepted):
            return

        use_wt = dialog.use_new_worktree()
        self._status_message.setText(
            tr("window.status.forking_worktree")
            if use_wt
            else tr("window.status.forking")
        )
        try:
            forked_model, wt = await self._controller.fork_thread(
                thread_id,
                title=dialog.fork_title() or default_title,
                before_item_id=before_item_id,
                after_item_id=after_item_id,
                in_new_worktree=use_wt,
                worktree_base_ref=dialog.base_ref(),
                worktree_name=dialog.worktree_name(),
                provider=self.selected_provider(),
                model=self.selected_model(),
            )
        except Exception as exc:
            self._status_message.setText(tr("window.status.fork_failed", error=exc))
            QMessageBox.warning(self, tr("window.fork.failed_title"), str(exc))
            return

        if forked_model.thread.id not in self._thread_order:
            self._thread_order.insert(0, forked_model.thread.id)
        self._refresh_sidebar_threads()
        self.select_thread(forked_model.thread.id)
        if wt is not None:
            self._status_message.setText(
                tr(
                    "window.status.forked_worktree",
                    title=forked_model.thread.title,
                    worktree_id=wt.id,
                )
            )
        else:
            self._status_message.setText(
                tr("window.status.forked", title=forked_model.thread.title)
            )

    def _on_parent_thread_clicked(self, parent_thread_id: str) -> None:
        if self._controller.get_thread_model(parent_thread_id) is not None:
            self.select_thread(parent_thread_id)

    def _on_worktrees_requested(self, project_cwd: str) -> None:
        self._schedule_task(self._open_worktrees_dialog_async(project_cwd))

    async def _open_worktrees_dialog_async(self, project_cwd: str) -> None:
        if not self._controller.is_started:
            await self._controller.start()
        if not await self._controller.is_git_repo(project_cwd):
            QMessageBox.information(
                self,
                tr("window.worktree.git_required_title"),
                tr("window.worktree.git_required_body", cwd=project_cwd),
            )
            return

        try:
            worktrees = await self._controller.list_worktrees(project_cwd)
        except Exception as exc:
            QMessageBox.warning(self, tr("window.worktree.error_title"), str(exc))
            return

        titles = {
            tid: m.thread.title
            for tid in self._thread_order
            if (m := self._controller.get_thread_model(tid)) is not None
        }

        async def _create_wt_chat(base_ref: str, name: str | None) -> None:
            model_obj, wt = await self._controller.create_worktree_thread(
                repo_cwd=project_cwd,
                base_ref=base_ref,
                name=name,
                provider=self.selected_provider(),
                model=self.selected_model(),
            )
            if model_obj.thread.id not in self._thread_order:
                self._thread_order.insert(0, model_obj.thread.id)
            self._refresh_sidebar_threads()
            self.select_thread(model_obj.thread.id)
            self._status_message.setText(
                tr("window.status.created_worktree_chat", worktree_id=wt.id)
            )

        dialog = WorktreesDialog(
            repo_cwd=project_cwd,
            worktrees=worktrees,
            thread_titles=titles,
            on_create_worktree_chat=_create_wt_chat,
            on_open_thread=self.select_thread,
            on_apply_to_main=lambda wt_path: self._controller.handoff_worktree_to_main(
                wt_path, project_cwd
            ),
            on_delete_worktree=lambda wt_path, force: self._controller.remove_worktree(
                project_cwd, wt_path, force=force
            ),
            on_refresh=lambda: self._controller.list_worktrees(project_cwd),
            parent=self,
        )
        dialog.exec()

    def _on_apply_worktree_requested(self, worktree_path: str) -> None:
        self._schedule_task(self._apply_worktree_async(worktree_path))

    async def _apply_worktree_async(self, worktree_path: str) -> None:
        self._status_message.setText(tr("window.status.applying_worktree"))
        try:
            res = await self._controller.handoff_worktree_to_main(worktree_path)
        except Exception as exc:
            self._status_message.setText(tr("window.status.apply_failed", error=exc))
            QMessageBox.warning(self, tr("window.worktree.apply_failed_title"), str(exc))
            return

        if res.applied:
            if res.changed_files:
                summary = "\n".join(f"• {f}" for f in res.changed_files[:20])
                self._status_message.setText(
                    tr("window.status.applied_files", count=len(res.changed_files))
                )
                QMessageBox.information(
                    self,
                    tr("window.worktree.applied_title"),
                    tr(
                        "window.worktree.applied_body",
                        count=len(res.changed_files),
                        summary=summary,
                    ),
                )
            else:
                self._status_message.setText(tr("window.status.no_worktree_changes"))
                QMessageBox.information(
                    self,
                    tr("window.worktree.no_changes_title"),
                    tr("window.worktree.no_changes_body"),
                )
        else:
            self._status_message.setText(tr("window.status.worktree_conflict"))
            QMessageBox.warning(
                self,
                tr("window.worktree.conflict_title"),
                tr(
                    "window.worktree.conflict_body",
                    detail=res.conflict_error or tr("window.worktree.conflict_default"),
                ),
            )

    def _on_backend_state_changed(self, thread_id: str) -> None:
        if thread_id not in self._thread_order:
            self._thread_order.insert(0, thread_id)
        self._refresh_sidebar_threads()
        if thread_id == self._active_thread_id:
            model = self._controller.get_thread_model(thread_id)
            if model is not None:
                self._chat_panel.render_thread(model, parent_title=self._parent_title_for(model))
                self._diff_viewer.set_changes(model.changed_files)
                self._sync_mission_inspector(model)
                self._sync_subagents_panel(model)
                self._update_context_status(model)
                if model.run_state == "running" and model.activity_text:
                    self._status_message.setText(model.activity_text)
                elif model.run_state == "needs_approval":
                    self._status_message.setText(
                        model.activity_text or tr("window.status.waiting_approval")
                    )
                elif model.run_state == "error" and model.last_error:
                    self._status_message.setText(
                        tr("common.error_detail", error=model.last_error)
                    )
                elif model.run_state == "idle":
                    self._status_message.setText(
                        tr(
                            "window.status.ready_model",
                            provider=model.thread.provider,
                            model=model.thread.model,
                        )
                    )
                    self._schedule_git_diff_refresh(
                        model.thread.worktree_path or model.thread.cwd
                    )
        elif self._active_thread_id is not None:
            active_model = self._controller.get_thread_model(self._active_thread_id)
            if active_model is not None and (
                self._controller.root_parent_for_subagent(thread_id) == self._active_thread_id
                or self._controller.parent_for_subagent(thread_id) == self._active_thread_id
                or thread_id == self._subagents_panel.selected_child_id
            ):
                self._sync_subagents_panel(active_model)

    # ------------------------------------------------------------------
    # Git Workspace Diffs & AI Commit Integration
    # ------------------------------------------------------------------

    def _active_workspace_cwd(self) -> str:
        if self._active_thread_id is not None:
            model = self._controller.get_thread_model(self._active_thread_id)
            if model is not None:
                return model.thread.worktree_path or model.thread.cwd
        return self._sidebar.selected_project_cwd() or self._default_cwd

    def _schedule_git_diff_refresh(self, cwd: str | None = None) -> None:
        target_cwd = cwd or self._active_workspace_cwd()
        if not target_cwd:
            return
        if self._git_refresh_task is not None and not self._git_refresh_task.done():
            self._git_refresh_task.cancel()
        self._git_refresh_task = self._schedule_task(
            self._refresh_workspace_git_changes_async(target_cwd)
        )

    def _on_refresh_git_changes(self) -> None:
        self._schedule_git_diff_refresh()

    def _on_diff_file_selected(self, rel_path: str) -> None:
        cwd = self._active_workspace_cwd()
        if not cwd or not rel_path:
            return
        self._schedule_task(self._load_file_diff_pair_async(cwd, rel_path))

    async def _refresh_workspace_git_changes_async(self, cwd: str) -> None:
        is_repo = await is_git_repository(cwd)
        active_model = (
            self._controller.get_thread_model(self._active_thread_id)
            if self._active_thread_id is not None
            else None
        )
        if not is_repo:
            self._diff_viewer.set_git_commit_available(False)
            if active_model is not None:
                self._diff_viewer.set_changes(active_model.changed_files)
            return

        try:
            git_files = await read_workspace_git_files(cwd)
        except Exception as exc:
            self._diff_viewer.set_commit_status(
                tr("window.git.status_error", error=exc),
                is_error=True,
            )
            return

        # Determine active branch name for the commit block caption.
        branch_name = ""
        try:
            proc = await asyncio.create_subprocess_exec(
                "git",
                "symbolic-ref",
                "--short",
                "HEAD",
                cwd=cwd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                **subprocess_no_window_kwargs(),
            )
            out, _ = await proc.communicate()
            if proc.returncode == 0:
                branch_name = out.decode("utf-8", errors="replace").strip()
        except OSError:
            branch_name = ""

        entries: dict[str, FileChangeEntry] = {}
        line_stats: dict[str, tuple[int, int]] = {}
        model_changes = active_model.changed_files if active_model is not None else {}

        for gf in git_files:
            existing = model_changes.get(gf.path)
            entries[gf.path] = FileChangeEntry(
                path=gf.path,
                kind=gf.kind,
                diff=existing.diff if existing is not None else "",
            )
            line_stats[gf.path] = (gf.added, gf.removed)

        self._diff_viewer.set_changes(entries, line_stats=line_stats)
        self._diff_viewer.set_git_commit_available(
            True,
            branch=branch_name,
            file_count=len(entries),
        )

        selected = self._diff_viewer.current_file_path
        if selected and selected in entries:
            await self._load_file_diff_pair_async(cwd, selected)

    async def _load_file_diff_pair_async(self, cwd: str, rel_path: str) -> None:
        if not await is_git_repository(cwd):
            return
        kind = "modify"
        item_row = self._diff_viewer.file_list.currentItem()
        if item_row is not None and item_row.data(Qt.ItemDataRole.UserRole) == rel_path:
            raw_kind = item_row.data(Qt.ItemDataRole.UserRole + 1)
            if raw_kind in {"create", "modify", "delete", "rename"}:
                kind = str(raw_kind)
        try:
            short_diff, full_diff = await read_file_diff_pair(
                cwd,
                rel_path,
                kind=kind,  # type: ignore[arg-type]
            )
        except Exception:
            return
        if short_diff or full_diff:
            self._diff_viewer.set_file_diff_pair(rel_path, short_diff, full_diff)

    def _on_generate_commit_requested(self) -> None:
        self._schedule_task(self._generate_commit_message_async())

    async def _generate_commit_message_async(self) -> None:
        cwd = self._active_workspace_cwd()
        provider_id = self.selected_provider()
        model_name = self.selected_model()
        cfg = self._controller.config

        self._diff_viewer.set_commit_generating(
            True,
            status_text=tr(
                "window.commit.generating_detail",
                provider=provider_id,
                model=model_name,
            ),
        )
        self._status_message.setText(
            tr("window.commit.generating_short", model=model_name)
        )
        try:
            provider = create_provider(provider_id, cfg)
            msg = await generate_commit_message(
                cwd,
                provider=provider,
                model=model_name,
                commit_cfg=cfg.commit,
            )
        except Exception as exc:
            self._diff_viewer.set_commit_generating(False)
            self._diff_viewer.set_commit_status(
                tr("common.error_detail", error=exc),
                is_error=True,
            )
            self._status_message.setText(tr("window.commit.error", error=exc))
            return

        self._diff_viewer.set_commit_message(msg.summary, msg.description)
        self._diff_viewer.set_commit_generating(
            False,
            status_text=tr("window.commit.ready"),
        )
        self._status_message.setText(tr("window.commit.generated"))

    def _on_commit_requested(self, summary: str, description: str) -> None:
        self._schedule_task(self._commit_changes_async(summary, description))

    async def _commit_changes_async(self, summary: str, description: str) -> None:
        cwd = self._active_workspace_cwd()
        combined = f"{summary}\n\n{description}" if description.strip() else summary
        self._diff_viewer.set_commit_status(tr("window.commit.committing"))
        try:
            short_sha, subject = await create_git_commit(cwd, combined)
        except Exception as exc:
            fail_msg = tr("window.commit.failed", error=exc)
            self._diff_viewer.set_commit_status(fail_msg, is_error=True)
            self._status_message.setText(fail_msg)
            return

        self._diff_viewer.clear_commit_inputs()
        committed_msg = tr("window.commit.committed", sha=short_sha, subject=subject)
        self._diff_viewer.set_commit_status(committed_msg)
        self._status_message.setText(committed_msg)
        if self._active_thread_id is not None:
            model = self._controller.get_thread_model(self._active_thread_id)
            if model is not None:
                model.changed_files.clear()
        await self._refresh_workspace_git_changes_async(cwd)

    def _on_backend_delta_flush(self, deltas: dict[tuple[str, str, str], str]) -> None:
        self._chat_panel.apply_delta_batch(deltas, self._active_thread_id)
        selected_sub_id = self._subagents_panel.selected_child_id
        if selected_sub_id is not None and any(
            tid == selected_sub_id for (tid, _iid, _field) in deltas
        ):
            child_model = self._controller.get_thread_model(selected_sub_id)
            if child_model is not None:
                self._subagents_panel.set_selected_child_model(child_model)
        if self._active_thread_id is None:
            return
        has_diff_delta = any(
            tid == self._active_thread_id and field == "diff"
            for (tid, _iid, field) in deltas
        )
        if has_diff_delta:
            model = self._controller.get_thread_model(self._active_thread_id)
            if model is not None:
                self._diff_viewer.set_changes(model.changed_files)

    def _on_backend_approval_requested(self, event: ApprovalRequestedEvent) -> None:
        self._refresh_sidebar_threads()
        if event.thread_id == self._active_thread_id:
            self._chat_panel.show_approval(event)
            self._status_message.setText(
                tr("window.status.approval_required", summary=event.summary)
            )

    def _on_backend_approval_resolved(self, thread_id: str, request_id: str) -> None:
        self._refresh_sidebar_threads()
        if thread_id == self._active_thread_id:
            self._chat_panel.clear_approval(request_id)

    def _visible_thread_ids(self) -> list[str]:
        non_subagent_ids = [
            tid
            for tid in self._thread_order
            if self._controller.get_thread_model(tid) is not None
            and not self._controller.is_subagent_thread(tid)
        ]
        if self._sidebar.show_all_chats:
            return non_subagent_ids
        selected_project = self._sidebar.selected_project()
        selected_cwd = self._sidebar.selected_project_cwd()
        if selected_project is None and not selected_cwd:
            return non_subagent_ids
        project_folders = (
            list(selected_project.folders)
            if selected_project is not None and selected_project.folders
            else ([selected_cwd] if selected_cwd else [])
        )
        norm_folders = {
            os.path.normcase(str(Path(f).expanduser().resolve(strict=False)))
            for f in project_folders
        }
        visible: list[str] = []
        for tid in non_subagent_ids:
            model = self._controller.get_thread_model(tid)
            if model is None:
                continue
            project_root = self._controller.resolve_thread_project_root(model.thread)
            model_norm = os.path.normcase(
                str(Path(project_root).expanduser().resolve(strict=False))
            )
            if model_norm in norm_folders:
                visible.append(tid)
        return visible

    def _refresh_sidebar_threads(self) -> None:
        entries: list[tuple[str, str, ThreadRunState]] = []
        for thread_id in self._visible_thread_ids():
            model = self._controller.get_thread_model(thread_id)
            if model is not None:
                badges: list[str] = []
                if model.thread.parent_thread_id:
                    badges.append("⑂")
                if model.thread.worktree_path:
                    badges.append("⎇")
                prefix = f"{''.join(badges)} " if badges else ""
                entries.append((thread_id, f"{prefix}{model.thread.title}", model.run_state))
        self._sidebar.set_threads(entries)

    def _update_context_status(self, model: ThreadUiModel) -> None:
        pct = round(model.context_percent)
        self._context_progress.setValue(max(0, min(100, pct)))
        used = model.active_context_tokens
        window = model.context_window
        self._token_label.setText(
            tr("window.status.tokens_count", used=used, window=window)
        )
        compact_ratio = self._controller.config.compact_threshold_ratio
        compact_pct = round(compact_ratio * 100)
        compact_tokens = int(window * compact_ratio)
        tooltip = tr(
            "window.status.tokens_tooltip_detail",
            used=used,
            window=window,
            pct=pct,
            compact_pct=compact_pct,
            compact_tokens=compact_tokens,
            in_tokens=model.usage.input_tokens,
            out_tokens=model.usage.output_tokens,
        )
        self._token_label.setToolTip(tooltip)
        self._context_progress.setToolTip(tooltip)

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._controller.is_started or self._background_tasks:
            self.ensure_shutdown_started()
        super().closeEvent(event)
