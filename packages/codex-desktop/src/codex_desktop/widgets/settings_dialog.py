"""Native PySide6 API Provider & Settings dialog for codex-desktop."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Awaitable, Callable, Mapping
from functools import partial
from pathlib import Path
from typing import Any, Literal

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from codex_core import (
    BUILTIN_SKILLS,
    ProviderProbeResult,
    SkillMetadata,
    delete_user_skill,
    discover_skills,
    get_app_data_dir,
    get_codex_home,
    has_api_key,
    load_skill_body,
    resolve_chat_storage_root,
    save_user_skill,
    test_provider_connection,
    validate_grantable_path,
)
from codex_desktop.i18n import (
    SUPPORTED_LANGUAGES,
    Language,
    get_language,
    normalize_language,
    set_language,
    tr,
)
from codex_protocol import (
    DEFAULT_SYSTEM_PROMPT,
    ApprovalPolicy,
    CodexConfig,
    ModelProviderConfig,
    ModelQueueEntry,
    ProviderCapabilities,
    ProviderModelConfig,
    ReasoningEffort,
    SupervisorFixPolicy,
    WireApi,
    WorkflowConfig,
    WorkflowContextStrategy,
    default_system_prompt_for_language,
)

ProbeFn = Callable[[ModelProviderConfig, str | None], Awaitable[ProviderProbeResult]]

BUILTIN_PROVIDER_IDS: frozenset[str] = frozenset({"openai", "ollama", "lmstudio"})

PROVIDER_PRESETS: dict[str, ModelProviderConfig] = {
    "llama-cpp": ModelProviderConfig(
        name="llama.cpp Server",
        base_url="http://127.0.0.1:8080/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="LLAMACPP_API_KEY",
        require_api_key=False,
        max_concurrent_sessions=2,
        capabilities=ProviderCapabilities(
            streaming_tools=True,
            images=False,
            structured_outputs=True,
            reasoning=False,
            usage=True,
            cache_usage=False,
            cancellation=True,
        ),
    ),
    "openrouter": ModelProviderConfig(
        name="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="OPENROUTER_API_KEY",
        require_api_key=True,
        max_concurrent_sessions=6,
        capabilities=ProviderCapabilities(
            streaming_tools=True,
            images=True,
            structured_outputs=True,
            reasoning=True,
            usage=True,
            cache_usage=False,
            cancellation=True,
        ),
    ),
    "vllm": ModelProviderConfig(
        name="vLLM (local)",
        base_url="http://127.0.0.1:8000/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="VLLM_API_KEY",
        require_api_key=False,
        max_concurrent_sessions=2,
        capabilities=ProviderCapabilities(
            streaming_tools=True,
            images=False,
            structured_outputs=True,
            reasoning=False,
            usage=True,
            cache_usage=False,
            cancellation=True,
        ),
    ),
    "custom": ModelProviderConfig(
        name="Custom OpenAI-compatible",
        base_url="http://127.0.0.1:8080/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="OPENAI_API_KEY",
        require_api_key=False,
        capabilities=ProviderCapabilities(
            streaming_tools=True,
            images=False,
            structured_outputs=False,
            reasoning=False,
            usage=True,
            cache_usage=False,
            cancellation=True,
        ),
    ),
}

_WIRE_API_OPTIONS: tuple[tuple[str, WireApi], ...] = (
    ("policy.wire_api.chat_completions", WireApi.CHAT_COMPLETIONS),
    ("policy.wire_api.responses", WireApi.RESPONSES),
)

_APPROVAL_POLICY_OPTIONS: tuple[tuple[str, ApprovalPolicy], ...] = (
    ("policy.approval.on_request", ApprovalPolicy.ON_REQUEST),
    ("policy.approval.never", ApprovalPolicy.NEVER),
)

_REASONING_EFFORT_OPTIONS: tuple[tuple[str, ReasoningEffort], ...] = (
    ("reasoning.low_code", ReasoningEffort.LOW),
    ("reasoning.medium_code", ReasoningEffort.MEDIUM),
    ("reasoning.high_code", ReasoningEffort.HIGH),
    ("reasoning.extra_high_code", ReasoningEffort.EXTRA_HIGH),
)

_REASONING_EFFORT_CODE_KEYS: dict[ReasoningEffort, str] = {
    ReasoningEffort.LOW: "reasoning.low_code",
    ReasoningEffort.MEDIUM: "reasoning.medium_code",
    ReasoningEffort.HIGH: "reasoning.high_code",
    ReasoningEffort.EXTRA_HIGH: "reasoning.extra_high_code",
}

_WORKFLOW_STRATEGY_OPTIONS: tuple[tuple[str, WorkflowContextStrategy], ...] = (
    ("workflow.strategy.continuous", WorkflowContextStrategy.CONTINUOUS),
    ("workflow.strategy.ralph_loop_long", WorkflowContextStrategy.RALPH_LOOP),
    (
        "workflow.strategy.hierarchical_supervisor",
        WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR,
    ),
)

_SUPERVISOR_FIX_POLICY_OPTIONS: tuple[tuple[str, SupervisorFixPolicy], ...] = (
    (
        "workflow.fix_policy.delegate_fresh_worker_long",
        SupervisorFixPolicy.DELEGATE_FRESH_WORKER,
    ),
    ("workflow.fix_policy.supervisor_fixes_long", SupervisorFixPolicy.SUPERVISOR_FIXES),
    ("workflow.fix_policy.hybrid_long", SupervisorFixPolicy.HYBRID),
)

_QUEUE_EFFORT_OPTIONS: tuple[tuple[str, ReasoningEffort | None], ...] = (
    ("common.default", None),
    ("reasoning.low_code", ReasoningEffort.LOW),
    ("reasoning.medium_code", ReasoningEffort.MEDIUM),
    ("reasoning.high_code", ReasoningEffort.HIGH),
    ("reasoning.extra_high_code", ReasoningEffort.EXTRA_HIGH),
)

_SANDBOX_ACCESS_OPTIONS: tuple[tuple[str, Literal["ro", "rw"]], ...] = (
    ("settings.sandbox.access_ro", "ro"),
    ("settings.sandbox.access_rw", "rw"),
)


class _ModelQueueEditorWidget(QWidget):
    """Reusable ordered editor for a priority failover list of ``ModelQueueEntry`` items."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._entries: list[ModelQueueEntry] = []
        self._providers: dict[str, ModelProviderConfig] = {}
        self._selected_provider_id = ""
        self._selected_model_id = ""

        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(6)

        # Ordered priority list + action buttons
        list_row = QHBoxLayout()
        list_row.setSpacing(8)

        self.list_widget = QListWidget(self)
        self.list_widget.setObjectName("queueListWidget")
        self.list_widget.setMinimumHeight(110)
        self.list_widget.setMaximumHeight(165)
        list_row.addWidget(self.list_widget, stretch=1)

        btn_col = QVBoxLayout()
        btn_col.setSpacing(4)

        self.up_button = QPushButton(tr("settings.queue.up_btn"), self)
        self.up_button.setObjectName("queueMoveUpButton")
        btn_col.addWidget(self.up_button)

        self.down_button = QPushButton(tr("settings.queue.down_btn"), self)
        self.down_button.setObjectName("queueMoveDownButton")
        btn_col.addWidget(self.down_button)

        self.toggle_button = QPushButton(tr("settings.queue.toggle_btn"), self)
        self.toggle_button.setObjectName("queueToggleButton")
        btn_col.addWidget(self.toggle_button)

        self.remove_button = QPushButton(tr("settings.queue.remove_btn"), self)
        self.remove_button.setObjectName("queueRemoveButton")
        self.remove_button.setProperty("role", "danger")
        btn_col.addWidget(self.remove_button)

        btn_col.addStretch(1)
        list_row.addLayout(btn_col)
        root.addLayout(list_row)

        # Compact add row: grouped saved model / reasoning effort / cooldown / + Add
        add_row = QHBoxLayout()
        add_row.setSpacing(6)

        self.model_picker_button = QToolButton(self)
        self.model_picker_button.setObjectName("queueModelPickerButton")
        self.model_picker_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.model_picker_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        self.model_picker_button.setMinimumWidth(230)
        self.model_picker_button.setText(tr("settings.queue.model_picker_placeholder"))
        self.model_picker_menu = QMenu(self.model_picker_button)
        self.model_picker_menu.aboutToShow.connect(self._rebuild_model_picker_menu)
        self.model_picker_button.setMenu(self.model_picker_menu)
        add_row.addWidget(self.model_picker_button, stretch=5)

        self.effort_combo = QComboBox(self)
        self.effort_combo.setObjectName("queueEffortCombo")
        for key, effort in _QUEUE_EFFORT_OPTIONS:
            self.effort_combo.addItem(tr(key), effort.value if effort is not None else None)
        self.effort_combo.setToolTip(tr("settings.queue.effort_tooltip"))
        add_row.addWidget(self.effort_combo, stretch=1)

        self.cooldown_spin = QSpinBox(self)
        self.cooldown_spin.setObjectName("queueCooldownSpin")
        self.cooldown_spin.setRange(5, 86_400)
        self.cooldown_spin.setSingleStep(30)
        self.cooldown_spin.setValue(300)
        self.cooldown_spin.setSuffix(tr("settings.providers.seconds_suffix"))
        self.cooldown_spin.setToolTip(tr("settings.queue.cooldown_tooltip"))
        add_row.addWidget(self.cooldown_spin)

        self.add_button = QPushButton(tr("settings.queue.add_btn"), self)
        self.add_button.setObjectName("queueAddButton")
        add_row.addWidget(self.add_button)

        root.addLayout(add_row)

        self.add_button.clicked.connect(self._on_add_clicked)
        self.up_button.clicked.connect(self._on_move_up_clicked)
        self.down_button.clicked.connect(self._on_move_down_clicked)
        self.toggle_button.clicked.connect(self._on_toggle_clicked)
        self.remove_button.clicked.connect(self._on_remove_clicked)
        self.list_widget.currentRowChanged.connect(self._update_button_states)

        self._update_button_states(-1)

    def retranslate_ui(self) -> None:
        """Refresh all visible strings in this queue editor for the active UI language."""
        self.up_button.setText(tr("settings.queue.up_btn"))
        self.down_button.setText(tr("settings.queue.down_btn"))
        self.toggle_button.setText(tr("settings.queue.toggle_btn"))
        self.remove_button.setText(tr("settings.queue.remove_btn"))
        self.add_button.setText(tr("settings.queue.add_btn"))

        self._refresh_model_picker_label()
        self._rebuild_model_picker_menu()

        self.effort_combo.blockSignals(True)
        try:
            for idx, (key, _effort) in enumerate(_QUEUE_EFFORT_OPTIONS):
                if idx < self.effort_combo.count():
                    self.effort_combo.setItemText(idx, tr(key))
        finally:
            self.effort_combo.blockSignals(False)
        self.effort_combo.setToolTip(tr("settings.queue.effort_tooltip"))

        self.cooldown_spin.setSuffix(tr("settings.providers.seconds_suffix"))
        self.cooldown_spin.setToolTip(tr("settings.queue.cooldown_tooltip"))

        self._rebuild_list(select_row=self.list_widget.currentRow())

    @staticmethod
    def _format_entry(index: int, entry: ModelQueueEntry) -> str:
        status = (
            tr("settings.queue.status_on") if entry.enabled else tr("settings.queue.status_off")
        )
        effort_label = (
            tr(_REASONING_EFFORT_CODE_KEYS[entry.reasoning_effort])
            if entry.reasoning_effort is not None
            else tr("settings.queue.effort_default")
        )
        return tr(
            "settings.queue.entry_format",
            status=status,
            num=index + 1,
            provider=entry.provider,
            model=entry.model,
            effort=effort_label,
            cooldown=entry.cooldown_seconds,
        )

    def set_entries(self, entries: list[ModelQueueEntry]) -> None:
        """Replace all entries in priority order."""
        self._entries = [entry.model_copy(deep=True) for entry in entries]
        self._rebuild_list(select_row=0 if self._entries else -1)

    def entries(self) -> list[ModelQueueEntry]:
        """Return deep copies of the ordered ``ModelQueueEntry`` items."""
        return [entry.model_copy(deep=True) for entry in self._entries]

    def refresh_providers(
        self,
        config: CodexConfig | Mapping[str, ModelProviderConfig],
    ) -> None:
        """Refresh the grouped picker with manually configured models only."""
        providers = config.model_providers if isinstance(config, CodexConfig) else config
        self._providers = {
            pid: provider.model_copy(deep=True) for pid, provider in providers.items()
        }

        selected = self._providers.get(self._selected_provider_id)
        if selected is None or selected.find_model(self._selected_model_id) is None:
            self._selected_provider_id = ""
            self._selected_model_id = ""
            for pid, provider in self._providers.items():
                first_model = next((model for model in provider.models if model.id.strip()), None)
                if first_model is not None:
                    self._selected_provider_id = pid
                    self._selected_model_id = first_model.id.strip()
                    break

        self._rebuild_model_picker_menu()
        self._refresh_model_picker_label()
        self._update_button_states(self.list_widget.currentRow())

    def select_provider_model(
        self,
        provider_id: str,
        model_id: str,
        _checked: bool = False,
    ) -> bool:
        """Select a saved model from a provider group in the picker."""
        provider = self._providers.get(provider_id.strip())
        model = provider.find_model(model_id.strip()) if provider is not None else None
        if provider is None or model is None:
            return False
        self._selected_provider_id = provider_id.strip()
        self._selected_model_id = model.id.strip()
        self._refresh_model_picker_label()
        self._rebuild_model_picker_menu()
        self._update_button_states(self.list_widget.currentRow())
        return True

    def _rebuild_model_picker_menu(self) -> None:
        self.model_picker_menu.clear()
        for pid, provider in self._providers.items():
            models: list[ProviderModelConfig] = []
            seen: set[str] = set()
            for model in provider.models:
                model_id = model.id.strip()
                if model_id and model_id not in seen:
                    models.append(model)
                    seen.add(model_id)
            if not models:
                continue
            provider_menu = self.model_picker_menu.addMenu(f"{provider.name} ({pid})")
            for model in models:
                model_id = model.id.strip()
                display_name = model.display_name.strip()
                label = (
                    f"{display_name} ({model_id})"
                    if display_name and display_name != model_id
                    else model_id
                )
                action = provider_menu.addAction(label)
                action.setCheckable(True)
                action.setChecked(
                    pid == self._selected_provider_id and model_id == self._selected_model_id
                )
                action.triggered.connect(partial(self.select_provider_model, pid, model_id))

    def _refresh_model_picker_label(self) -> None:
        provider = self._providers.get(self._selected_provider_id)
        model = provider.find_model(self._selected_model_id) if provider is not None else None
        if provider is None or model is None:
            self.model_picker_button.setText(tr("settings.queue.model_picker_placeholder"))
            self.model_picker_button.setToolTip("")
            return
        display_name = model.display_name.strip()
        self.model_picker_button.setText(display_name or model.id.strip())
        self.model_picker_button.setToolTip(
            f"{provider.name} ({self._selected_provider_id})\n{model.id.strip()}"
        )

    def add_entry(self, entry: ModelQueueEntry | None = None) -> bool:
        """Append ``entry`` (or build one from the add-row controls) to the queue."""
        if entry is None:
            provider = self._selected_provider_id
            model = self._selected_model_id
            if not provider or not model:
                return False
            raw_effort = self.effort_combo.currentData()
            effort = ReasoningEffort(raw_effort) if isinstance(raw_effort, str) else None
            entry = ModelQueueEntry(
                provider=provider,
                model=model,
                reasoning_effort=effort,
                enabled=True,
                cooldown_seconds=int(self.cooldown_spin.value()),
            )
        else:
            entry = entry.model_copy(deep=True)

        self._entries.append(entry)
        self._rebuild_list(select_row=len(self._entries) - 1)
        return True

    def move_selected_up(self) -> bool:
        """Move the currently selected entry one slot higher in priority."""
        row = self.list_widget.currentRow()
        if row <= 0 or row >= len(self._entries):
            return False
        self._entries[row - 1], self._entries[row] = self._entries[row], self._entries[row - 1]
        self._rebuild_list(select_row=row - 1)
        return True

    def move_selected_down(self) -> bool:
        """Move the currently selected entry one slot lower in priority."""
        row = self.list_widget.currentRow()
        if row < 0 or row >= len(self._entries) - 1:
            return False
        self._entries[row], self._entries[row + 1] = self._entries[row + 1], self._entries[row]
        self._rebuild_list(select_row=row + 1)
        return True

    def toggle_selected_enabled(self) -> bool:
        """Toggle the ``enabled`` flag on the currently selected entry."""
        row = self.list_widget.currentRow()
        if not (0 <= row < len(self._entries)):
            return False
        current = self._entries[row]
        self._entries[row] = current.model_copy(update={"enabled": not current.enabled})
        self._rebuild_list(select_row=row)
        return True

    def remove_selected(self) -> bool:
        """Remove the currently selected entry from the queue."""
        row = self.list_widget.currentRow()
        if not (0 <= row < len(self._entries)):
            return False
        self._entries.pop(row)
        next_row = min(row, len(self._entries) - 1) if self._entries else -1
        self._rebuild_list(select_row=next_row)
        return True

    def _rebuild_list(self, *, select_row: int = -1) -> None:
        self.list_widget.blockSignals(True)
        try:
            self.list_widget.clear()
            for idx, entry in enumerate(self._entries):
                self.list_widget.addItem(self._format_entry(idx, entry))
            if 0 <= select_row < len(self._entries):
                self.list_widget.setCurrentRow(select_row)
            else:
                select_row = -1
        finally:
            self.list_widget.blockSignals(False)
        self._update_button_states(select_row)

    def _update_button_states(self, row: int) -> None:
        count = len(self._entries)
        has_sel = 0 <= row < count
        self.up_button.setEnabled(has_sel and row > 0)
        self.down_button.setEnabled(has_sel and row < count - 1)
        self.toggle_button.setEnabled(has_sel)
        self.remove_button.setEnabled(has_sel)
        self.add_button.setEnabled(bool(self._selected_provider_id and self._selected_model_id))

    def _on_add_clicked(self) -> None:
        self.add_entry()

    def _on_move_up_clicked(self) -> None:
        self.move_selected_up()

    def _on_move_down_clicked(self) -> None:
        self.move_selected_down()

    def _on_toggle_clicked(self) -> None:
        self.toggle_selected_enabled()

    def _on_remove_clicked(self) -> None:
        self.remove_selected()


async def _default_probe_provider(
    provider_cfg: ModelProviderConfig,
    api_key: str | None,
) -> ProviderProbeResult:
    return await test_provider_connection(provider_cfg, api_key=api_key)


class SettingsDialog(QDialog):
    """Native PySide6 dialog for managing LLM API providers, keyring secrets, and defaults."""

    prune_requested = Signal(object)
    save_requested = Signal()

    def __init__(
        self,
        config: CodexConfig,
        *,
        probe_fn: ProbeFn | None = None,
        cwd: Path | str | None = None,
        skills_home: Path | None = None,
        initial_tab: int = 0,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("settings.title"))
        self.resize(880, 640)
        self.setMinimumSize(740, 520)

        self._initial_language: Language = get_language()
        self._original_config = config.model_copy(deep=True)
        self._probe_fn: ProbeFn = probe_fn if probe_fn is not None else _default_probe_provider
        self._skills_cwd: Path = Path(cwd).expanduser() if cwd is not None else Path.cwd()
        self._skills_home: Path | None = skills_home

        self._providers: dict[str, ModelProviderConfig] = {
            pid: cfg.model_copy(deep=True) for pid, cfg in config.model_providers.items()
        }
        self._new_provider_ids: set[str] = set()
        self._current_provider_id: str | None = None
        self._loading_form: bool = False
        self._loading_model_form: bool = False
        self._current_model_index: int = -1

        self._disabled_skills: set[str] = set(config.disabled_skills)
        self._skills_by_name: dict[str, SkillMetadata] = {}
        self._current_skill_name: str | None = None
        self._creating_new_skill: bool = False
        self._loading_skill_form: bool = False

        self._pending_keys: dict[str, str] = {}
        self._cleared_keys: set[str] = set()
        self._discovered_models_by_provider: dict[str, list[str]] = {}
        self._all_discovered_models: list[str] = []
        self._probe_task: asyncio.Task[ProviderProbeResult] | None = None

        self._translatable_labels: list[tuple[QLabel, str]] = []
        self._probe_status_key: str = "settings.providers.probe_not_tested"
        self._probe_status_kwargs: dict[str, Any] = {}
        self._probe_status_unreachable: bool = False
        self._skill_status_key: str | None = None
        self._skill_status_kwargs: dict[str, Any] = {}
        self._sandbox_entries: list[tuple[str, Literal["ro", "rw"]]] = []
        self._sandbox_status_key: str | None = None
        self._sandbox_status_kwargs: dict[str, Any] = {}
        self._retention_status_key: str | None = None
        self._retention_status_kwargs: dict[str, Any] = {}

        self._build_ui()
        self._wire_signals()

        self._populate_provider_list()
        self._sync_default_provider_combo(select_provider=self._original_config.model_provider)
        self._load_general_defaults()
        self._load_workflow_settings()
        self._refresh_skills_list()

        initial_provider = self._original_config.model_provider
        if initial_provider in self._providers:
            self.select_provider(initial_provider)
        elif self._providers:
            self.select_provider(next(iter(self._providers)))
        else:
            self._set_editor_enabled(False)

        if 0 <= initial_tab < self.tabs.count():
            self.tabs.setCurrentIndex(initial_tab)

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _make_label(self, key: str, parent: QWidget) -> QLabel:
        label = QLabel(tr(key), parent)
        self._translatable_labels.append((label, key))
        return label

    def _build_ui(self) -> None:
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(12, 12, 12, 12)
        root_layout.setSpacing(10)

        self.tabs = QTabWidget(self)
        self.tabs.setObjectName("settingsTabs")
        root_layout.addWidget(self.tabs, stretch=1)

        self._providers_tab = self._build_providers_tab()
        self._general_tab = self._build_general_tab()
        self._skills_tab = self._build_skills_tab()
        self._workflow_tab = self._build_workflow_tab()
        self.tabs.addTab(self._providers_tab, tr("settings.tab.providers"))
        self.tabs.addTab(self._general_tab, tr("settings.tab.general"))
        self.tabs.addTab(self._skills_tab, tr("settings.tab.skills"))
        self.tabs.addTab(self._workflow_tab, tr("settings.tab.workflow"))

        self.button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        save_btn = self.button_box.button(QDialogButtonBox.StandardButton.Save)
        if save_btn is not None:
            save_btn.setText(tr("common.save"))
            save_btn.setProperty("role", "primary")
        cancel_btn = self.button_box.button(QDialogButtonBox.StandardButton.Cancel)
        if cancel_btn is not None:
            cancel_btn.setText(tr("common.cancel"))
        root_layout.addWidget(self.button_box)

    def _build_providers_tab(self) -> QWidget:
        tab = QWidget(self.tabs)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Horizontal, tab)

        # Left pane: provider list + add/preset/delete actions
        left_pane = QWidget(splitter)
        left_layout = QVBoxLayout(left_pane)
        left_layout.setContentsMargins(0, 0, 6, 0)
        left_layout.setSpacing(8)

        list_header = self._make_label("settings.providers.list_header", left_pane)
        list_header.setProperty("secondary", True)
        left_layout.addWidget(list_header)

        self.provider_list = QListWidget(left_pane)
        self.provider_list.setObjectName("providerList")
        self.provider_list.setMinimumWidth(210)
        left_layout.addWidget(self.provider_list, stretch=1)

        preset_row = QHBoxLayout()
        preset_row.setSpacing(6)
        self.preset_combo = QComboBox(left_pane)
        self.preset_combo.setObjectName("presetCombo")
        for key, preset_cfg in PROVIDER_PRESETS.items():
            self.preset_combo.addItem(f"{preset_cfg.name} ({key})", key)
        preset_row.addWidget(self.preset_combo, stretch=1)

        self.add_preset_button = QPushButton(tr("settings.providers.add_preset"), left_pane)
        self.add_preset_button.setObjectName("addPresetButton")
        preset_row.addWidget(self.add_preset_button)
        left_layout.addLayout(preset_row)

        action_row = QHBoxLayout()
        action_row.setSpacing(6)
        self.add_custom_button = QPushButton(tr("settings.providers.add_custom"), left_pane)
        self.add_custom_button.setObjectName("addCustomButton")
        action_row.addWidget(self.add_custom_button, stretch=1)

        self.delete_provider_button = QPushButton(tr("settings.providers.delete"), left_pane)
        self.delete_provider_button.setObjectName("deleteProviderButton")
        self.delete_provider_button.setProperty("role", "danger")
        action_row.addWidget(self.delete_provider_button)
        left_layout.addLayout(action_row)

        # Right pane: scrollable provider editor form
        right_scroll = QScrollArea(splitter)
        right_scroll.setWidgetResizable(True)
        self._editor_container = QWidget(right_scroll)
        editor_layout = QVBoxLayout(self._editor_container)
        editor_layout.setContentsMargins(10, 4, 10, 8)
        editor_layout.setSpacing(10)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setSpacing(8)

        self.provider_id_edit = QLineEdit(self._editor_container)
        self.provider_id_edit.setObjectName("providerIdEdit")
        self.provider_id_edit.setPlaceholderText(tr("settings.providers.id_placeholder"))
        form.addRow(
            self._make_label("settings.providers.id_label", self._editor_container),
            self.provider_id_edit,
        )

        self.name_edit = QLineEdit(self._editor_container)
        self.name_edit.setObjectName("providerNameEdit")
        self.name_edit.setPlaceholderText(tr("settings.providers.name_placeholder"))
        form.addRow(
            self._make_label("settings.providers.name_label", self._editor_container),
            self.name_edit,
        )

        self.base_url_edit = QLineEdit(self._editor_container)
        self.base_url_edit.setObjectName("providerBaseUrlEdit")
        self.base_url_edit.setPlaceholderText("http://127.0.0.1:11434/v1")
        form.addRow(
            self._make_label("settings.providers.base_url_label", self._editor_container),
            self.base_url_edit,
        )

        self.wire_api_combo = QComboBox(self._editor_container)
        self.wire_api_combo.setObjectName("providerWireApiCombo")
        for key, api in _WIRE_API_OPTIONS:
            self.wire_api_combo.addItem(tr(key), api.value)
        form.addRow(
            self._make_label("settings.providers.wire_api_label", self._editor_container),
            self.wire_api_combo,
        )

        # API Key input + Show toggle
        key_input_row = QHBoxLayout()
        key_input_row.setSpacing(6)
        self.api_key_edit = QLineEdit(self._editor_container)
        self.api_key_edit.setObjectName("providerApiKeyEdit")
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText(tr("settings.providers.api_key_placeholder"))
        key_input_row.addWidget(self.api_key_edit, stretch=1)

        self.show_key_checkbox = QCheckBox(
            tr("settings.providers.show_key"), self._editor_container
        )
        self.show_key_checkbox.setObjectName("showApiKeyCheckbox")
        key_input_row.addWidget(self.show_key_checkbox)
        form.addRow(
            self._make_label("settings.providers.api_key_label", self._editor_container),
            key_input_row,
        )

        # Key status + Clear Saved Key
        key_status_row = QHBoxLayout()
        key_status_row.setSpacing(8)
        self.key_status_label = QLabel(
            tr("settings.providers.key_status.not_set"), self._editor_container
        )
        self.key_status_label.setObjectName("keyStatusLabel")
        self.key_status_label.setProperty("muted", True)
        key_status_row.addWidget(self.key_status_label, stretch=1)

        self.clear_key_button = QPushButton(
            tr("settings.providers.clear_key"), self._editor_container
        )
        self.clear_key_button.setObjectName("clearKeyButton")
        key_status_row.addWidget(self.clear_key_button)
        form.addRow("", key_status_row)

        self.api_key_env_edit = QLineEdit(self._editor_container)
        self.api_key_env_edit.setObjectName("providerApiKeyEnvEdit")
        self.api_key_env_edit.setPlaceholderText("OPENAI_API_KEY")
        form.addRow(
            self._make_label("settings.providers.api_key_env_label", self._editor_container),
            self.api_key_env_edit,
        )

        self.require_api_key_checkbox = QCheckBox(
            tr("settings.providers.require_api_key"),
            self._editor_container,
        )
        self.require_api_key_checkbox.setObjectName("requireApiKeyCheckbox")
        form.addRow("", self.require_api_key_checkbox)

        self.show_in_chat_checkbox = QCheckBox(
            tr("settings.providers.show_in_chat"),
            self._editor_container,
        )
        self.show_in_chat_checkbox.setObjectName("showInChatCheckbox")
        self.show_in_chat_checkbox.setToolTip(tr("settings.providers.show_in_chat_tooltip"))
        form.addRow("", self.show_in_chat_checkbox)

        self.timeout_spin = QDoubleSpinBox(self._editor_container)
        self.timeout_spin.setObjectName("providerTimeoutSpin")
        self.timeout_spin.setRange(1.0, 3600.0)
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setSingleStep(5.0)
        self.timeout_spin.setSuffix(tr("settings.providers.seconds_suffix"))
        form.addRow(
            self._make_label("settings.providers.timeout_label", self._editor_container),
            self.timeout_spin,
        )

        self.stream_idle_timeout_spin = QDoubleSpinBox(self._editor_container)
        self.stream_idle_timeout_spin.setObjectName("providerStreamIdleTimeoutSpin")
        self.stream_idle_timeout_spin.setRange(5.0, 3600.0)
        self.stream_idle_timeout_spin.setDecimals(1)
        self.stream_idle_timeout_spin.setSingleStep(10.0)
        self.stream_idle_timeout_spin.setSuffix(tr("settings.providers.seconds_suffix"))
        self.stream_idle_timeout_spin.setToolTip(
            tr("settings.providers.stream_idle_timeout_tooltip")
        )
        form.addRow(
            self._make_label(
                "settings.providers.stream_idle_timeout_label", self._editor_container
            ),
            self.stream_idle_timeout_spin,
        )

        self.stream_max_retries_spin = QSpinBox(self._editor_container)
        self.stream_max_retries_spin.setObjectName("providerStreamMaxRetriesSpin")
        self.stream_max_retries_spin.setRange(0, 10)
        self.stream_max_retries_spin.setSingleStep(1)
        self.stream_max_retries_spin.setSuffix(tr("settings.providers.retries_suffix"))
        self.stream_max_retries_spin.setToolTip(
            tr("settings.providers.stream_max_retries_tooltip")
        )
        form.addRow(
            self._make_label(
                "settings.providers.stream_max_retries_label", self._editor_container
            ),
            self.stream_max_retries_spin,
        )

        self.provider_context_window_spin = QSpinBox(self._editor_container)
        self.provider_context_window_spin.setObjectName("providerContextWindowSpin")
        self.provider_context_window_spin.setRange(0, 2_000_000)
        self.provider_context_window_spin.setSingleStep(8_192)
        self.provider_context_window_spin.setSuffix(tr("settings.providers.tokens_suffix"))
        self.provider_context_window_spin.setSpecialValueText(
            tr("settings.providers.context_window_default_text")
        )
        self.provider_context_window_spin.setToolTip(
            tr("settings.providers.context_window_tooltip")
        )
        form.addRow(
            self._make_label("settings.providers.context_window_label", self._editor_container),
            self.provider_context_window_spin,
        )

        sessions_row = QHBoxLayout()
        sessions_row.setSpacing(8)
        self.provider_max_sessions_spin = QSpinBox(self._editor_container)
        self.provider_max_sessions_spin.setObjectName("providerMaxSessionsSpin")
        self.provider_max_sessions_spin.setRange(1, 64)
        self.provider_max_sessions_spin.setSingleStep(1)
        self.provider_max_sessions_spin.setSuffix(tr("settings.providers.sessions_suffix"))
        self.provider_max_sessions_spin.setToolTip(
            tr("settings.providers.max_sessions_tooltip")
        )
        sessions_row.addWidget(self.provider_max_sessions_spin)

        self.provider_subagent_slots_label = QLabel("", self._editor_container)
        self.provider_subagent_slots_label.setObjectName("providerSubagentSlotsLabel")
        self.provider_subagent_slots_label.setProperty("muted", True)
        sessions_row.addWidget(self.provider_subagent_slots_label, stretch=1)
        form.addRow(
            self._make_label("settings.providers.max_sessions_label", self._editor_container),
            sessions_row,
        )

        editor_layout.addLayout(form)

        # Capabilities group
        self._caps_group = QGroupBox(
            tr("settings.providers.capabilities_group"), self._editor_container
        )
        caps_grid = QGridLayout(self._caps_group)
        caps_grid.setSpacing(6)

        self.cap_streaming_tools = QCheckBox("streaming_tools", self._caps_group)
        self.cap_images = QCheckBox("images", self._caps_group)
        self.cap_structured_outputs = QCheckBox("structured_outputs", self._caps_group)
        self.cap_reasoning = QCheckBox("reasoning", self._caps_group)
        self.cap_usage = QCheckBox("usage", self._caps_group)
        self.cap_cache_usage = QCheckBox("cache_usage", self._caps_group)

        caps_grid.addWidget(self.cap_streaming_tools, 0, 0)
        caps_grid.addWidget(self.cap_images, 0, 1)
        caps_grid.addWidget(self.cap_structured_outputs, 1, 0)
        caps_grid.addWidget(self.cap_reasoning, 1, 1)
        caps_grid.addWidget(self.cap_usage, 2, 0)
        caps_grid.addWidget(self.cap_cache_usage, 2, 1)
        editor_layout.addWidget(self._caps_group)

        # Configured Models group (per-model context window & reasoning modes)
        self._models_group = QGroupBox(
            tr("settings.providers.models_group"),
            self._editor_container,
        )
        models_group_layout = QVBoxLayout(self._models_group)
        models_group_layout.setSpacing(8)

        models_list_row = QHBoxLayout()
        models_list_row.setSpacing(8)
        self.provider_models_list = QListWidget(self._models_group)
        self.provider_models_list.setObjectName("providerModelsList")
        self.provider_models_list.setMaximumHeight(110)
        models_list_row.addWidget(self.provider_models_list, stretch=1)

        models_btn_col = QVBoxLayout()
        models_btn_col.setSpacing(6)
        self.add_provider_model_button = QPushButton(
            tr("settings.providers.add_model"), self._models_group
        )
        self.add_provider_model_button.setObjectName("addProviderModelButton")
        models_btn_col.addWidget(self.add_provider_model_button)

        self.remove_provider_model_button = QPushButton(
            tr("common.remove"), self._models_group
        )
        self.remove_provider_model_button.setObjectName("removeProviderModelButton")
        self.remove_provider_model_button.setProperty("role", "danger")
        self.remove_provider_model_button.setEnabled(False)
        models_btn_col.addWidget(self.remove_provider_model_button)
        models_btn_col.addStretch(1)
        models_list_row.addLayout(models_btn_col)
        models_group_layout.addLayout(models_list_row)

        self._model_editor_widget = QWidget(self._models_group)
        model_form = QFormLayout(self._model_editor_widget)
        model_form.setContentsMargins(0, 2, 0, 0)
        model_form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        model_form.setSpacing(6)

        self.model_id_edit = QLineEdit(self._model_editor_widget)
        self.model_id_edit.setObjectName("providerModelIdEdit")
        self.model_id_edit.setPlaceholderText(tr("settings.providers.model_id_placeholder"))
        model_form.addRow(
            self._make_label("settings.providers.model_id_label", self._model_editor_widget),
            self.model_id_edit,
        )

        self.model_display_name_edit = QLineEdit(self._model_editor_widget)
        self.model_display_name_edit.setObjectName("providerModelDisplayNameEdit")
        self.model_display_name_edit.setPlaceholderText(
            tr("settings.providers.model_display_name_placeholder")
        )
        model_form.addRow(
            self._make_label(
                "settings.providers.model_display_name_label", self._model_editor_widget
            ),
            self.model_display_name_edit,
        )

        self.model_context_window_spin = QSpinBox(self._model_editor_widget)
        self.model_context_window_spin.setObjectName("providerModelContextWindowSpin")
        self.model_context_window_spin.setRange(0, 2_000_000)
        self.model_context_window_spin.setSingleStep(8_192)
        self.model_context_window_spin.setSuffix(tr("settings.providers.tokens_suffix"))
        self.model_context_window_spin.setSpecialValueText(
            tr("settings.providers.model_context_window_inherit")
        )
        self.model_context_window_spin.setToolTip(
            tr("settings.providers.model_context_window_tooltip")
        )
        model_form.addRow(
            self._make_label(
                "settings.providers.model_context_window_label", self._model_editor_widget
            ),
            self.model_context_window_spin,
        )

        reasoning_row = QHBoxLayout()
        reasoning_row.setSpacing(10)
        self.model_reasoning_supported_checkbox = QCheckBox(
            tr("settings.providers.model_supports_reasoning"),
            self._model_editor_widget,
        )
        self.model_reasoning_supported_checkbox.setObjectName("providerModelReasoningCheckbox")
        reasoning_row.addWidget(self.model_reasoning_supported_checkbox)

        reasoning_row.addWidget(
            self._make_label("settings.providers.model_default_label", self._model_editor_widget)
        )
        self.model_default_reasoning_combo = QComboBox(self._model_editor_widget)
        self.model_default_reasoning_combo.setObjectName("providerModelDefaultReasoningCombo")
        for key, effort in _REASONING_EFFORT_OPTIONS:
            self.model_default_reasoning_combo.addItem(tr(key), effort.value)
        reasoning_row.addWidget(self.model_default_reasoning_combo, stretch=1)
        model_form.addRow(
            self._make_label(
                "settings.providers.model_reasoning_label", self._model_editor_widget
            ),
            reasoning_row,
        )

        efforts_row = QHBoxLayout()
        efforts_row.setSpacing(10)
        self.model_effort_low_cb = QCheckBox(tr("reasoning.low"), self._model_editor_widget)
        self.model_effort_medium_cb = QCheckBox(tr("reasoning.medium"), self._model_editor_widget)
        self.model_effort_high_cb = QCheckBox(tr("reasoning.high"), self._model_editor_widget)
        self.model_effort_extra_high_cb = QCheckBox(
            tr("reasoning.extra_high"), self._model_editor_widget
        )
        self._model_effort_cbs: dict[ReasoningEffort, QCheckBox] = {
            ReasoningEffort.LOW: self.model_effort_low_cb,
            ReasoningEffort.MEDIUM: self.model_effort_medium_cb,
            ReasoningEffort.HIGH: self.model_effort_high_cb,
            ReasoningEffort.EXTRA_HIGH: self.model_effort_extra_high_cb,
        }
        for cb in self._model_effort_cbs.values():
            cb.setChecked(True)
            efforts_row.addWidget(cb)
        efforts_row.addStretch(1)
        model_form.addRow(
            self._make_label(
                "settings.providers.model_allowed_modes_label", self._model_editor_widget
            ),
            efforts_row,
        )

        self._model_editor_widget.setEnabled(False)
        models_group_layout.addWidget(self._model_editor_widget)
        editor_layout.addWidget(self._models_group)

        # Connection test & model discovery group
        self._probe_group = QGroupBox(
            tr("settings.providers.probe_group"), self._editor_container
        )
        probe_layout = QVBoxLayout(self._probe_group)
        probe_layout.setSpacing(8)

        probe_btn_row = QHBoxLayout()
        probe_btn_row.setSpacing(8)
        self.test_connection_button = QPushButton(
            tr("settings.providers.test_connection_btn"), self._probe_group
        )
        self.test_connection_button.setObjectName("testConnectionButton")
        probe_btn_row.addWidget(self.test_connection_button)

        self.probe_status_label = QLabel(
            tr("settings.providers.probe_not_tested"), self._probe_group
        )
        self.probe_status_label.setObjectName("probeStatusLabel")
        self.probe_status_label.setWordWrap(True)
        self.probe_status_label.setProperty("muted", True)
        probe_btn_row.addWidget(self.probe_status_label, stretch=1)
        probe_layout.addLayout(probe_btn_row)

        models_row = QHBoxLayout()
        models_row.setSpacing(8)
        self.discovered_models_combo = QComboBox(self._probe_group)
        self.discovered_models_combo.setObjectName("discoveredModelsCombo")
        self.discovered_models_combo.setPlaceholderText(
            tr("settings.providers.discovered_placeholder")
        )
        models_row.addWidget(self.discovered_models_combo, stretch=1)

        self.add_discovered_model_button = QPushButton(
            tr("settings.providers.add_discovered_btn"), self._probe_group
        )
        self.add_discovered_model_button.setObjectName("addDiscoveredModelButton")
        self.add_discovered_model_button.setEnabled(False)
        models_row.addWidget(self.add_discovered_model_button)

        self.use_default_model_button = QPushButton(
            tr("settings.providers.use_default_model_btn"), self._probe_group
        )
        self.use_default_model_button.setObjectName("useDefaultModelButton")
        self.use_default_model_button.setEnabled(False)
        models_row.addWidget(self.use_default_model_button)
        probe_layout.addLayout(models_row)

        editor_layout.addWidget(self._probe_group)
        editor_layout.addStretch(1)

        right_scroll.setWidget(self._editor_container)

        splitter.addWidget(left_pane)
        splitter.addWidget(right_scroll)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([260, 560])

        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_general_tab(self) -> QWidget:
        scroll = QScrollArea(self.tabs)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        tab = QWidget(scroll)
        outer = QVBoxLayout(tab)
        outer.setContentsMargins(14, 10, 14, 10)
        outer.setSpacing(8)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setHorizontalSpacing(10)
        form.setVerticalSpacing(6)

        self._language_combo = QComboBox(tab)
        self._language_combo.setObjectName("uiLanguageCombo")
        for display_name, lang_code in SUPPORTED_LANGUAGES:
            self._language_combo.addItem(display_name, lang_code)
        self._language_combo.setToolTip(tr("common.language_tooltip"))
        form.addRow(
            self._make_label("settings.general.ui_language_label", tab),
            self._language_combo,
        )

        self.default_provider_combo = QComboBox(tab)
        self.default_provider_combo.setObjectName("defaultProviderCombo")
        form.addRow(
            self._make_label("settings.general.default_provider_label", tab),
            self.default_provider_combo,
        )

        self.default_model_combo = QComboBox(tab)
        self.default_model_combo.setObjectName("defaultModelCombo")
        self.default_model_combo.setEditable(True)
        form.addRow(
            self._make_label("settings.general.default_model_label", tab),
            self.default_model_combo,
        )

        self.approval_policy_combo = QComboBox(tab)
        self.approval_policy_combo.setObjectName("approvalPolicyCombo")
        self.approval_policy_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.approval_policy_combo.setMinimumContentsLength(24)
        for key, policy in _APPROVAL_POLICY_OPTIONS:
            self.approval_policy_combo.addItem(tr(key), policy.value)
        form.addRow(
            self._make_label("settings.general.approval_policy_label", tab),
            self.approval_policy_combo,
        )

        self.reasoning_effort_combo = QComboBox(tab)
        self.reasoning_effort_combo.setObjectName("reasoningEffortCombo")
        for key, effort in _REASONING_EFFORT_OPTIONS:
            self.reasoning_effort_combo.addItem(tr(key), effort.value)
        form.addRow(
            self._make_label("settings.general.reasoning_effort_label", tab),
            self.reasoning_effort_combo,
        )

        ctx_row = QHBoxLayout()
        ctx_row.setSpacing(4)
        self.context_window_spin = QSpinBox(tab)
        self.context_window_spin.setObjectName("contextWindowSpin")
        self.context_window_spin.setMinimumWidth(130)
        self.context_window_spin.setRange(1_024, 2_000_000)
        self.context_window_spin.setSingleStep(8_192)
        self.context_window_spin.setSuffix(tr("settings.providers.tokens_suffix"))
        ctx_row.addWidget(self.context_window_spin, stretch=1)

        for preset_label, preset_tokens in (
            ("32k", 32_768),
            ("64k", 65_536),
            ("128k", 128_000),
            ("200k", 200_000),
            ("256k", 256_000),
            ("384k", 384_000),
            ("512k", 512_000),
            ("1M", 1_000_000),
        ):
            preset_btn = QPushButton(preset_label, tab)
            preset_btn.setObjectName("projectActionButton")
            preset_btn.clicked.connect(
                lambda _checked=False, tokens=preset_tokens: self.context_window_spin.setValue(
                    tokens
                )
            )
            ctx_row.addWidget(preset_btn)
        form.addRow(
            self._make_label("settings.general.context_window_label", tab),
            ctx_row,
        )

        self.compact_threshold_spin = QSpinBox(tab)
        self.compact_threshold_spin.setObjectName("compactThresholdSpin")
        self.compact_threshold_spin.setRange(30, 95)
        self.compact_threshold_spin.setSingleStep(5)
        self.compact_threshold_spin.setSuffix(" %")
        self.compact_threshold_spin.setToolTip(tr("settings.general.auto_compact_tooltip"))
        form.addRow(
            self._make_label("settings.general.auto_compact_label", tab),
            self.compact_threshold_spin,
        )

        limit_row = QHBoxLayout()
        limit_row.setSpacing(10)
        self.max_turn_iterations_spin = QSpinBox(tab)
        self.max_turn_iterations_spin.setObjectName("maxTurnIterationsSpin")
        self.max_turn_iterations_spin.setMinimumWidth(120)
        self.max_turn_iterations_spin.setRange(1, 10_000)
        self.max_turn_iterations_spin.setSingleStep(10)
        self.max_turn_iterations_spin.setSuffix(tr("settings.general.steps_suffix"))
        limit_row.addWidget(self.max_turn_iterations_spin, stretch=1)

        self.unlimited_iterations_checkbox = QCheckBox(
            tr("settings.general.unlimited_iterations"), tab
        )
        self.unlimited_iterations_checkbox.setObjectName("unlimitedIterationsCheckbox")
        self.unlimited_iterations_checkbox.setToolTip(
            tr("settings.general.unlimited_iterations_tooltip")
        )
        limit_row.addWidget(self.unlimited_iterations_checkbox)
        form.addRow(
            self._make_label("settings.general.turn_step_limit_label", tab),
            limit_row,
        )

        self.debug_logging_checkbox = QCheckBox(
            tr("settings.general.debug_logging"), tab
        )
        self.debug_logging_checkbox.setObjectName("debugLoggingCheckbox")
        self.debug_logging_checkbox.setToolTip(tr("settings.general.debug_logging_tooltip"))
        form.addRow(
            self._make_label("settings.general.diagnostics_label", tab),
            self.debug_logging_checkbox,
        )

        # Chat storage location (default: home directory, custom folder, or app directory)
        self._custom_chat_storage_dir: str = ""
        storage_box = QVBoxLayout()
        storage_box.setContentsMargins(0, 0, 0, 0)
        storage_box.setSpacing(4)

        storage_row = QHBoxLayout()
        storage_row.setContentsMargins(0, 0, 0, 0)
        storage_row.setSpacing(6)
        self.chat_storage_dir_edit = QLineEdit(tab)
        self.chat_storage_dir_edit.setObjectName("chatStorageDirEdit")
        self.chat_storage_dir_edit.setMinimumWidth(0)
        self.chat_storage_dir_edit.setClearButtonEnabled(True)
        self.chat_storage_dir_edit.setPlaceholderText(
            tr("settings.general.chat_storage_placeholder", path=get_codex_home())
        )
        storage_row.addWidget(self.chat_storage_dir_edit, stretch=1)

        self.browse_chat_storage_button = QPushButton(
            tr("settings.general.chat_storage_browse_btn"),
            tab,
        )
        self.browse_chat_storage_button.setObjectName("browseChatStorageButton")
        storage_row.addWidget(self.browse_chat_storage_button)
        storage_box.addLayout(storage_row)

        self.chat_storage_in_app_dir_checkbox = QCheckBox(
            tr("settings.general.chat_storage_in_app_dir"),
            tab,
        )
        self.chat_storage_in_app_dir_checkbox.setObjectName("chatStorageInAppDirCheckbox")
        self.chat_storage_in_app_dir_checkbox.setToolTip(
            tr(
                "settings.general.chat_storage_in_app_dir_tooltip",
                path=get_app_data_dir(),
            )
        )
        storage_box.addWidget(self.chat_storage_in_app_dir_checkbox)

        self.chat_storage_path_label = QLabel("", tab)
        self.chat_storage_path_label.setObjectName("chatStoragePathLabel")
        self.chat_storage_path_label.setProperty("muted", True)
        self.chat_storage_path_label.setWordWrap(True)
        storage_box.addWidget(self.chat_storage_path_label)

        form.addRow(
            self._make_label("settings.general.chat_storage_label", tab),
            storage_box,
        )

        outer.addLayout(form)

        # Sandbox Disk Access section (strict isolation + explicit RO/RW folder grants)
        self._sandbox_group = QGroupBox(tr("settings.sandbox.group"), tab)
        self._sandbox_group.setObjectName("sandboxDiskAccessGroup")
        sandbox_layout = QVBoxLayout(self._sandbox_group)
        sandbox_layout.setSpacing(6)

        self.sandbox_description_label = self._make_label(
            "settings.sandbox.description",
            self._sandbox_group,
        )
        self.sandbox_description_label.setProperty("muted", True)
        self.sandbox_description_label.setWordWrap(True)
        sandbox_layout.addWidget(self.sandbox_description_label)

        self.sandbox_paths_list = QListWidget(self._sandbox_group)
        self.sandbox_paths_list.setObjectName("sandboxPathsList")
        self.sandbox_paths_list.setMinimumHeight(80)
        self.sandbox_paths_list.setMaximumHeight(140)
        sandbox_layout.addWidget(self.sandbox_paths_list)

        sandbox_controls = QHBoxLayout()
        sandbox_controls.setSpacing(6)

        self.sandbox_access_combo = QComboBox(self._sandbox_group)
        self.sandbox_access_combo.setObjectName("sandboxAccessCombo")
        for key, mode in _SANDBOX_ACCESS_OPTIONS:
            self.sandbox_access_combo.addItem(tr(key), mode)
        sandbox_controls.addWidget(self.sandbox_access_combo)

        self.add_sandbox_path_button = QPushButton(
            tr("settings.sandbox.add_btn"),
            self._sandbox_group,
        )
        self.add_sandbox_path_button.setObjectName("addSandboxPathButton")
        sandbox_controls.addWidget(self.add_sandbox_path_button)

        self.remove_sandbox_path_button = QPushButton(
            tr("settings.sandbox.remove_btn"),
            self._sandbox_group,
        )
        self.remove_sandbox_path_button.setObjectName("removeSandboxPathButton")
        self.remove_sandbox_path_button.setProperty("role", "danger")
        self.remove_sandbox_path_button.setEnabled(False)
        sandbox_controls.addWidget(self.remove_sandbox_path_button)
        sandbox_controls.addStretch(1)
        sandbox_layout.addLayout(sandbox_controls)

        self.sandbox_status_label = QLabel("", self._sandbox_group)
        self.sandbox_status_label.setObjectName("sandboxStatusLabel")
        self.sandbox_status_label.setProperty("muted", True)
        self.sandbox_status_label.setWordWrap(True)
        sandbox_layout.addWidget(self.sandbox_status_label)

        outer.addWidget(self._sandbox_group)

        # Session Retention section (opt-in auto-prune, disabled by default)
        self._retention_group = QGroupBox(tr("settings.retention.group"), tab)
        self._retention_group.setObjectName("sessionRetentionGroup")
        retention_layout = QVBoxLayout(self._retention_group)
        retention_layout.setSpacing(6)

        self.retention_enabled_checkbox = QCheckBox(
            tr("settings.retention.enable_checkbox"),
            self._retention_group,
        )
        self.retention_enabled_checkbox.setObjectName("retentionEnabledCheckbox")
        self.retention_enabled_checkbox.setToolTip(tr("settings.retention.enable_tooltip"))
        retention_layout.addWidget(self.retention_enabled_checkbox)

        retention_form = QFormLayout()
        retention_form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        retention_form.setHorizontalSpacing(10)
        retention_form.setVerticalSpacing(6)

        self.retention_days_spin = QSpinBox(self._retention_group)
        self.retention_days_spin.setObjectName("retentionDaysSpin")
        self.retention_days_spin.setRange(0, 3_650)
        self.retention_days_spin.setSingleStep(7)
        self.retention_days_spin.setSpecialValueText(tr("settings.retention.unlimited"))
        self.retention_days_spin.setSuffix(tr("settings.retention.days_suffix"))
        retention_form.addRow(
            self._make_label("settings.retention.days_label", self._retention_group),
            self.retention_days_spin,
        )

        self.max_retained_sessions_spin = QSpinBox(self._retention_group)
        self.max_retained_sessions_spin.setObjectName("maxRetainedSessionsSpin")
        self.max_retained_sessions_spin.setRange(0, 100_000)
        self.max_retained_sessions_spin.setSingleStep(10)
        self.max_retained_sessions_spin.setSpecialValueText(tr("settings.retention.unlimited"))
        self.max_retained_sessions_spin.setSuffix(tr("settings.retention.sessions_suffix"))
        retention_form.addRow(
            self._make_label("settings.retention.max_sessions_label", self._retention_group),
            self.max_retained_sessions_spin,
        )

        self.retention_archived_only_checkbox = QCheckBox(
            tr("settings.retention.archived_only"),
            self._retention_group,
        )
        self.retention_archived_only_checkbox.setObjectName("retentionArchivedOnlyCheckbox")
        self.retention_archived_only_checkbox.setToolTip(
            tr("settings.retention.archived_only_tooltip")
        )
        retention_form.addRow("", self.retention_archived_only_checkbox)
        retention_layout.addLayout(retention_form)

        prune_row = QHBoxLayout()
        prune_row.setSpacing(8)
        self.prune_now_button = QPushButton(
            tr("settings.retention.prune_now_btn"),
            self._retention_group,
        )
        self.prune_now_button.setObjectName("pruneNowButton")
        self.prune_now_button.setToolTip(tr("settings.retention.prune_now_tooltip"))
        prune_row.addWidget(self.prune_now_button)

        self.retention_status_label = QLabel("", self._retention_group)
        self.retention_status_label.setObjectName("retentionStatusLabel")
        self.retention_status_label.setProperty("muted", True)
        self.retention_status_label.setWordWrap(True)
        prune_row.addWidget(self.retention_status_label, stretch=1)
        retention_layout.addLayout(prune_row)

        outer.addWidget(self._retention_group)

        # Editable System Prompt section (per-language EN/RU selector + separate drafts)
        self._active_system_prompt_lang: Language = "en"
        self._system_prompt_drafts: dict[Language, str] = {
            "en": DEFAULT_SYSTEM_PROMPT,
            "ru": default_system_prompt_for_language("ru"),
        }

        prompt_header = QHBoxLayout()
        prompt_header.setContentsMargins(0, 6, 0, 0)
        prompt_header.setSpacing(8)
        prompt_title = self._make_label("settings.general.system_prompt_label", tab)
        prompt_title.setProperty("secondary", True)
        prompt_header.addWidget(prompt_title)

        prompt_header.addStretch(1)

        prompt_lang_lbl = self._make_label("settings.general.system_prompt_lang_label", tab)
        prompt_lang_lbl.setProperty("muted", True)
        prompt_header.addWidget(prompt_lang_lbl)

        self.system_prompt_language_combo = QComboBox(tab)
        self.system_prompt_language_combo.setObjectName("systemPromptLanguageCombo")
        for display_name, lang_code in SUPPORTED_LANGUAGES:
            self.system_prompt_language_combo.addItem(display_name, lang_code)
        self.system_prompt_language_combo.setToolTip(
            tr("settings.general.system_prompt_lang_tooltip")
        )
        prompt_header.addWidget(self.system_prompt_language_combo)

        self.reset_system_prompt_button = QPushButton(
            tr("settings.general.system_prompt_reset_btn"),
            tab,
        )
        self.reset_system_prompt_button.setObjectName("resetSystemPromptButton")
        self.reset_system_prompt_button.setToolTip(
            tr("settings.general.system_prompt_reset_tooltip")
        )
        prompt_header.addWidget(self.reset_system_prompt_button)
        outer.addLayout(prompt_header)

        self.system_prompt_hint_label = self._make_label(
            "settings.general.system_prompt_hint",
            tab,
        )
        self.system_prompt_hint_label.setProperty("muted", True)
        self.system_prompt_hint_label.setWordWrap(True)
        outer.addWidget(self.system_prompt_hint_label)

        self.system_prompt_edit = QPlainTextEdit(tab)
        self.system_prompt_edit.setObjectName("systemPromptEdit")
        self.system_prompt_edit.setPlaceholderText(
            tr("settings.general.system_prompt_placeholder")
        )
        self.system_prompt_edit.setMinimumHeight(140)
        outer.addWidget(self.system_prompt_edit, stretch=1)
        scroll.setWidget(tab)
        return scroll

    def _build_skills_tab(self) -> QWidget:
        tab = QWidget(self.tabs)
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        splitter = QSplitter(Qt.Orientation.Horizontal, tab)

        # Left pane: checkable skills list + add/delete buttons
        left_pane = QWidget(splitter)
        left_layout = QVBoxLayout(left_pane)
        left_layout.setContentsMargins(0, 0, 6, 0)
        left_layout.setSpacing(8)

        list_header = self._make_label("settings.skills.list_header", left_pane)
        list_header.setProperty("secondary", True)
        left_layout.addWidget(list_header)

        self.skills_list = QListWidget(left_pane)
        self.skills_list.setObjectName("skillsList")
        self.skills_list.setMinimumWidth(220)
        left_layout.addWidget(self.skills_list, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        self.add_skill_button = QPushButton(tr("settings.skills.new_btn"), left_pane)
        self.add_skill_button.setObjectName("addSkillButton")
        btn_row.addWidget(self.add_skill_button, stretch=1)

        self.delete_skill_button = QPushButton(tr("common.delete"), left_pane)
        self.delete_skill_button.setObjectName("deleteSkillButton")
        self.delete_skill_button.setProperty("role", "danger")
        btn_row.addWidget(self.delete_skill_button)
        left_layout.addLayout(btn_row)

        # Right pane: skill editor
        right_pane = QWidget(splitter)
        right_layout = QVBoxLayout(right_pane)
        right_layout.setContentsMargins(8, 2, 4, 4)
        right_layout.setSpacing(8)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setSpacing(8)

        self.skill_name_edit = QLineEdit(right_pane)
        self.skill_name_edit.setObjectName("skillNameEdit")
        self.skill_name_edit.setPlaceholderText(tr("settings.skills.name_placeholder"))
        form.addRow(
            self._make_label("settings.skills.name_label", right_pane),
            self.skill_name_edit,
        )

        self.skill_scope_label = QLabel("", right_pane)
        self.skill_scope_label.setObjectName("skillScopeLabel")
        self.skill_scope_label.setProperty("muted", True)
        form.addRow(
            self._make_label("settings.skills.source_label", right_pane),
            self.skill_scope_label,
        )

        self.skill_description_edit = QLineEdit(right_pane)
        self.skill_description_edit.setObjectName("skillDescriptionEdit")
        self.skill_description_edit.setPlaceholderText(
            tr("settings.skills.description_placeholder")
        )
        form.addRow(
            self._make_label("settings.skills.description_label", right_pane),
            self.skill_description_edit,
        )

        self.skill_always_apply_checkbox = QCheckBox(
            tr("settings.skills.always_apply"),
            right_pane,
        )
        self.skill_always_apply_checkbox.setObjectName("skillAlwaysApplyCheckbox")
        form.addRow("", self.skill_always_apply_checkbox)
        right_layout.addLayout(form)

        body_label = self._make_label("settings.skills.body_label", right_pane)
        body_label.setProperty("secondary", True)
        right_layout.addWidget(body_label)

        self.skill_body_edit = QPlainTextEdit(right_pane)
        self.skill_body_edit.setObjectName("skillBodyEdit")
        self.skill_body_edit.setPlaceholderText(tr("settings.skills.body_placeholder"))
        right_layout.addWidget(self.skill_body_edit, stretch=1)

        save_row = QHBoxLayout()
        save_row.setSpacing(8)
        self.save_skill_button = QPushButton(tr("settings.skills.save_btn"), right_pane)
        self.save_skill_button.setObjectName("saveSkillButton")
        save_row.addWidget(self.save_skill_button)

        self.skill_status_label = QLabel("", right_pane)
        self.skill_status_label.setObjectName("skillStatusLabel")
        self.skill_status_label.setWordWrap(True)
        self.skill_status_label.setProperty("muted", True)
        save_row.addWidget(self.skill_status_label, stretch=1)
        right_layout.addLayout(save_row)

        splitter.addWidget(left_pane)
        splitter.addWidget(right_pane)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([250, 580])
        layout.addWidget(splitter, stretch=1)
        return tab

    def _build_workflow_tab(self) -> QWidget:
        tab = QWidget(self.tabs)
        tab_layout = QVBoxLayout(tab)
        tab_layout.setContentsMargins(0, 0, 0, 0)
        tab_layout.setSpacing(0)

        scroll = QScrollArea(tab)
        scroll.setObjectName("workflowScrollArea")
        scroll.setWidgetResizable(True)

        content = QWidget(scroll)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(14, 14, 14, 14)
        content_layout.setSpacing(12)

        # Section 1: Long-Horizon Workflow Defaults
        self._wf_defaults_group = QGroupBox(tr("settings.workflow.defaults_group"), content)
        defaults_layout = QVBoxLayout(self._wf_defaults_group)
        defaults_layout.setSpacing(8)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setSpacing(8)

        self._wf_strategy_combo = QComboBox(self._wf_defaults_group)
        self._wf_strategy_combo.setObjectName("workflowStrategyCombo")
        for key, strategy in _WORKFLOW_STRATEGY_OPTIONS:
            self._wf_strategy_combo.addItem(tr(key), strategy.value)
        form.addRow(
            self._make_label(
                "settings.workflow.context_strategy_label", self._wf_defaults_group
            ),
            self._wf_strategy_combo,
        )

        self._wf_fix_policy_combo = QComboBox(self._wf_defaults_group)
        self._wf_fix_policy_combo.setObjectName("workflowFixPolicyCombo")
        for key, policy in _SUPERVISOR_FIX_POLICY_OPTIONS:
            self._wf_fix_policy_combo.addItem(tr(key), policy.value)
        form.addRow(
            self._make_label("settings.workflow.fix_policy_label", self._wf_defaults_group),
            self._wf_fix_policy_combo,
        )

        self._wf_require_approval_cb = QCheckBox(
            tr("settings.workflow.require_approval"),
            self._wf_defaults_group,
        )
        self._wf_require_approval_cb.setObjectName("workflowRequireApprovalCb")
        form.addRow("", self._wf_require_approval_cb)

        self._wf_use_worktree_cb = QCheckBox(
            tr("settings.workflow.use_worktree"),
            self._wf_defaults_group,
        )
        self._wf_use_worktree_cb.setObjectName("workflowUseWorktreeCb")
        form.addRow("", self._wf_use_worktree_cb)

        self._wf_parallel_worktrees_cb = QCheckBox(
            tr("settings.workflow.parallel_worktrees"),
            self._wf_defaults_group,
        )
        self._wf_parallel_worktrees_cb.setObjectName("workflowParallelWorktreesCb")
        form.addRow("", self._wf_parallel_worktrees_cb)

        self._wf_auto_checkpoint_cb = QCheckBox(
            tr("settings.workflow.auto_checkpoint"),
            self._wf_defaults_group,
        )
        self._wf_auto_checkpoint_cb.setObjectName("workflowAutoCheckpointCb")
        form.addRow("", self._wf_auto_checkpoint_cb)

        self._wf_visual_qa_cb = QCheckBox(
            tr("settings.workflow.visual_qa"),
            self._wf_defaults_group,
        )
        self._wf_visual_qa_cb.setObjectName("workflowVisualQaCb")
        form.addRow("", self._wf_visual_qa_cb)

        self._wf_max_iterations_spin = QSpinBox(self._wf_defaults_group)
        self._wf_max_iterations_spin.setObjectName("workflowMaxIterationsSpin")
        self._wf_max_iterations_spin.setRange(1, 200)
        self._wf_max_iterations_spin.setSingleStep(1)
        form.addRow(
            self._make_label(
                "settings.workflow.max_iterations_label", self._wf_defaults_group
            ),
            self._wf_max_iterations_spin,
        )

        self._wf_max_retries_spin = QSpinBox(self._wf_defaults_group)
        self._wf_max_retries_spin.setObjectName("workflowMaxRetriesSpin")
        self._wf_max_retries_spin.setRange(1, 20)
        self._wf_max_retries_spin.setSingleStep(1)
        form.addRow(
            self._make_label("settings.workflow.max_retries_label", self._wf_defaults_group),
            self._wf_max_retries_spin,
        )

        self._wf_stall_limit_spin = QSpinBox(self._wf_defaults_group)
        self._wf_stall_limit_spin.setObjectName("workflowStallLimitSpin")
        self._wf_stall_limit_spin.setRange(1, 20)
        self._wf_stall_limit_spin.setSingleStep(1)
        form.addRow(
            self._make_label("settings.workflow.stall_limit_label", self._wf_defaults_group),
            self._wf_stall_limit_spin,
        )

        self._wf_verify_commands_edit = QPlainTextEdit(self._wf_defaults_group)
        self._wf_verify_commands_edit.setObjectName("workflowVerifyCommandsEdit")
        self._wf_verify_commands_edit.setMaximumHeight(72)
        self._wf_verify_commands_edit.setPlaceholderText(
            tr("settings.workflow.verify_commands_placeholder")
        )
        form.addRow(
            self._make_label(
                "settings.workflow.verify_commands_label", self._wf_defaults_group
            ),
            self._wf_verify_commands_edit,
        )

        defaults_layout.addLayout(form)
        content_layout.addWidget(self._wf_defaults_group)

        # Section 2: Priority Failover Queues
        self._wf_queues_group = QGroupBox(
            tr("settings.workflow.queues_group"),
            content,
        )
        queues_layout = QVBoxLayout(self._wf_queues_group)
        queues_layout.setSpacing(8)

        queues_hint = self._make_label("settings.workflow.queues_hint", self._wf_queues_group)
        queues_hint.setWordWrap(True)
        queues_hint.setProperty("muted", True)
        queues_layout.addWidget(queues_hint)

        self._queue_tabs = QTabWidget(self._wf_queues_group)
        self._queue_tabs.setObjectName("workflowQueueTabs")

        self._general_failover_editor = _ModelQueueEditorWidget(self._queue_tabs)
        self._lead_queue_editor = _ModelQueueEditorWidget(self._queue_tabs)
        self._worker_queue_editor = _ModelQueueEditorWidget(self._queue_tabs)
        self._evaluator_queue_editor = _ModelQueueEditorWidget(self._queue_tabs)

        self._queue_tabs.addTab(
            self._general_failover_editor,
            tr("settings.workflow.queue_tab.general"),
        )
        self._queue_tabs.addTab(
            self._lead_queue_editor,
            tr("settings.workflow.queue_tab.lead"),
        )
        self._queue_tabs.addTab(
            self._worker_queue_editor,
            tr("settings.workflow.queue_tab.worker"),
        )
        self._queue_tabs.addTab(
            self._evaluator_queue_editor,
            tr("settings.workflow.queue_tab.evaluator"),
        )
        queues_layout.addWidget(self._queue_tabs)

        content_layout.addWidget(self._wf_queues_group)
        content_layout.addStretch(1)

        scroll.setWidget(content)
        tab_layout.addWidget(scroll)
        return tab

    def _wire_signals(self) -> None:
        self.tabs.currentChanged.connect(self._on_tab_changed)
        self._language_combo.currentIndexChanged.connect(self._on_language_changed)
        self.provider_list.currentItemChanged.connect(self._on_provider_list_changed)
        self.add_preset_button.clicked.connect(self._on_add_preset_clicked)
        self.add_custom_button.clicked.connect(self._on_add_custom_clicked)
        self.delete_provider_button.clicked.connect(self._on_delete_provider_clicked)

        self.provider_id_edit.editingFinished.connect(self._on_provider_id_edited)
        self.name_edit.textChanged.connect(self._on_provider_field_changed)
        self.base_url_edit.textChanged.connect(self._on_provider_field_changed)
        self.wire_api_combo.currentIndexChanged.connect(self._on_provider_field_changed)
        self.api_key_edit.textChanged.connect(self._on_api_key_text_changed)
        self.show_key_checkbox.toggled.connect(self._on_show_key_toggled)
        self.clear_key_button.clicked.connect(self._on_clear_key_clicked)
        self.api_key_env_edit.textChanged.connect(self._on_api_key_env_changed)
        self.require_api_key_checkbox.toggled.connect(self._on_provider_field_changed)
        self.show_in_chat_checkbox.toggled.connect(self._on_provider_field_changed)
        self.timeout_spin.valueChanged.connect(self._on_provider_field_changed)
        self.stream_idle_timeout_spin.valueChanged.connect(self._on_provider_field_changed)
        self.stream_max_retries_spin.valueChanged.connect(self._on_provider_field_changed)
        self.provider_context_window_spin.valueChanged.connect(self._on_provider_field_changed)
        self.provider_max_sessions_spin.valueChanged.connect(self._on_provider_max_sessions_changed)

        for cb in (
            self.cap_streaming_tools,
            self.cap_images,
            self.cap_structured_outputs,
            self.cap_reasoning,
            self.cap_usage,
            self.cap_cache_usage,
        ):
            cb.toggled.connect(self._on_provider_field_changed)

        self.provider_models_list.currentRowChanged.connect(self._on_provider_model_row_changed)
        self.add_provider_model_button.clicked.connect(self._on_add_provider_model_clicked)
        self.remove_provider_model_button.clicked.connect(self._on_remove_provider_model_clicked)
        self.model_id_edit.textChanged.connect(self._on_model_field_changed)
        self.model_display_name_edit.textChanged.connect(self._on_model_field_changed)
        self.model_context_window_spin.valueChanged.connect(self._on_model_field_changed)
        self.model_reasoning_supported_checkbox.toggled.connect(self._on_model_reasoning_toggled)
        self.model_default_reasoning_combo.currentIndexChanged.connect(self._on_model_field_changed)
        for effort_cb in self._model_effort_cbs.values():
            effort_cb.toggled.connect(self._on_model_field_changed)

        self.test_connection_button.clicked.connect(self._on_test_connection_clicked)
        self.add_discovered_model_button.clicked.connect(self._on_add_discovered_model_clicked)
        self.use_default_model_button.clicked.connect(self._on_use_default_model_clicked)
        self.unlimited_iterations_checkbox.toggled.connect(self._on_unlimited_iterations_toggled)
        self.chat_storage_in_app_dir_checkbox.toggled.connect(
            self._on_chat_storage_in_app_dir_toggled
        )
        self.chat_storage_dir_edit.textChanged.connect(self._on_chat_storage_dir_changed)
        self.browse_chat_storage_button.clicked.connect(self._on_browse_chat_storage_clicked)
        self.sandbox_paths_list.currentRowChanged.connect(self._on_sandbox_row_changed)
        self.add_sandbox_path_button.clicked.connect(self._on_add_sandbox_path_clicked)
        self.remove_sandbox_path_button.clicked.connect(self._on_remove_sandbox_path_clicked)
        self.retention_enabled_checkbox.toggled.connect(self._on_retention_enabled_toggled)
        self.prune_now_button.clicked.connect(self._on_prune_now_clicked)
        self.system_prompt_language_combo.currentIndexChanged.connect(
            self._on_system_prompt_language_changed
        )
        self.reset_system_prompt_button.clicked.connect(self._on_reset_system_prompt_clicked)
        self.system_prompt_edit.textChanged.connect(self._on_system_prompt_text_changed)

        self.skills_list.currentItemChanged.connect(self._on_skill_list_changed)
        self.skills_list.itemChanged.connect(self._on_skill_item_check_changed)
        self.add_skill_button.clicked.connect(self._on_add_skill_clicked)
        self.delete_skill_button.clicked.connect(self._on_delete_skill_clicked)
        self.save_skill_button.clicked.connect(self._on_save_skill_clicked)

        self.button_box.accepted.connect(self._on_save_clicked)
        self.button_box.rejected.connect(self.reject)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def active_probe_task(self) -> asyncio.Task[ProviderProbeResult] | None:
        """Return the currently running probe asyncio Task, if any."""
        return self._probe_task

    @property
    def language_combo(self) -> QComboBox:
        """Return the interface language selector combo box."""
        return self._language_combo

    @property
    def workflow_strategy_combo(self) -> QComboBox:
        """Return the workflow context strategy combo box."""
        return self._wf_strategy_combo

    @property
    def workflow_fix_policy_combo(self) -> QComboBox:
        """Return the supervisor remediation policy combo box."""
        return self._wf_fix_policy_combo

    @property
    def general_failover_editor(self) -> _ModelQueueEditorWidget:
        """Return the General Failover queue editor widget."""
        return self._general_failover_editor

    @property
    def lead_queue_editor(self) -> _ModelQueueEditorWidget:
        """Return the Lead / Strong role failover queue editor widget."""
        return self._lead_queue_editor

    @property
    def worker_queue_editor(self) -> _ModelQueueEditorWidget:
        """Return the Worker (Ralph) role failover queue editor widget."""
        return self._worker_queue_editor

    @property
    def evaluator_queue_editor(self) -> _ModelQueueEditorWidget:
        """Return the Evaluator (QA) role failover queue editor widget."""
        return self._evaluator_queue_editor

    def _selected_language(self) -> Language:
        raw = self._language_combo.currentData()
        return normalize_language(raw if isinstance(raw, str) else None)

    @staticmethod
    def _retranslate_combo_items(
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

    def _set_probe_status(
        self,
        key: str,
        *,
        unreachable: bool = False,
        **kwargs: Any,
    ) -> None:
        self._probe_status_key = key
        self._probe_status_unreachable = unreachable
        self._probe_status_kwargs = dict(kwargs)
        self._render_probe_status()

    def _render_probe_status(self) -> None:
        kwargs: dict[str, Any] = dict(self._probe_status_kwargs)
        if self._probe_status_unreachable:
            kwargs["detail"] = tr("settings.providers.probe_unreachable")
        text = tr(self._probe_status_key, **kwargs)
        if self._probe_status_key == "settings.providers.default_set_status":
            text = text.strip()
        self.probe_status_label.setText(text)

    def _set_skill_status(self, key: str | None, **kwargs: Any) -> None:
        self._skill_status_key = key
        self._skill_status_kwargs = dict(kwargs)
        self._render_skill_status()

    def _render_skill_status(self) -> None:
        if self._skill_status_key is None:
            self.skill_status_label.setText("")
        else:
            self.skill_status_label.setText(
                tr(self._skill_status_key, **self._skill_status_kwargs)
            )

    def retranslate_ui(self) -> None:
        """Refresh all visible strings across all 4 tabs for the active UI language."""
        self.setWindowTitle(tr("settings.title"))

        self.tabs.setTabText(0, tr("settings.tab.providers"))
        self.tabs.setTabText(1, tr("settings.tab.general"))
        self.tabs.setTabText(2, tr("settings.tab.skills"))
        self.tabs.setTabText(3, tr("settings.tab.workflow"))

        save_btn = self.button_box.button(QDialogButtonBox.StandardButton.Save)
        if save_btn is not None:
            save_btn.setText(tr("common.save"))
        cancel_btn = self.button_box.button(QDialogButtonBox.StandardButton.Cancel)
        if cancel_btn is not None:
            cancel_btn.setText(tr("common.cancel"))

        for label, key in self._translatable_labels:
            label.setText(tr(key))

        # Tab 0: API Providers
        self.add_preset_button.setText(tr("settings.providers.add_preset"))
        self.add_custom_button.setText(tr("settings.providers.add_custom"))
        self.delete_provider_button.setText(tr("settings.providers.delete"))

        self.provider_id_edit.setPlaceholderText(tr("settings.providers.id_placeholder"))
        self.name_edit.setPlaceholderText(tr("settings.providers.name_placeholder"))
        self._retranslate_combo_items(self.wire_api_combo, _WIRE_API_OPTIONS)
        self.api_key_edit.setPlaceholderText(tr("settings.providers.api_key_placeholder"))
        self.show_key_checkbox.setText(tr("settings.providers.show_key"))
        self.clear_key_button.setText(tr("settings.providers.clear_key"))
        self.require_api_key_checkbox.setText(tr("settings.providers.require_api_key"))
        self.show_in_chat_checkbox.setText(tr("settings.providers.show_in_chat"))
        self.show_in_chat_checkbox.setToolTip(tr("settings.providers.show_in_chat_tooltip"))
        self.delete_provider_button.setToolTip(tr("settings.providers.delete_tooltip"))
        for provider_id in self._providers:
            self._update_provider_list_item_label(provider_id)

        self.timeout_spin.setSuffix(tr("settings.providers.seconds_suffix"))
        self.stream_idle_timeout_spin.setSuffix(tr("settings.providers.seconds_suffix"))
        self.stream_idle_timeout_spin.setToolTip(
            tr("settings.providers.stream_idle_timeout_tooltip")
        )
        self.stream_max_retries_spin.setSuffix(tr("settings.providers.retries_suffix"))
        self.stream_max_retries_spin.setToolTip(
            tr("settings.providers.stream_max_retries_tooltip")
        )
        self.provider_context_window_spin.setSuffix(tr("settings.providers.tokens_suffix"))
        self.provider_context_window_spin.setSpecialValueText(
            tr("settings.providers.context_window_default_text")
        )
        self.provider_context_window_spin.setToolTip(
            tr("settings.providers.context_window_tooltip")
        )
        self.provider_max_sessions_spin.setSuffix(tr("settings.providers.sessions_suffix"))
        self.provider_max_sessions_spin.setToolTip(
            tr("settings.providers.max_sessions_tooltip")
        )
        self._refresh_subagent_slots_label(int(self.provider_max_sessions_spin.value()))

        self._caps_group.setTitle(tr("settings.providers.capabilities_group"))
        self._models_group.setTitle(tr("settings.providers.models_group"))
        self.add_provider_model_button.setText(tr("settings.providers.add_model"))
        self.remove_provider_model_button.setText(tr("common.remove"))
        self.model_id_edit.setPlaceholderText(tr("settings.providers.model_id_placeholder"))
        self.model_display_name_edit.setPlaceholderText(
            tr("settings.providers.model_display_name_placeholder")
        )
        self.model_context_window_spin.setSuffix(tr("settings.providers.tokens_suffix"))
        self.model_context_window_spin.setSpecialValueText(
            tr("settings.providers.model_context_window_inherit")
        )
        self.model_context_window_spin.setToolTip(
            tr("settings.providers.model_context_window_tooltip")
        )
        self.model_reasoning_supported_checkbox.setText(
            tr("settings.providers.model_supports_reasoning")
        )
        self._retranslate_combo_items(
            self.model_default_reasoning_combo, _REASONING_EFFORT_OPTIONS
        )
        self.model_effort_low_cb.setText(tr("reasoning.low"))
        self.model_effort_medium_cb.setText(tr("reasoning.medium"))
        self.model_effort_high_cb.setText(tr("reasoning.high"))
        self.model_effort_extra_high_cb.setText(tr("reasoning.extra_high"))

        self._probe_group.setTitle(tr("settings.providers.probe_group"))
        self.test_connection_button.setText(tr("settings.providers.test_connection_btn"))
        self.discovered_models_combo.setPlaceholderText(
            tr("settings.providers.discovered_placeholder")
        )
        self.add_discovered_model_button.setText(tr("settings.providers.add_discovered_btn"))
        self.use_default_model_button.setText(tr("settings.providers.use_default_model_btn"))
        self._render_probe_status()

        pid = self._current_provider_id
        if pid is not None and pid in self._providers:
            cfg = self._providers[pid]
            self._refresh_key_status_label(pid, cfg)
            for idx, model_cfg in enumerate(cfg.models):
                item = self.provider_models_list.item(idx)
                if item is not None:
                    item.setText(self._format_provider_model_label(model_cfg))
        else:
            self.key_status_label.setText(tr("settings.providers.key_status.not_set"))

        # Tab 1: General Defaults
        self._language_combo.setToolTip(tr("common.language_tooltip"))
        self._retranslate_combo_items(self.approval_policy_combo, _APPROVAL_POLICY_OPTIONS)
        self._retranslate_combo_items(self.reasoning_effort_combo, _REASONING_EFFORT_OPTIONS)
        self.context_window_spin.setSuffix(tr("settings.providers.tokens_suffix"))
        self.compact_threshold_spin.setToolTip(tr("settings.general.auto_compact_tooltip"))
        self.max_turn_iterations_spin.setSuffix(tr("settings.general.steps_suffix"))
        self.unlimited_iterations_checkbox.setText(
            tr("settings.general.unlimited_iterations")
        )
        self.unlimited_iterations_checkbox.setToolTip(
            tr("settings.general.unlimited_iterations_tooltip")
        )
        self.debug_logging_checkbox.setText(tr("settings.general.debug_logging"))
        self.debug_logging_checkbox.setToolTip(tr("settings.general.debug_logging_tooltip"))
        self.chat_storage_dir_edit.setPlaceholderText(
            tr("settings.general.chat_storage_placeholder", path=get_codex_home())
        )
        self.browse_chat_storage_button.setText(tr("settings.general.chat_storage_browse_btn"))
        self.chat_storage_in_app_dir_checkbox.setText(
            tr("settings.general.chat_storage_in_app_dir")
        )
        self.chat_storage_in_app_dir_checkbox.setToolTip(
            tr(
                "settings.general.chat_storage_in_app_dir_tooltip",
                path=get_app_data_dir(),
            )
        )
        self._refresh_chat_storage_preview()
        self._sandbox_group.setTitle(tr("settings.sandbox.group"))
        self._retranslate_combo_items(self.sandbox_access_combo, _SANDBOX_ACCESS_OPTIONS)
        self.add_sandbox_path_button.setText(tr("settings.sandbox.add_btn"))
        self.remove_sandbox_path_button.setText(tr("settings.sandbox.remove_btn"))
        self._rebuild_sandbox_paths_list(select_row=self.sandbox_paths_list.currentRow())
        self._render_sandbox_status()
        self._retention_group.setTitle(tr("settings.retention.group"))
        self.retention_enabled_checkbox.setText(tr("settings.retention.enable_checkbox"))
        self.retention_enabled_checkbox.setToolTip(tr("settings.retention.enable_tooltip"))
        self.retention_days_spin.setSpecialValueText(tr("settings.retention.unlimited"))
        self.retention_days_spin.setSuffix(tr("settings.retention.days_suffix"))
        self.max_retained_sessions_spin.setSpecialValueText(tr("settings.retention.unlimited"))
        self.max_retained_sessions_spin.setSuffix(tr("settings.retention.sessions_suffix"))
        self.retention_archived_only_checkbox.setText(tr("settings.retention.archived_only"))
        self.retention_archived_only_checkbox.setToolTip(
            tr("settings.retention.archived_only_tooltip")
        )
        self.prune_now_button.setText(tr("settings.retention.prune_now_btn"))
        self.prune_now_button.setToolTip(tr("settings.retention.prune_now_tooltip"))
        self._render_retention_status()
        self.system_prompt_language_combo.setToolTip(
            tr("settings.general.system_prompt_lang_tooltip")
        )
        self.reset_system_prompt_button.setText(tr("settings.general.system_prompt_reset_btn"))
        self.reset_system_prompt_button.setToolTip(
            tr("settings.general.system_prompt_reset_tooltip")
        )
        self.system_prompt_edit.setPlaceholderText(
            tr("settings.general.system_prompt_placeholder")
        )

        # Tab 2: Skills
        self.add_skill_button.setText(tr("settings.skills.new_btn"))
        self.skill_name_edit.setPlaceholderText(tr("settings.skills.name_placeholder"))
        self.skill_description_edit.setPlaceholderText(
            tr("settings.skills.description_placeholder")
        )
        self.skill_always_apply_checkbox.setText(tr("settings.skills.always_apply"))
        self.skill_body_edit.setPlaceholderText(tr("settings.skills.body_placeholder"))
        self._retranslate_skills_list_items()
        self._update_skill_header_labels()
        self._render_skill_status()

        # Tab 3: Workflow & Failover
        self._wf_defaults_group.setTitle(tr("settings.workflow.defaults_group"))
        self._retranslate_combo_items(self._wf_strategy_combo, _WORKFLOW_STRATEGY_OPTIONS)
        self._retranslate_combo_items(
            self._wf_fix_policy_combo, _SUPERVISOR_FIX_POLICY_OPTIONS
        )
        self._wf_require_approval_cb.setText(tr("settings.workflow.require_approval"))
        self._wf_use_worktree_cb.setText(tr("settings.workflow.use_worktree"))
        self._wf_parallel_worktrees_cb.setText(tr("settings.workflow.parallel_worktrees"))
        self._wf_auto_checkpoint_cb.setText(tr("settings.workflow.auto_checkpoint"))
        self._wf_visual_qa_cb.setText(tr("settings.workflow.visual_qa"))
        self._wf_verify_commands_edit.setPlaceholderText(
            tr("settings.workflow.verify_commands_placeholder")
        )

        self._wf_queues_group.setTitle(tr("settings.workflow.queues_group"))
        self._queue_tabs.setTabText(0, tr("settings.workflow.queue_tab.general"))
        self._queue_tabs.setTabText(1, tr("settings.workflow.queue_tab.lead"))
        self._queue_tabs.setTabText(2, tr("settings.workflow.queue_tab.worker"))
        self._queue_tabs.setTabText(3, tr("settings.workflow.queue_tab.evaluator"))
        for editor in (
            self._general_failover_editor,
            self._lead_queue_editor,
            self._worker_queue_editor,
            self._evaluator_queue_editor,
        ):
            editor.retranslate_ui()

    def select_provider(self, provider_id: str) -> bool:
        """Select ``provider_id`` in the provider list and load it into the editor form."""
        for idx in range(self.provider_list.count()):
            item = self.provider_list.item(idx)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == provider_id:
                self.provider_list.setCurrentRow(idx)
                return True
        return False

    def add_preset(self, preset_key: str) -> str:
        """Add a provider from ``PROVIDER_PRESETS`` and select it for editing."""
        self._commit_current_provider()
        template = PROVIDER_PRESETS.get(preset_key) or PROVIDER_PRESETS["custom"]
        provider_id = self._unique_provider_id(preset_key)
        self._providers[provider_id] = template.model_copy(deep=True)
        self._new_provider_ids.add(provider_id)
        self._populate_provider_list(select_id=provider_id)
        self._sync_default_provider_combo()
        return provider_id

    def add_custom_provider(self) -> str:
        """Add a new custom OpenAI-compatible provider entry and select it."""
        return self.add_preset("custom")

    def delete_selected_provider(self) -> bool:
        """Delete the currently selected provider (including built-ins) if >1 remains."""
        pid = self._current_provider_id
        if pid is None or pid not in self._providers or len(self._providers) <= 1:
            return False

        self._providers.pop(pid, None)
        self._new_provider_ids.discard(pid)
        self._pending_keys.pop(pid, None)
        self._cleared_keys.discard(pid)
        self._discovered_models_by_provider.pop(pid, None)
        self._current_provider_id = None

        next_id = next(iter(self._providers), None)
        self._populate_provider_list(select_id=next_id)
        self._sync_default_provider_combo()
        if next_id is None:
            self._set_editor_enabled(False)
        else:
            self._set_editor_enabled(True)
        return True

    def discovered_models(self) -> list[str]:
        """Return all models discovered across connection tests during this dialog session."""
        return list(self._all_discovered_models)

    def discovered_models_by_provider(self) -> dict[str, list[str]]:
        """Return discovered models grouped by the provider that returned them."""
        return {
            provider_id: list(models)
            for provider_id, models in self._discovered_models_by_provider.items()
        }

    async def run_connection_test(self) -> ProviderProbeResult:
        """Run the configured async probe against the currently selected provider."""
        self._commit_current_provider()
        pid = self._current_provider_id
        if pid is None or pid not in self._providers:
            result = ProviderProbeResult(
                ok=False, error=tr("settings.providers.probe_no_provider")
            )
            self.apply_probe_result(result)
            return result

        provider_cfg = self._providers[pid].model_copy(deep=True)
        if pid in self._pending_keys:
            override_key: str | None = self._pending_keys[pid]
        elif pid in self._cleared_keys:
            override_key = ""
        else:
            override_key = None

        self.test_connection_button.setEnabled(False)
        self._set_probe_status("settings.providers.probe_testing", url=provider_cfg.base_url)
        try:
            result = await self._probe_fn(provider_cfg, override_key)
        except Exception as exc:
            result = ProviderProbeResult(ok=False, error=str(exc))
        finally:
            self.test_connection_button.setEnabled(True)

        self.apply_probe_result(result)
        return result

    def apply_probe_result(self, result: ProviderProbeResult) -> None:
        """Update the UI model dropdowns and status message from a ``ProviderProbeResult``."""
        pid = self._current_provider_id
        models = [m.strip() for m in result.models if isinstance(m, str) and m.strip()]

        if pid is not None:
            self._discovered_models_by_provider[pid] = list(models)

        for model_name in models:
            if model_name not in self._all_discovered_models:
                self._all_discovered_models.append(model_name)

        self.discovered_models_combo.clear()
        for model_name in models:
            self.discovered_models_combo.addItem(model_name, model_name)
        if models:
            self.discovered_models_combo.setCurrentIndex(0)
        self.add_discovered_model_button.setEnabled(bool(models))
        self.use_default_model_button.setEnabled(bool(models))

        self._refresh_default_model_combo_options()

        if result.ok:
            if models:
                self._set_probe_status(
                    "settings.providers.probe_connected_models",
                    count=len(models),
                    ms=result.latency_ms,
                )
            else:
                self._set_probe_status(
                    "settings.providers.probe_connected_empty",
                    ms=result.latency_ms,
                )
        else:
            if result.error:
                self._set_probe_status(
                    "settings.providers.probe_failed",
                    detail=result.error,
                )
            else:
                self._set_probe_status(
                    "settings.providers.probe_failed",
                    unreachable=True,
                )

    def result_config(self) -> CodexConfig:
        """Return the resulting ``CodexConfig`` reflecting all edits in the dialog."""
        self._commit_current_provider()
        updated = self._original_config.model_copy(deep=True)
        updated.model_providers = {
            pid: cfg.model_copy(deep=True) for pid, cfg in self._providers.items()
        }
        updated.deleted_providers = sorted(
            (set(BUILTIN_PROVIDER_IDS) | set(self._original_config.deleted_providers))
            - set(self._providers)
        )

        updated.ui_language = self._selected_language()

        raw_provider = self.default_provider_combo.currentData()
        selected_provider = (
            str(raw_provider)
            if isinstance(raw_provider, str) and raw_provider.strip()
            else self.default_provider_combo.currentText().strip()
        )
        if selected_provider:
            updated.model_provider = selected_provider

        selected_model = self.default_model_combo.currentText().strip()
        if selected_model:
            updated.model = selected_model

        raw_policy = self.approval_policy_combo.currentData()
        if isinstance(raw_policy, str):
            updated.approval_policy = ApprovalPolicy(raw_policy)

        raw_effort = self.reasoning_effort_combo.currentData()
        if isinstance(raw_effort, str):
            updated.model_reasoning_effort = ReasoningEffort(raw_effort)

        updated.model_context_window = int(self.context_window_spin.value())
        updated.compact_threshold_ratio = round(self.compact_threshold_spin.value() / 100.0, 2)
        updated.max_turn_iterations = int(self.max_turn_iterations_spin.value())
        updated.unlimited_turn_iterations = self.unlimited_iterations_checkbox.isChecked()
        updated.debug_logging = self.debug_logging_checkbox.isChecked()
        in_app_dir = self.chat_storage_in_app_dir_checkbox.isChecked()
        updated.chat_storage_in_app_dir = in_app_dir
        custom_storage = (
            self._custom_chat_storage_dir.strip()
            if in_app_dir
            else self.chat_storage_dir_edit.text().strip()
        )
        updated.chat_storage_dir = custom_storage or None
        updated.sandbox_extra_readable_roots = [
            path for path, mode in self._sandbox_entries if mode == "ro"
        ]
        updated.sandbox_extra_writable_roots = [
            path for path, mode in self._sandbox_entries if mode == "rw"
        ]
        if self.retention_enabled_checkbox.isChecked():
            ret_days = int(self.retention_days_spin.value())
            max_sess = int(self.max_retained_sessions_spin.value())
            updated.session_retention_days = ret_days if ret_days > 0 else None
            updated.max_retained_sessions = max_sess if max_sess > 0 else None
        else:
            updated.session_retention_days = None
            updated.max_retained_sessions = None
        updated.retention_archived_only = self.retention_archived_only_checkbox.isChecked()
        active_prompt_lang = self._selected_system_prompt_language()
        self._system_prompt_drafts[active_prompt_lang] = self.system_prompt_edit.toPlainText()
        updated.system_prompt_language = active_prompt_lang

        saved_prompts: dict[str, str] = {}
        for lang_code in ("en", "ru"):
            lang_key: Language = "ru" if lang_code == "ru" else "en"
            draft = self._system_prompt_drafts.get(lang_key, "").strip()
            default_txt = default_system_prompt_for_language(lang_key).strip()
            if draft and draft != default_txt:
                saved_prompts[lang_key] = draft
        updated.system_prompts = saved_prompts
        updated.system_prompt = saved_prompts.get(active_prompt_lang)
        updated.disabled_skills = sorted(self._disabled_skills)

        raw_strategy = self._wf_strategy_combo.currentData()
        context_strategy = (
            WorkflowContextStrategy(raw_strategy)
            if isinstance(raw_strategy, str)
            else updated.workflow.context_strategy
        )
        raw_fix_policy = self._wf_fix_policy_combo.currentData()
        supervisor_fix_policy = (
            SupervisorFixPolicy(raw_fix_policy)
            if isinstance(raw_fix_policy, str)
            else updated.workflow.supervisor_fix_policy
        )
        verify_commands = [
            line.strip()
            for line in self._wf_verify_commands_edit.toPlainText().splitlines()
            if line.strip()
        ]
        updated.model_failover_queue = self._general_failover_editor.entries()
        updated.workflow = WorkflowConfig(
            context_strategy=context_strategy,
            supervisor_fix_policy=supervisor_fix_policy,
            require_plan_approval=self._wf_require_approval_cb.isChecked(),
            use_worktree=self._wf_use_worktree_cb.isChecked(),
            parallel_worker_worktrees=self._wf_parallel_worktrees_cb.isChecked(),
            auto_checkpoint=self._wf_auto_checkpoint_cb.isChecked(),
            enable_visual_qa=self._wf_visual_qa_cb.isChecked(),
            verify_commands=verify_commands,
            acceptance_criteria=list(updated.workflow.acceptance_criteria),
            max_iterations=int(self._wf_max_iterations_spin.value()),
            max_worker_retries_per_milestone=int(self._wf_max_retries_spin.value()),
            stall_limit=int(self._wf_stall_limit_spin.value()),
            lead_queue=self._lead_queue_editor.entries(),
            worker_queue=self._worker_queue_editor.entries(),
            evaluator_queue=self._evaluator_queue_editor.entries(),
        )
        return CodexConfig.model_validate(updated.model_dump(mode="json"))

    def pending_api_keys(self) -> dict[str, str]:
        """Return ``{provider_id: new_api_key}`` entries to save to the OS keyring."""
        self._commit_current_provider()
        return {
            pid: key
            for pid, key in self._pending_keys.items()
            if pid in self._providers and key
        }

    def cleared_api_keys(self) -> set[str]:
        """Return provider IDs whose saved keyring API key should be deleted."""
        self._commit_current_provider()
        return {
            pid
            for pid in self._cleared_keys
            if pid in self._providers and pid not in self._pending_keys
        }

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------

    def _unique_provider_id(self, base: str) -> str:
        candidate = base.strip() or "custom"
        if candidate not in self._providers and candidate != "fake":
            return candidate
        index = 2
        while f"{candidate}-{index}" in self._providers:
            index += 1
        return f"{candidate}-{index}"

    def _set_editor_enabled(self, enabled: bool) -> None:
        self._editor_container.setEnabled(enabled)
        self.delete_provider_button.setEnabled(
            enabled
            and self._current_provider_id is not None
            and len(self._providers) > 1
        )
        self.delete_provider_button.setToolTip(tr("settings.providers.delete_tooltip"))

    @staticmethod
    def _format_provider_list_label(pid: str, cfg: ModelProviderConfig) -> str:
        base = f"{pid} — {cfg.name}" if cfg.name else pid
        if not cfg.show_in_chat:
            return f"{base}  [{tr('settings.providers.hidden_tag')}]"
        return base

    def _populate_provider_list(self, *, select_id: str | None = None) -> None:
        self.provider_list.blockSignals(True)
        try:
            self.provider_list.clear()
            selected_row = -1
            for row_idx, (pid, cfg) in enumerate(self._providers.items()):
                label = self._format_provider_list_label(pid, cfg)
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, pid)
                self.provider_list.addItem(item)
                if select_id is not None and pid == select_id:
                    selected_row = row_idx
        finally:
            self.provider_list.blockSignals(False)

        if selected_row >= 0:
            self.provider_list.setCurrentRow(selected_row)
            if select_id is not None:
                self._load_provider_into_form(select_id)

    def _update_provider_list_item_label(self, pid: str) -> None:
        cfg = self._providers.get(pid)
        if cfg is None:
            return
        label = self._format_provider_list_label(pid, cfg)
        for idx in range(self.provider_list.count()):
            item = self.provider_list.item(idx)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == pid:
                item.setText(label)
                break

    def _sync_default_provider_combo(self, *, select_provider: str | None = None) -> None:
        current = select_provider
        if current is None:
            raw = self.default_provider_combo.currentData()
            current = (
                str(raw)
                if isinstance(raw, str) and raw
                else self.default_provider_combo.currentText().strip()
            )

        self.default_provider_combo.blockSignals(True)
        try:
            self.default_provider_combo.clear()
            ordered_ids: list[str] = list(self._providers.keys())
            if "fake" not in ordered_ids:
                ordered_ids.append("fake")
            for pid in ordered_ids:
                cfg = self._providers.get(pid)
                label = f"{pid} ({cfg.name})" if cfg is not None and cfg.name else pid
                self.default_provider_combo.addItem(label, pid)

            target_idx = self.default_provider_combo.findData(current)
            if target_idx >= 0:
                self.default_provider_combo.setCurrentIndex(target_idx)
            elif self.default_provider_combo.count() > 0:
                self.default_provider_combo.setCurrentIndex(0)
        finally:
            self.default_provider_combo.blockSignals(False)

        self._refresh_queue_editor_providers()

    def _load_general_defaults(self) -> None:
        lang = normalize_language(self._original_config.ui_language)
        self._language_combo.blockSignals(True)
        try:
            lang_idx = self._language_combo.findData(lang)
            if lang_idx >= 0:
                self._language_combo.setCurrentIndex(lang_idx)
        finally:
            self._language_combo.blockSignals(False)

        self._refresh_default_model_combo_options(initial_model=self._original_config.model)

        policy_idx = self.approval_policy_combo.findData(
            self._original_config.approval_policy.value
        )
        if policy_idx >= 0:
            self.approval_policy_combo.setCurrentIndex(policy_idx)

        effort_idx = self.reasoning_effort_combo.findData(
            self._original_config.model_reasoning_effort.value
        )
        if effort_idx >= 0:
            self.reasoning_effort_combo.setCurrentIndex(effort_idx)

        self.context_window_spin.setValue(self._original_config.model_context_window)
        self.compact_threshold_spin.setValue(
            max(30, min(95, round(self._original_config.compact_threshold_ratio * 100)))
        )
        self.max_turn_iterations_spin.setValue(self._original_config.max_turn_iterations)
        unlimited = bool(self._original_config.unlimited_turn_iterations)
        self.unlimited_iterations_checkbox.setChecked(unlimited)
        self.max_turn_iterations_spin.setEnabled(not unlimited)
        self.debug_logging_checkbox.setChecked(bool(self._original_config.debug_logging))
        self._custom_chat_storage_dir = (self._original_config.chat_storage_dir or "").strip()
        in_app_dir = bool(self._original_config.chat_storage_in_app_dir)
        self.chat_storage_in_app_dir_checkbox.blockSignals(True)
        self.chat_storage_dir_edit.blockSignals(True)
        try:
            self.chat_storage_in_app_dir_checkbox.setChecked(in_app_dir)
            self.chat_storage_dir_edit.setText(
                str(get_app_data_dir()) if in_app_dir else self._custom_chat_storage_dir
            )
            self.chat_storage_dir_edit.setEnabled(not in_app_dir)
            self.browse_chat_storage_button.setEnabled(not in_app_dir)
        finally:
            self.chat_storage_in_app_dir_checkbox.blockSignals(False)
            self.chat_storage_dir_edit.blockSignals(False)
        self._refresh_chat_storage_preview()

        # Load Sandbox Disk Access paths (RW takes precedence if a path appears in both)
        self._sandbox_entries = []
        seen_sandbox_keys: dict[str, int] = {}
        for raw_ro in self._original_config.sandbox_extra_readable_roots:
            cleaned = raw_ro.strip()
            if not cleaned:
                continue
            key = os.path.normcase(cleaned)
            if key not in seen_sandbox_keys:
                seen_sandbox_keys[key] = len(self._sandbox_entries)
                self._sandbox_entries.append((cleaned, "ro"))
        for raw_rw in self._original_config.sandbox_extra_writable_roots:
            cleaned = raw_rw.strip()
            if not cleaned:
                continue
            key = os.path.normcase(cleaned)
            if key in seen_sandbox_keys:
                self._sandbox_entries[seen_sandbox_keys[key]] = (cleaned, "rw")
            else:
                seen_sandbox_keys[key] = len(self._sandbox_entries)
                self._sandbox_entries.append((cleaned, "rw"))
        self._rebuild_sandbox_paths_list(select_row=0 if self._sandbox_entries else -1)
        self._set_sandbox_status(
            "settings.sandbox.empty_hint" if not self._sandbox_entries else None
        )

        # Load Session Retention settings (opt-in: unchecked when both limits are None)
        retention_enabled = (
            self._original_config.session_retention_days is not None
            or self._original_config.max_retained_sessions is not None
        )
        self.retention_enabled_checkbox.blockSignals(True)
        self.retention_days_spin.blockSignals(True)
        self.max_retained_sessions_spin.blockSignals(True)
        self.retention_archived_only_checkbox.blockSignals(True)
        try:
            self.retention_enabled_checkbox.setChecked(retention_enabled)
            self.retention_days_spin.setValue(
                int(self._original_config.session_retention_days or 0)
            )
            self.max_retained_sessions_spin.setValue(
                int(self._original_config.max_retained_sessions or 0)
            )
            self.retention_archived_only_checkbox.setChecked(
                bool(self._original_config.retention_archived_only)
            )
        finally:
            self.retention_enabled_checkbox.blockSignals(False)
            self.retention_days_spin.blockSignals(False)
            self.max_retained_sessions_spin.blockSignals(False)
            self.retention_archived_only_checkbox.blockSignals(False)
        self._sync_retention_controls_enabled()
        self.set_retention_status(None)

        prompt_lang = normalize_language(self._original_config.system_prompt_language)
        self._active_system_prompt_lang = prompt_lang
        self._system_prompt_drafts = {
            "en": self._original_config.effective_system_prompt("en"),
            "ru": self._original_config.effective_system_prompt("ru"),
        }
        self.system_prompt_language_combo.blockSignals(True)
        try:
            pl_idx = self.system_prompt_language_combo.findData(prompt_lang)
            if pl_idx >= 0:
                self.system_prompt_language_combo.setCurrentIndex(pl_idx)
        finally:
            self.system_prompt_language_combo.blockSignals(False)

        self.system_prompt_edit.blockSignals(True)
        try:
            self.system_prompt_edit.setPlainText(self._system_prompt_drafts[prompt_lang])
        finally:
            self.system_prompt_edit.blockSignals(False)
        self._update_reset_system_prompt_button()

    def _selected_system_prompt_language(self) -> Language:
        raw = self.system_prompt_language_combo.currentData()
        return normalize_language(raw if isinstance(raw, str) else None)

    def _on_system_prompt_language_changed(self, _index: int) -> None:
        new_lang = self._selected_system_prompt_language()
        prev_lang = self._active_system_prompt_lang
        if new_lang == prev_lang:
            return
        self._system_prompt_drafts[prev_lang] = self.system_prompt_edit.toPlainText()
        self._active_system_prompt_lang = new_lang
        self.system_prompt_edit.blockSignals(True)
        try:
            self.system_prompt_edit.setPlainText(
                self._system_prompt_drafts.get(
                    new_lang, default_system_prompt_for_language(new_lang)
                )
            )
        finally:
            self.system_prompt_edit.blockSignals(False)
        self._update_reset_system_prompt_button()

    def _on_system_prompt_text_changed(self) -> None:
        self._system_prompt_drafts[self._active_system_prompt_lang] = (
            self.system_prompt_edit.toPlainText()
        )
        self._update_reset_system_prompt_button()

    def _on_reset_system_prompt_clicked(self) -> None:
        lang = self._selected_system_prompt_language()
        default_text = default_system_prompt_for_language(lang)
        self._system_prompt_drafts[lang] = default_text
        self.system_prompt_edit.setPlainText(default_text)

    def _update_reset_system_prompt_button(self) -> None:
        lang = self._selected_system_prompt_language()
        current = self.system_prompt_edit.toPlainText().strip()
        default_text = default_system_prompt_for_language(lang).strip()
        self.reset_system_prompt_button.setEnabled(bool(current) and current != default_text)

    def _on_language_changed(self, _index: int) -> None:
        if self._loading_form:
            return
        set_language(self._selected_language())
        self.retranslate_ui()

    def _on_unlimited_iterations_toggled(self, checked: bool) -> None:
        self.max_turn_iterations_spin.setEnabled(not checked)

    def _on_chat_storage_in_app_dir_toggled(self, checked: bool) -> None:
        self.chat_storage_dir_edit.blockSignals(True)
        try:
            if checked:
                self._custom_chat_storage_dir = self.chat_storage_dir_edit.text().strip()
                self.chat_storage_dir_edit.setText(str(get_app_data_dir()))
            else:
                self.chat_storage_dir_edit.setText(self._custom_chat_storage_dir)
            self.chat_storage_dir_edit.setEnabled(not checked)
            self.browse_chat_storage_button.setEnabled(not checked)
        finally:
            self.chat_storage_dir_edit.blockSignals(False)
        self._refresh_chat_storage_preview()

    def _on_chat_storage_dir_changed(self, text: str) -> None:
        if not self.chat_storage_in_app_dir_checkbox.isChecked():
            self._custom_chat_storage_dir = text.strip()
        self._refresh_chat_storage_preview()

    def _on_browse_chat_storage_clicked(self) -> None:
        start_dir = (
            self.chat_storage_dir_edit.text().strip()
            or str(get_codex_home())
        )
        chosen = QFileDialog.getExistingDirectory(
            self,
            tr("settings.general.chat_storage_browse_title"),
            start_dir,
        )
        if chosen:
            self.chat_storage_dir_edit.setText(chosen)

    def _refresh_chat_storage_preview(self) -> None:
        in_app_dir = self.chat_storage_in_app_dir_checkbox.isChecked()
        custom = (
            self._custom_chat_storage_dir.strip()
            if in_app_dir
            else self.chat_storage_dir_edit.text().strip()
        )
        probe_cfg = CodexConfig(
            chat_storage_in_app_dir=in_app_dir,
            chat_storage_dir=custom or None,
        )
        sessions_path = resolve_chat_storage_root(probe_cfg) / "sessions"
        self.chat_storage_path_label.setText(
            tr("settings.general.chat_storage_active_path", path=sessions_path)
        )

    # ------------------------------------------------------------------
    # Sandbox Disk Access & Session Retention Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _format_sandbox_entry(path: str, access: Literal["ro", "rw"]) -> str:
        badge = tr("settings.sandbox.badge_rw" if access == "rw" else "settings.sandbox.badge_ro")
        return tr("settings.sandbox.entry_format", mode=badge, path=path)

    def _set_sandbox_status(self, key: str | None, **kwargs: Any) -> None:
        self._sandbox_status_key = key
        self._sandbox_status_kwargs = dict(kwargs)
        self._render_sandbox_status()

    def _render_sandbox_status(self) -> None:
        if self._sandbox_status_key is None:
            self.sandbox_status_label.setText("")
        else:
            self.sandbox_status_label.setText(
                tr(self._sandbox_status_key, **self._sandbox_status_kwargs)
            )

    def set_retention_status(self, key: str | None, **kwargs: Any) -> None:
        """Update the Session Retention status message using a translatable i18n key."""
        self._retention_status_key = key
        self._retention_status_kwargs = dict(kwargs)
        self._render_retention_status()

    def _render_retention_status(self) -> None:
        if self._retention_status_key is None:
            self.retention_status_label.setText("")
        else:
            self.retention_status_label.setText(
                tr(self._retention_status_key, **self._retention_status_kwargs)
            )

    def _rebuild_sandbox_paths_list(self, *, select_row: int = -1) -> None:
        self.sandbox_paths_list.blockSignals(True)
        try:
            self.sandbox_paths_list.clear()
            for path_str, access in self._sandbox_entries:
                item = QListWidgetItem(self._format_sandbox_entry(path_str, access))
                item.setData(Qt.ItemDataRole.UserRole, (path_str, access))
                item.setToolTip(path_str)
                self.sandbox_paths_list.addItem(item)
            if 0 <= select_row < len(self._sandbox_entries):
                self.sandbox_paths_list.setCurrentRow(select_row)
            else:
                select_row = -1
        finally:
            self.sandbox_paths_list.blockSignals(False)
        self.remove_sandbox_path_button.setEnabled(0 <= select_row < len(self._sandbox_entries))

    def sandbox_paths(self) -> tuple[list[str], list[str]]:
        """Return ``(readable_roots, writable_roots)`` currently listed in the dialog."""
        readable = [path for path, mode in self._sandbox_entries if mode == "ro"]
        writable = [path for path, mode in self._sandbox_entries if mode == "rw"]
        return readable, writable

    def add_sandbox_path(
        self,
        path: str | Path,
        access: Literal["ro", "rw"] = "ro",
    ) -> bool:
        """Validate and grant ``path`` with ``access`` ('ro' or 'rw') to sandbox roots."""
        try:
            resolved = validate_grantable_path(path)
        except ValueError as exc:
            self._set_sandbox_status("settings.sandbox.invalid_path_error", error=str(exc))
            return False

        canonical = str(resolved)
        norm_key = os.path.normcase(canonical)
        for idx, (existing_path, _existing_mode) in enumerate(self._sandbox_entries):
            if os.path.normcase(existing_path) == norm_key:
                self._sandbox_entries[idx] = (canonical, access)
                self._rebuild_sandbox_paths_list(select_row=idx)
                self._set_sandbox_status("settings.sandbox.duplicate_path", path=canonical)
                return True

        self._sandbox_entries.append((canonical, access))
        self._rebuild_sandbox_paths_list(select_row=len(self._sandbox_entries) - 1)
        self._set_sandbox_status(None)
        return True

    def remove_selected_sandbox_path(self) -> bool:
        """Remove the currently selected folder grant from the sandbox disk access list."""
        row = self.sandbox_paths_list.currentRow()
        if not (0 <= row < len(self._sandbox_entries)):
            return False
        self._sandbox_entries.pop(row)
        next_row = min(row, len(self._sandbox_entries) - 1) if self._sandbox_entries else -1
        self._rebuild_sandbox_paths_list(select_row=next_row)
        self._set_sandbox_status(
            "settings.sandbox.empty_hint" if not self._sandbox_entries else None
        )
        return True

    def _on_sandbox_row_changed(self, row: int) -> None:
        self.remove_sandbox_path_button.setEnabled(0 <= row < len(self._sandbox_entries))

    def _on_add_sandbox_path_clicked(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            tr("settings.sandbox.browse_title"),
            str(self._skills_cwd),
        )
        if not chosen:
            return
        raw_mode = self.sandbox_access_combo.currentData()
        access: Literal["ro", "rw"] = "rw" if raw_mode == "rw" else "ro"
        self.add_sandbox_path(chosen, access=access)

    def _on_remove_sandbox_path_clicked(self) -> None:
        self.remove_selected_sandbox_path()

    def _sync_retention_controls_enabled(self) -> None:
        enabled = self.retention_enabled_checkbox.isChecked()
        self.retention_days_spin.setEnabled(enabled)
        self.max_retained_sessions_spin.setEnabled(enabled)
        self.retention_archived_only_checkbox.setEnabled(enabled)
        self.prune_now_button.setEnabled(enabled)

    def _on_retention_enabled_toggled(self, checked: bool) -> None:
        if (
            checked
            and self.retention_days_spin.value() == 0
            and self.max_retained_sessions_spin.value() == 0
        ):
            self.retention_days_spin.setValue(30)
        self._sync_retention_controls_enabled()

    def _on_prune_now_clicked(self) -> None:
        days_val = int(self.retention_days_spin.value())
        max_val = int(self.max_retained_sessions_spin.value())
        self.prune_requested.emit(
            {
                "retention_days": days_val if days_val > 0 else None,
                "max_sessions": max_val if max_val > 0 else None,
                "archived_only": self.retention_archived_only_checkbox.isChecked(),
                "dry_run": True,
            }
        )

    # ------------------------------------------------------------------
    # Workflow & Failover Settings
    # ------------------------------------------------------------------

    def _load_workflow_settings(self) -> None:
        wf = self._original_config.workflow

        strategy_idx = self._wf_strategy_combo.findData(wf.context_strategy.value)
        if strategy_idx >= 0:
            self._wf_strategy_combo.setCurrentIndex(strategy_idx)

        policy_idx = self._wf_fix_policy_combo.findData(wf.supervisor_fix_policy.value)
        if policy_idx >= 0:
            self._wf_fix_policy_combo.setCurrentIndex(policy_idx)

        self._wf_require_approval_cb.setChecked(bool(wf.require_plan_approval))
        self._wf_use_worktree_cb.setChecked(bool(wf.use_worktree))
        self._wf_parallel_worktrees_cb.setChecked(bool(wf.parallel_worker_worktrees))
        self._wf_auto_checkpoint_cb.setChecked(bool(wf.auto_checkpoint))
        self._wf_visual_qa_cb.setChecked(bool(wf.enable_visual_qa))

        self._wf_max_iterations_spin.setValue(int(wf.max_iterations))
        self._wf_max_retries_spin.setValue(int(wf.max_worker_retries_per_milestone))
        self._wf_stall_limit_spin.setValue(int(wf.stall_limit))
        self._wf_verify_commands_edit.setPlainText("\n".join(wf.verify_commands))

        self._refresh_queue_editor_providers()
        self._general_failover_editor.set_entries(self._original_config.model_failover_queue)
        self._lead_queue_editor.set_entries(wf.lead_queue)
        self._worker_queue_editor.set_entries(wf.worker_queue)
        self._evaluator_queue_editor.set_entries(wf.evaluator_queue)

    def _refresh_queue_editor_providers(self) -> None:
        snapshot = self._original_config.model_copy(
            update={
                "model_providers": {
                    pid: cfg.model_copy(deep=True) for pid, cfg in self._providers.items()
                }
            }
        )
        for editor in (
            self._general_failover_editor,
            self._lead_queue_editor,
            self._worker_queue_editor,
            self._evaluator_queue_editor,
        ):
            editor.refresh_providers(snapshot)

    def _on_tab_changed(self, index: int) -> None:
        if self.tabs.widget(index) is self._workflow_tab:
            self._commit_current_provider()
            self._refresh_queue_editor_providers()

    # ------------------------------------------------------------------
    # Skills Management
    # ------------------------------------------------------------------

    @staticmethod
    def _skill_scope_tag(skill: SkillMetadata) -> str:
        if skill.scope == "user" and skill.name in BUILTIN_SKILLS:
            return tr("settings.skills.scope.user_override")
        return skill.scope

    def _retranslate_skills_list_items(self) -> None:
        self.skills_list.blockSignals(True)
        try:
            for idx in range(self.skills_list.count()):
                item = self.skills_list.item(idx)
                if item is None:
                    continue
                raw_name = item.data(Qt.ItemDataRole.UserRole)
                if isinstance(raw_name, str) and raw_name in self._skills_by_name:
                    skill = self._skills_by_name[raw_name]
                    scope_tag = self._skill_scope_tag(skill)
                    item.setText(f"{skill.name}  [{scope_tag}]")
        finally:
            self.skills_list.blockSignals(False)

    def _update_skill_header_labels(self) -> None:
        if self._creating_new_skill:
            self.skill_scope_label.setText(tr("settings.skills.scope.new_user"))
            self.save_skill_button.setText(tr("settings.skills.create_btn"))
            self.delete_skill_button.setText(tr("common.delete"))
            return
        name = self._current_skill_name
        skill = self._skills_by_name.get(name) if name is not None else None
        if skill is None:
            self.save_skill_button.setText(tr("settings.skills.save_btn"))
            self.delete_skill_button.setText(tr("common.delete"))
            return
        if skill.scope == "builtin":
            self.skill_scope_label.setText(tr("settings.skills.scope.builtin"))
            self.save_skill_button.setText(tr("settings.skills.customize_btn"))
            self.delete_skill_button.setText(tr("common.delete"))
        elif skill.scope == "user":
            self.skill_scope_label.setText(tr("settings.skills.scope.user", path=skill.path))
            self.save_skill_button.setText(tr("settings.skills.save_btn"))
            self.delete_skill_button.setText(
                tr("settings.skills.reset_builtin_btn")
                if skill.name in BUILTIN_SKILLS
                else tr("common.delete")
            )
        else:
            self.skill_scope_label.setText(
                tr("settings.skills.scope.other", scope=skill.scope.title(), path=skill.path)
            )
            self.save_skill_button.setText(tr("settings.skills.copy_to_user_btn"))
            self.delete_skill_button.setText(tr("common.delete"))

    def _refresh_skills_list(self, *, select_name: str | None = None) -> None:
        try:
            all_skills = discover_skills(
                cwd=self._skills_cwd,
                home=self._skills_home,
                root_markers=self._original_config.project_root_markers,
                include_builtins=True,
                disabled_skills=(),
            )
        except OSError:
            all_skills = []

        self._skills_by_name = {s.name: s for s in all_skills}
        target_name = select_name or self._current_skill_name

        self.skills_list.blockSignals(True)
        try:
            self.skills_list.clear()
            selected_row = -1
            for row_idx, skill in enumerate(all_skills):
                scope_tag = self._skill_scope_tag(skill)
                item = QListWidgetItem(f"{skill.name}  [{scope_tag}]")
                item.setData(Qt.ItemDataRole.UserRole, skill.name)
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                enabled = skill.name not in self._disabled_skills
                item.setCheckState(
                    Qt.CheckState.Checked if enabled else Qt.CheckState.Unchecked
                )
                item.setToolTip(f"{skill.description}\n({skill.path})")
                self.skills_list.addItem(item)
                if target_name is not None and skill.name == target_name:
                    selected_row = row_idx
        finally:
            self.skills_list.blockSignals(False)

        if selected_row >= 0:
            self.skills_list.setCurrentRow(selected_row)
            if target_name is not None:
                self._load_skill_into_form(target_name)
        elif self.skills_list.count() > 0:
            self.skills_list.setCurrentRow(0)
            first_item = self.skills_list.item(0)
            if first_item is not None:
                first_name = first_item.data(Qt.ItemDataRole.UserRole)
                if isinstance(first_name, str):
                    self._load_skill_into_form(first_name)

    def select_skill(self, name: str) -> bool:
        """Select a skill by ``name`` in the Skills tab."""
        for idx in range(self.skills_list.count()):
            item = self.skills_list.item(idx)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == name:
                self.skills_list.setCurrentRow(idx)
                return True
        return False

    def set_skill_enabled(self, name: str, enabled: bool) -> bool:
        """Toggle enabled/disabled state for skill ``name``."""
        for idx in range(self.skills_list.count()):
            item = self.skills_list.item(idx)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == name:
                item.setCheckState(
                    Qt.CheckState.Checked if enabled else Qt.CheckState.Unchecked
                )
                return True
        return False

    def _load_skill_into_form(self, name: str) -> None:
        skill = self._skills_by_name.get(name)
        if skill is None:
            return
        self._loading_skill_form = True
        self._creating_new_skill = False
        self._current_skill_name = name
        try:
            self.skill_name_edit.setText(skill.name)
            self.skill_name_edit.setReadOnly(True)
            self.skill_description_edit.setText(skill.description)
            self.skill_always_apply_checkbox.setChecked(skill.always_apply)
            try:
                loaded = load_skill_body(skill)
                self.skill_body_edit.setPlainText(loaded.body)
            except OSError as exc:
                self.skill_body_edit.setPlainText(
                    tr("settings.skills.read_error", error=exc)
                )

            self.save_skill_button.setEnabled(True)
            self.delete_skill_button.setEnabled(skill.scope == "user")
            self._update_skill_header_labels()
            self._set_skill_status(None)
        finally:
            self._loading_skill_form = False

    def _on_skill_list_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        if current is None:
            return
        raw_name = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(raw_name, str):
            self._load_skill_into_form(raw_name)

    def _on_skill_item_check_changed(self, item: QListWidgetItem) -> None:
        raw_name = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(raw_name, str):
            return
        if item.checkState() == Qt.CheckState.Checked:
            self._disabled_skills.discard(raw_name)
        else:
            self._disabled_skills.add(raw_name)

    def _on_add_skill_clicked(self) -> None:
        self._loading_skill_form = True
        self._creating_new_skill = True
        self._current_skill_name = None
        try:
            self.skills_list.clearSelection()
            self.skill_name_edit.setReadOnly(False)
            self.skill_name_edit.setText("")
            self.skill_name_edit.setFocus()
            self.skill_description_edit.setText("")
            self.skill_always_apply_checkbox.setChecked(False)
            self.skill_body_edit.setPlainText("")
            self.save_skill_button.setEnabled(True)
            self.delete_skill_button.setEnabled(False)
            self._update_skill_header_labels()
            self._set_skill_status("settings.skills.create_hint")
        finally:
            self._loading_skill_form = False

    def _on_save_skill_clicked(self) -> None:
        name = self.skill_name_edit.text().strip().lower()
        description = self.skill_description_edit.text().strip()
        body = self.skill_body_edit.toPlainText().strip()
        always_apply = self.skill_always_apply_checkbox.isChecked()

        try:
            saved_path = save_user_skill(
                name=name,
                description=description,
                body=body or "Follow these instructions carefully.",
                always_apply=always_apply,
                home=self._skills_home,
            )
        except (ValueError, OSError) as exc:
            self._set_skill_status("common.error_detail", error=exc)
            return

        if self._creating_new_skill:
            self._disabled_skills.discard(name)
        self._creating_new_skill = False
        self._refresh_skills_list(select_name=name)
        self._set_skill_status("settings.skills.saved_status", path=saved_path)

    def _on_delete_skill_clicked(self) -> None:
        name = self._current_skill_name
        if not name:
            return
        skill = self._skills_by_name.get(name)
        if skill is None or skill.scope != "user":
            return
        removed = delete_user_skill(name, home=self._skills_home)
        if not removed:
            return
        if name not in BUILTIN_SKILLS:
            self._disabled_skills.discard(name)
            self._current_skill_name = None
        self._refresh_skills_list(select_name=name if name in BUILTIN_SKILLS else None)
        if name in BUILTIN_SKILLS:
            self._set_skill_status("settings.skills.reset_status", name=name)
        else:
            self._set_skill_status("settings.skills.deleted_status", name=name)

    def _refresh_default_model_combo_options(self, *, initial_model: str | None = None) -> None:
        current_text = (
            initial_model
            if initial_model is not None
            else self.default_model_combo.currentText().strip()
        )
        configured_models = [
            m.id.strip()
            for cfg in self._providers.values()
            for m in cfg.models
            if m.id.strip()
        ]
        options: list[str] = []
        for candidate in [
            current_text,
            self._original_config.model,
            *configured_models,
            *self._all_discovered_models,
        ]:
            if candidate and candidate not in options:
                options.append(candidate)

        self.default_model_combo.blockSignals(True)
        try:
            self.default_model_combo.clear()
            for opt in options:
                self.default_model_combo.addItem(opt, opt)
            if current_text:
                self.default_model_combo.setCurrentText(current_text)
        finally:
            self.default_model_combo.blockSignals(False)

        self._refresh_queue_editor_providers()

    @staticmethod
    def _format_provider_model_label(model_cfg: ProviderModelConfig) -> str:
        title = (
            f"{model_cfg.display_name} ({model_cfg.id})"
            if model_cfg.display_name.strip()
            and model_cfg.display_name.strip() != model_cfg.id.strip()
            else (model_cfg.id.strip() or tr("settings.providers.model_unnamed"))
        )
        ctx_tag = (
            tr("settings.providers.model_ctx_k", k=model_cfg.context_window // 1000)
            if model_cfg.context_window is not None
            else tr("settings.providers.model_ctx_inherit")
        )
        if model_cfg.reasoning_supported:
            effort_label = tr(_REASONING_EFFORT_CODE_KEYS[model_cfg.default_reasoning_effort])
            reasoning_tag = tr("settings.providers.model_reasoning_tag", effort=effort_label)
        else:
            reasoning_tag = tr("reasoning.no_reasoning")
        return f"{title}  ·  {ctx_tag}  ·  {reasoning_tag}"

    def add_provider_model(self, model_cfg: ProviderModelConfig | None = None) -> int:
        """Append a manual model entry to the currently selected provider and select it."""
        self._commit_current_model()
        pid = self._current_provider_id
        if pid is None or pid not in self._providers:
            return -1
        provider_cfg = self._providers[pid]
        if model_cfg is None:
            idx = len(provider_cfg.models) + 1
            model_cfg = ProviderModelConfig(
                id=f"model-{idx}",
                context_window=provider_cfg.context_window,
                reasoning_supported=provider_cfg.capabilities.reasoning,
                default_reasoning_effort=self._original_config.model_reasoning_effort,
            )
        else:
            model_cfg = model_cfg.model_copy(deep=True)
        provider_cfg.models.append(model_cfg)
        new_idx = len(provider_cfg.models) - 1
        self._populate_provider_models(provider_cfg, select_index=new_idx)
        self._refresh_default_model_combo_options()
        return new_idx

    def remove_selected_provider_model(self) -> bool:
        """Remove the currently selected model from the active provider."""
        pid = self._current_provider_id
        if pid is None or pid not in self._providers:
            return False
        provider_cfg = self._providers[pid]
        row = self.provider_models_list.currentRow()
        if not (0 <= row < len(provider_cfg.models)):
            return False
        provider_cfg.models.pop(row)
        self._current_model_index = -1
        next_idx = min(row, len(provider_cfg.models) - 1) if provider_cfg.models else -1
        self._populate_provider_models(provider_cfg, select_index=next_idx)
        self._refresh_default_model_combo_options()
        return True

    def select_provider_model(self, index: int) -> bool:
        """Select a configured model row by ``index`` in the active provider editor."""
        if 0 <= index < self.provider_models_list.count():
            self.provider_models_list.setCurrentRow(index)
            return True
        return False

    def _populate_provider_models(
        self,
        cfg: ModelProviderConfig,
        *,
        select_index: int = -1,
    ) -> None:
        self.provider_models_list.blockSignals(True)
        try:
            self.provider_models_list.clear()
            for model_cfg in cfg.models:
                self.provider_models_list.addItem(self._format_provider_model_label(model_cfg))
            target = select_index if 0 <= select_index < len(cfg.models) else (
                0 if cfg.models else -1
            )
            if target >= 0:
                self.provider_models_list.setCurrentRow(target)
        finally:
            self.provider_models_list.blockSignals(False)

        if 0 <= (
            chosen := (
                select_index
                if 0 <= select_index < len(cfg.models)
                else (0 if cfg.models else -1)
            )
        ) < len(cfg.models):
            self._load_model_into_form(chosen)
        else:
            self._clear_model_form()

    def _clear_model_form(self) -> None:
        self._loading_model_form = True
        self._current_model_index = -1
        try:
            self.model_id_edit.clear()
            self.model_display_name_edit.clear()
            self.model_context_window_spin.setValue(0)
            self.model_reasoning_supported_checkbox.setChecked(True)
            self.model_default_reasoning_combo.setCurrentIndex(1)
            for cb in self._model_effort_cbs.values():
                cb.setChecked(True)
            self._model_editor_widget.setEnabled(False)
            self.remove_provider_model_button.setEnabled(False)
        finally:
            self._loading_model_form = False

    def _sync_model_reasoning_controls_enabled(self) -> None:
        enabled = self.model_reasoning_supported_checkbox.isChecked()
        self.model_default_reasoning_combo.setEnabled(enabled)
        for cb in self._model_effort_cbs.values():
            cb.setEnabled(enabled)

    def _load_model_into_form(self, index: int) -> None:
        pid = self._current_provider_id
        cfg = self._providers.get(pid) if pid is not None else None
        if cfg is None or not (0 <= index < len(cfg.models)):
            self._clear_model_form()
            return
        model_cfg = cfg.models[index]
        self._loading_model_form = True
        self._current_model_index = index
        try:
            self._model_editor_widget.setEnabled(True)
            self.remove_provider_model_button.setEnabled(True)
            self.model_id_edit.setText(model_cfg.id)
            self.model_display_name_edit.setText(model_cfg.display_name)
            self.model_context_window_spin.setValue(model_cfg.context_window or 0)
            self.model_reasoning_supported_checkbox.setChecked(model_cfg.reasoning_supported)

            effort_idx = self.model_default_reasoning_combo.findData(
                model_cfg.default_reasoning_effort.value
            )
            if effort_idx >= 0:
                self.model_default_reasoning_combo.setCurrentIndex(effort_idx)

            allowed = set(model_cfg.supported_reasoning_efforts)
            for effort, cb in self._model_effort_cbs.items():
                cb.setChecked(effort in allowed)
            self._sync_model_reasoning_controls_enabled()
        finally:
            self._loading_model_form = False

    def _commit_current_model(self) -> None:
        if self._loading_model_form or self._current_provider_id is None:
            return
        cfg = self._providers.get(self._current_provider_id)
        idx = self._current_model_index
        if cfg is None or not (0 <= idx < len(cfg.models)):
            return

        raw_default = self.model_default_reasoning_combo.currentData()
        default_effort = (
            ReasoningEffort(raw_default)
            if isinstance(raw_default, str)
            else ReasoningEffort.MEDIUM
        )
        reasoning_supported = self.model_reasoning_supported_checkbox.isChecked()
        allowed_efforts = [
            effort
            for effort, cb in self._model_effort_cbs.items()
            if cb.isChecked()
        ]
        if reasoning_supported and not allowed_efforts:
            allowed_efforts = [default_effort]
        if reasoning_supported and default_effort not in allowed_efforts:
            default_effort = allowed_efforts[0]

        ctx_val = int(self.model_context_window_spin.value())
        updated_model = ProviderModelConfig(
            id=self.model_id_edit.text().strip(),
            display_name=self.model_display_name_edit.text().strip(),
            context_window=ctx_val if ctx_val >= 1_024 else None,
            reasoning_supported=reasoning_supported,
            default_reasoning_effort=default_effort,
            supported_reasoning_efforts=allowed_efforts,
        )
        cfg.models[idx] = updated_model
        item = self.provider_models_list.item(idx)
        if item is not None:
            item.setText(self._format_provider_model_label(updated_model))

    def _on_provider_model_row_changed(self, row: int) -> None:
        if self._loading_form:
            return
        self._commit_current_model()
        if row < 0:
            self._clear_model_form()
            return
        self._load_model_into_form(row)

    def _on_add_provider_model_clicked(self) -> None:
        self.add_provider_model()
        self.model_id_edit.setFocus()
        self.model_id_edit.selectAll()

    def _on_remove_provider_model_clicked(self) -> None:
        self.remove_selected_provider_model()

    def _on_model_reasoning_toggled(self, _checked: bool) -> None:
        if self._loading_model_form:
            return
        self._sync_model_reasoning_controls_enabled()
        self._commit_current_model()

    def _on_model_field_changed(self) -> None:
        if self._loading_model_form:
            return
        self._commit_current_model()
        self._refresh_default_model_combo_options()

    def _on_add_discovered_model_clicked(self) -> None:
        selected_model = self.discovered_models_combo.currentText().strip()
        pid = self._current_provider_id
        if not selected_model or pid is None or pid not in self._providers:
            return
        cfg = self._providers[pid]
        for idx, existing in enumerate(cfg.models):
            if existing.id == selected_model:
                self.select_provider_model(idx)
                return
        self.add_provider_model(
            ProviderModelConfig(
                id=selected_model,
                context_window=cfg.context_window,
                reasoning_supported=cfg.capabilities.reasoning,
                default_reasoning_effort=self._original_config.model_reasoning_effort,
            )
        )

    def _load_provider_into_form(self, provider_id: str) -> None:
        cfg = self._providers.get(provider_id)
        if cfg is None:
            self._current_provider_id = None
            self._set_editor_enabled(False)
            return

        self._loading_form = True
        try:
            self._current_provider_id = provider_id
            self._set_editor_enabled(True)

            self.provider_id_edit.setText(provider_id)
            self.provider_id_edit.setReadOnly(provider_id not in self._new_provider_ids)
            self.name_edit.setText(cfg.name)
            self.base_url_edit.setText(cfg.base_url)

            wire_idx = self.wire_api_combo.findData(cfg.wire_api.value)
            if wire_idx >= 0:
                self.wire_api_combo.setCurrentIndex(wire_idx)

            self.api_key_edit.setText(self._pending_keys.get(provider_id, ""))
            self.api_key_env_edit.setText(cfg.api_key_env)
            self.require_api_key_checkbox.setChecked(cfg.require_api_key)
            self.show_in_chat_checkbox.setChecked(cfg.show_in_chat)
            self.timeout_spin.setValue(cfg.timeout_seconds)
            self.stream_idle_timeout_spin.setValue(cfg.stream_idle_timeout_seconds)
            self.stream_max_retries_spin.setValue(cfg.stream_max_retries)
            self.provider_context_window_spin.setValue(cfg.context_window or 0)
            self.provider_max_sessions_spin.setValue(cfg.max_concurrent_sessions)
            self._refresh_subagent_slots_label(cfg.max_concurrent_sessions)

            caps = cfg.capabilities
            self.cap_streaming_tools.setChecked(caps.streaming_tools)
            self.cap_images.setChecked(caps.images)
            self.cap_structured_outputs.setChecked(caps.structured_outputs)
            self.cap_reasoning.setChecked(caps.reasoning)
            self.cap_usage.setChecked(caps.usage)
            self.cap_cache_usage.setChecked(caps.cache_usage)

            self._populate_provider_models(cfg)
            self._refresh_key_status_label(provider_id, cfg)

            models = self._discovered_models_by_provider.get(provider_id, [])
            self.discovered_models_combo.clear()
            for model_name in models:
                self.discovered_models_combo.addItem(model_name, model_name)
            self.add_discovered_model_button.setEnabled(bool(models))
            self.use_default_model_button.setEnabled(bool(models))
            if models:
                self._set_probe_status(
                    "settings.providers.probe_discovered_count",
                    count=len(models),
                )
            else:
                self._set_probe_status("settings.providers.probe_not_tested")
        finally:
            self._loading_form = False

    def _refresh_key_status_label(self, provider_id: str, cfg: ModelProviderConfig) -> None:
        if self._pending_keys.get(provider_id):
            self.key_status_label.setText(tr("settings.providers.key_status.pending"))
            return
        if provider_id in self._cleared_keys:
            self.key_status_label.setText(tr("settings.providers.key_status.cleared"))
            return

        available, source = has_api_key(cfg)
        if available and source == "keyring":
            self.key_status_label.setText(tr("settings.providers.key_status.keyring"))
        elif available and source == "env":
            env_name = cfg.api_key_env or "env"
            self.key_status_label.setText(
                tr("settings.providers.key_status.env", env_name=env_name)
            )
        else:
            self.key_status_label.setText(tr("settings.providers.key_status.not_set"))

    def _commit_current_provider(self) -> None:
        if self._loading_form or self._current_provider_id is None:
            return
        self._commit_current_model()
        pid = self._current_provider_id
        existing = self._providers.get(pid)
        if existing is None:
            return

        # Handle renaming of newly created provider IDs.
        if pid in self._new_provider_ids:
            requested_id = self.provider_id_edit.text().strip()
            if (
                requested_id
                and requested_id != pid
                and requested_id != "fake"
                and requested_id not in self._providers
            ):
                self._rename_provider(pid, requested_id)
                pid = requested_id
                existing = self._providers[pid]

        raw_wire = self.wire_api_combo.currentData()
        wire_api = WireApi(raw_wire) if isinstance(raw_wire, str) else existing.wire_api

        prov_ctx = int(self.provider_context_window_spin.value())
        updated_cfg = ModelProviderConfig(
            name=self.name_edit.text().strip() or pid,
            base_url=self.base_url_edit.text().strip(),
            wire_api=wire_api,
            api_key_env=self.api_key_env_edit.text().strip(),
            require_api_key=self.require_api_key_checkbox.isChecked(),
            show_in_chat=self.show_in_chat_checkbox.isChecked(),
            timeout_seconds=float(self.timeout_spin.value()),
            stream_idle_timeout_seconds=float(self.stream_idle_timeout_spin.value()),
            stream_max_retries=int(self.stream_max_retries_spin.value()),
            context_window=prov_ctx if prov_ctx >= 1_024 else None,
            max_concurrent_sessions=int(self.provider_max_sessions_spin.value()),
            default_headers=dict(existing.default_headers),
            models=[m.model_copy(deep=True) for m in existing.models],
            capabilities=ProviderCapabilities(
                streaming_tools=self.cap_streaming_tools.isChecked(),
                images=self.cap_images.isChecked(),
                structured_outputs=self.cap_structured_outputs.isChecked(),
                reasoning=self.cap_reasoning.isChecked(),
                usage=self.cap_usage.isChecked(),
                cache_usage=self.cap_cache_usage.isChecked(),
                cancellation=existing.capabilities.cancellation,
            ),
        )
        self._providers[pid] = updated_cfg

        raw_key = self.api_key_edit.text().strip()
        if raw_key:
            self._pending_keys[pid] = raw_key
            self._cleared_keys.discard(pid)
        else:
            self._pending_keys.pop(pid, None)

        self._update_provider_list_item_label(pid)

    def _rename_provider(self, old_id: str, new_id: str) -> None:
        reordered: dict[str, ModelProviderConfig] = {}
        for key, value in self._providers.items():
            reordered[new_id if key == old_id else key] = value
        self._providers = reordered

        if old_id in self._new_provider_ids:
            self._new_provider_ids.discard(old_id)
            self._new_provider_ids.add(new_id)
        if old_id in self._pending_keys:
            self._pending_keys[new_id] = self._pending_keys.pop(old_id)
        if old_id in self._cleared_keys:
            self._cleared_keys.discard(old_id)
            self._cleared_keys.add(new_id)
        if old_id in self._discovered_models_by_provider:
            self._discovered_models_by_provider[new_id] = (
                self._discovered_models_by_provider.pop(old_id)
            )

        was_default = self.default_provider_combo.currentData() == old_id
        self._current_provider_id = new_id

        for idx in range(self.provider_list.count()):
            item = self.provider_list.item(idx)
            if item is not None and item.data(Qt.ItemDataRole.UserRole) == old_id:
                item.setData(Qt.ItemDataRole.UserRole, new_id)
                break

        self._sync_default_provider_combo(select_provider=new_id if was_default else None)

    # ------------------------------------------------------------------
    # Slots
    # ------------------------------------------------------------------

    def _on_provider_list_changed(
        self,
        current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        self._commit_current_provider()
        if current is None:
            self._current_provider_id = None
            self._set_editor_enabled(False)
            return
        raw_id = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(raw_id, str):
            self._load_provider_into_form(raw_id)

    def _on_add_preset_clicked(self) -> None:
        raw_key = self.preset_combo.currentData()
        preset_key = str(raw_key) if isinstance(raw_key, str) else "custom"
        self.add_preset(preset_key)

    def _on_add_custom_clicked(self) -> None:
        self.add_custom_provider()

    def _on_delete_provider_clicked(self) -> None:
        self.delete_selected_provider()

    def _on_provider_id_edited(self) -> None:
        self._commit_current_provider()
        self._sync_default_provider_combo()

    def _refresh_subagent_slots_label(self, sessions: int) -> None:
        max_subagents = max(0, sessions - 1)
        if max_subagents == 0:
            self.provider_subagent_slots_label.setText(
                tr("settings.providers.subagent_slots_zero")
            )
        elif max_subagents == 1:
            self.provider_subagent_slots_label.setText(
                tr("settings.providers.subagent_slots_one")
            )
        else:
            self.provider_subagent_slots_label.setText(
                tr("settings.providers.subagent_slots_many", count=max_subagents)
            )

    def _on_provider_max_sessions_changed(self, value: int) -> None:
        self._refresh_subagent_slots_label(value)
        self._on_provider_field_changed()

    def _on_provider_field_changed(self) -> None:
        if self._loading_form:
            return
        self._commit_current_provider()
        self._sync_default_provider_combo()

    def _on_api_key_text_changed(self, text: str) -> None:
        if self._loading_form or self._current_provider_id is None:
            return
        pid = self._current_provider_id
        cleaned = text.strip()
        if cleaned:
            self._pending_keys[pid] = cleaned
            self._cleared_keys.discard(pid)
        else:
            self._pending_keys.pop(pid, None)
        cfg = self._providers.get(pid)
        if cfg is not None:
            self._refresh_key_status_label(pid, cfg)

    def _on_api_key_env_changed(self) -> None:
        if self._loading_form or self._current_provider_id is None:
            return
        self._commit_current_provider()
        pid = self._current_provider_id
        cfg = self._providers.get(pid)
        if cfg is not None:
            self._refresh_key_status_label(pid, cfg)

    def _on_show_key_toggled(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.api_key_edit.setEchoMode(mode)

    def _on_clear_key_clicked(self) -> None:
        pid = self._current_provider_id
        if pid is None:
            return
        self._loading_form = True
        try:
            self.api_key_edit.clear()
        finally:
            self._loading_form = False
        self._pending_keys.pop(pid, None)
        self._cleared_keys.add(pid)
        cfg = self._providers.get(pid)
        if cfg is not None:
            self._refresh_key_status_label(pid, cfg)

    def _on_test_connection_clicked(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(self.run_connection_test())
            return

        if self._probe_task is not None and not self._probe_task.done():
            self._probe_task.cancel()
        self._probe_task = loop.create_task(self.run_connection_test())

    def _on_use_default_model_clicked(self) -> None:
        selected_model = self.discovered_models_combo.currentText().strip()
        if not selected_model:
            return

        pid = self._current_provider_id
        if pid is not None:
            self._sync_default_provider_combo(select_provider=pid)

        if selected_model not in self._all_discovered_models:
            self._all_discovered_models.append(selected_model)
        self._refresh_default_model_combo_options(initial_model=selected_model)
        self._set_probe_status(
            "settings.providers.default_set_status",
            provider=pid or "",
            model=selected_model,
        )

    def _on_save_clicked(self) -> None:
        self._commit_current_provider()
        saved_language = self._selected_language()
        set_language(saved_language)
        self._initial_language = saved_language
        self.save_requested.emit()

    def _cancel_probe_task(self) -> None:
        if self._probe_task is not None and not self._probe_task.done():
            self._probe_task.cancel()
        self._probe_task = None

    def reject(self) -> None:
        self._cancel_probe_task()
        set_language(self._initial_language)
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        self._cancel_probe_task()
        if self.result() != int(QDialog.DialogCode.Accepted):
            set_language(self._initial_language)
        super().closeEvent(event)
