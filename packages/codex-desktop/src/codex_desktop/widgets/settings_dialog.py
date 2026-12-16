"""Native PySide6 API Provider & Settings dialog for codex-desktop."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from codex_core import (
    BUILTIN_SKILLS,
    ProviderProbeResult,
    SkillMetadata,
    delete_user_skill,
    discover_skills,
    has_api_key,
    load_skill_body,
    save_user_skill,
    test_provider_connection,
)
from codex_protocol import (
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
    ("chat_completions (OpenAI-compatible)", WireApi.CHAT_COMPLETIONS),
    ("responses (OpenAI Responses API)", WireApi.RESPONSES),
)

_APPROVAL_POLICY_OPTIONS: tuple[tuple[str, ApprovalPolicy], ...] = (
    ("on-request (Ask before mutating actions)", ApprovalPolicy.ON_REQUEST),
    ("never (Run without approval prompts)", ApprovalPolicy.NEVER),
)

_REASONING_EFFORT_OPTIONS: tuple[tuple[str, ReasoningEffort], ...] = (
    ("low", ReasoningEffort.LOW),
    ("medium", ReasoningEffort.MEDIUM),
    ("high", ReasoningEffort.HIGH),
    ("extra_high", ReasoningEffort.EXTRA_HIGH),
)

_WORKFLOW_STRATEGY_OPTIONS: tuple[tuple[str, WorkflowContextStrategy], ...] = (
    ("Continuous (Compaction)", WorkflowContextStrategy.CONTINUOUS),
    ("Fresh Context per Iteration (Ralph Loop)", WorkflowContextStrategy.RALPH_LOOP),
    ("Supervisor + Ralph Workers", WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR),
)

_SUPERVISOR_FIX_POLICY_OPTIONS: tuple[tuple[str, SupervisorFixPolicy], ...] = (
    ("Delegate to fresh Worker", SupervisorFixPolicy.DELEGATE_FRESH_WORKER),
    ("Supervisor fixes directly", SupervisorFixPolicy.SUPERVISOR_FIXES),
    ("Hybrid (Worker retries, then Supervisor fixes)", SupervisorFixPolicy.HYBRID),
)

_QUEUE_EFFORT_OPTIONS: tuple[tuple[str, ReasoningEffort | None], ...] = (
    ("Default", None),
    ("low", ReasoningEffort.LOW),
    ("medium", ReasoningEffort.MEDIUM),
    ("high", ReasoningEffort.HIGH),
    ("extra_high", ReasoningEffort.EXTRA_HIGH),
)


class _ModelQueueEditorWidget(QWidget):
    """Reusable ordered editor for a priority failover list of ``ModelQueueEntry`` items."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._entries: list[ModelQueueEntry] = []
        self._models_by_provider: dict[str, list[str]] = {}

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

        self.up_button = QPushButton("▲ Up", self)
        self.up_button.setObjectName("queueMoveUpButton")
        btn_col.addWidget(self.up_button)

        self.down_button = QPushButton("▼ Down", self)
        self.down_button.setObjectName("queueMoveDownButton")
        btn_col.addWidget(self.down_button)

        self.toggle_button = QPushButton("Toggle On/Off", self)
        self.toggle_button.setObjectName("queueToggleButton")
        btn_col.addWidget(self.toggle_button)

        self.remove_button = QPushButton("Remove", self)
        self.remove_button.setObjectName("queueRemoveButton")
        self.remove_button.setProperty("role", "danger")
        btn_col.addWidget(self.remove_button)

        btn_col.addStretch(1)
        list_row.addLayout(btn_col)
        root.addLayout(list_row)

        # Compact add row: provider / model / reasoning effort / cooldown / + Add
        add_row = QHBoxLayout()
        add_row.setSpacing(6)

        self.provider_combo = QComboBox(self)
        self.provider_combo.setObjectName("queueProviderCombo")
        self.provider_combo.setEditable(True)
        self.provider_combo.setMinimumWidth(115)
        provider_edit = self.provider_combo.lineEdit()
        if provider_edit is not None:
            provider_edit.setPlaceholderText("Provider ID")
        add_row.addWidget(self.provider_combo, stretch=2)

        self.model_combo = QComboBox(self)
        self.model_combo.setObjectName("queueModelCombo")
        self.model_combo.setEditable(True)
        self.model_combo.setMinimumWidth(150)
        model_edit = self.model_combo.lineEdit()
        if model_edit is not None:
            model_edit.setPlaceholderText("Model ID")
        add_row.addWidget(self.model_combo, stretch=3)

        self.effort_combo = QComboBox(self)
        self.effort_combo.setObjectName("queueEffortCombo")
        for label, effort in _QUEUE_EFFORT_OPTIONS:
            self.effort_combo.addItem(label, effort.value if effort is not None else None)
        self.effort_combo.setToolTip("Optional reasoning effort override for this target")
        add_row.addWidget(self.effort_combo, stretch=1)

        self.cooldown_spin = QSpinBox(self)
        self.cooldown_spin.setObjectName("queueCooldownSpin")
        self.cooldown_spin.setRange(5, 86_400)
        self.cooldown_spin.setSingleStep(30)
        self.cooldown_spin.setValue(300)
        self.cooldown_spin.setSuffix(" s")
        self.cooldown_spin.setToolTip(
            "Cooldown seconds after rate-limit / quota exhaustion before retrying this target"
        )
        add_row.addWidget(self.cooldown_spin)

        self.add_button = QPushButton("+ Add", self)
        self.add_button.setObjectName("queueAddButton")
        add_row.addWidget(self.add_button)

        root.addLayout(add_row)

        self.provider_combo.currentTextChanged.connect(self._on_provider_text_changed)
        self.add_button.clicked.connect(self._on_add_clicked)
        self.up_button.clicked.connect(self._on_move_up_clicked)
        self.down_button.clicked.connect(self._on_move_down_clicked)
        self.toggle_button.clicked.connect(self._on_toggle_clicked)
        self.remove_button.clicked.connect(self._on_remove_clicked)
        self.list_widget.currentRowChanged.connect(self._update_button_states)

        self._update_button_states(-1)

    @staticmethod
    def _format_entry(index: int, entry: ModelQueueEntry) -> str:
        status = "ON" if entry.enabled else "OFF"
        effort_label = (
            entry.reasoning_effort.value if entry.reasoning_effort is not None else "default"
        )
        return (
            f"[{status}] #{index + 1} {entry.provider} / {entry.model} "
            f"[{effort_label}] (cooldown {entry.cooldown_seconds}s)"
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
        *,
        discovered_models_by_provider: Mapping[str, list[str]] | None = None,
    ) -> None:
        """Refresh provider and per-provider model dropdowns from ``config``."""
        providers = config.model_providers if isinstance(config, CodexConfig) else config
        models_map: dict[str, list[str]] = {}
        for pid, pcfg in providers.items():
            seen: list[str] = []
            for saved in pcfg.models:
                mid = saved.id.strip()
                if mid and mid not in seen:
                    seen.append(mid)
            if discovered_models_by_provider:
                for disc in discovered_models_by_provider.get(pid, []):
                    mid = disc.strip()
                    if mid and mid not in seen:
                        seen.append(mid)
            models_map[pid] = seen
        self._models_by_provider = models_map

        prev_provider = self.provider_combo.currentText().strip()
        self.provider_combo.blockSignals(True)
        try:
            self.provider_combo.clear()
            for pid in providers:
                self.provider_combo.addItem(pid, pid)
            if prev_provider:
                existing_idx = self.provider_combo.findData(prev_provider)
                if existing_idx >= 0:
                    self.provider_combo.setCurrentIndex(existing_idx)
                else:
                    self.provider_combo.setCurrentText(prev_provider)
            elif self.provider_combo.count() > 0:
                self.provider_combo.setCurrentIndex(0)
        finally:
            self.provider_combo.blockSignals(False)

        self._populate_models_for_provider(
            self.provider_combo.currentText().strip(),
            preserve_current=True,
        )

    def add_entry(self, entry: ModelQueueEntry | None = None) -> bool:
        """Append ``entry`` (or build one from the add-row controls) to the queue."""
        if entry is None:
            provider = self.provider_combo.currentText().strip()
            model = self.model_combo.currentText().strip()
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

    def _populate_models_for_provider(
        self,
        provider_id: str,
        *,
        preserve_current: bool,
    ) -> None:
        prev_model = self.model_combo.currentText().strip() if preserve_current else ""
        models = self._models_by_provider.get(provider_id, [])
        self.model_combo.blockSignals(True)
        try:
            self.model_combo.clear()
            for mid in models:
                self.model_combo.addItem(mid, mid)
            if preserve_current and prev_model:
                self.model_combo.setCurrentText(prev_model)
            elif models:
                self.model_combo.setCurrentIndex(0)
            else:
                self.model_combo.setCurrentText("")
        finally:
            self.model_combo.blockSignals(False)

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

    def _on_provider_text_changed(self, text: str) -> None:
        self._populate_models_for_provider(text.strip(), preserve_current=False)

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
        self.setWindowTitle("Settings — API Providers, Skills & Defaults")
        self.resize(880, 640)
        self.setMinimumSize(740, 520)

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
        self.tabs.addTab(self._providers_tab, "API Providers")
        self.tabs.addTab(self._general_tab, "General Defaults")
        self.tabs.addTab(self._skills_tab, "Skills")
        self.tabs.addTab(self._workflow_tab, "Workflow & Failover")

        self.button_box = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel,
            self,
        )
        save_btn = self.button_box.button(QDialogButtonBox.StandardButton.Save)
        if save_btn is not None:
            save_btn.setProperty("role", "primary")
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

        list_header = QLabel("Configured Providers", left_pane)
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

        self.add_preset_button = QPushButton("+ Add Preset", left_pane)
        self.add_preset_button.setObjectName("addPresetButton")
        preset_row.addWidget(self.add_preset_button)
        left_layout.addLayout(preset_row)

        action_row = QHBoxLayout()
        action_row.setSpacing(6)
        self.add_custom_button = QPushButton("+ Add Custom", left_pane)
        self.add_custom_button.setObjectName("addCustomButton")
        action_row.addWidget(self.add_custom_button, stretch=1)

        self.delete_provider_button = QPushButton("Delete", left_pane)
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
        self.provider_id_edit.setPlaceholderText("e.g. openrouter, llama-cpp, my-server")
        form.addRow("Provider ID:", self.provider_id_edit)

        self.name_edit = QLineEdit(self._editor_container)
        self.name_edit.setObjectName("providerNameEdit")
        self.name_edit.setPlaceholderText("Display name")
        form.addRow("Display Name:", self.name_edit)

        self.base_url_edit = QLineEdit(self._editor_container)
        self.base_url_edit.setObjectName("providerBaseUrlEdit")
        self.base_url_edit.setPlaceholderText("http://127.0.0.1:11434/v1")
        form.addRow("Base URL:", self.base_url_edit)

        self.wire_api_combo = QComboBox(self._editor_container)
        self.wire_api_combo.setObjectName("providerWireApiCombo")
        for label, api in _WIRE_API_OPTIONS:
            self.wire_api_combo.addItem(label, api.value)
        form.addRow("Wire API:", self.wire_api_combo)

        # API Key input + Show toggle
        key_input_row = QHBoxLayout()
        key_input_row.setSpacing(6)
        self.api_key_edit = QLineEdit(self._editor_container)
        self.api_key_edit.setObjectName("providerApiKeyEdit")
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText("Stored securely in OS keyring (never config.toml)")
        key_input_row.addWidget(self.api_key_edit, stretch=1)

        self.show_key_checkbox = QCheckBox("Show", self._editor_container)
        self.show_key_checkbox.setObjectName("showApiKeyCheckbox")
        key_input_row.addWidget(self.show_key_checkbox)
        form.addRow("API Key:", key_input_row)

        # Key status + Clear Saved Key
        key_status_row = QHBoxLayout()
        key_status_row.setSpacing(8)
        self.key_status_label = QLabel("Key status: not set", self._editor_container)
        self.key_status_label.setObjectName("keyStatusLabel")
        self.key_status_label.setProperty("muted", True)
        key_status_row.addWidget(self.key_status_label, stretch=1)

        self.clear_key_button = QPushButton("Clear Saved Key", self._editor_container)
        self.clear_key_button.setObjectName("clearKeyButton")
        key_status_row.addWidget(self.clear_key_button)
        form.addRow("", key_status_row)

        self.api_key_env_edit = QLineEdit(self._editor_container)
        self.api_key_env_edit.setObjectName("providerApiKeyEnvEdit")
        self.api_key_env_edit.setPlaceholderText("OPENAI_API_KEY")
        form.addRow("API Key Env Var:", self.api_key_env_edit)

        self.require_api_key_checkbox = QCheckBox(
            "Require API key before sending requests",
            self._editor_container,
        )
        self.require_api_key_checkbox.setObjectName("requireApiKeyCheckbox")
        form.addRow("", self.require_api_key_checkbox)

        self.timeout_spin = QDoubleSpinBox(self._editor_container)
        self.timeout_spin.setObjectName("providerTimeoutSpin")
        self.timeout_spin.setRange(1.0, 3600.0)
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setSingleStep(5.0)
        self.timeout_spin.setSuffix(" s")
        form.addRow("Timeout:", self.timeout_spin)

        self.stream_idle_timeout_spin = QDoubleSpinBox(self._editor_container)
        self.stream_idle_timeout_spin.setObjectName("providerStreamIdleTimeoutSpin")
        self.stream_idle_timeout_spin.setRange(5.0, 3600.0)
        self.stream_idle_timeout_spin.setDecimals(1)
        self.stream_idle_timeout_spin.setSingleStep(10.0)
        self.stream_idle_timeout_spin.setSuffix(" s")
        self.stream_idle_timeout_spin.setToolTip(
            "Per-chunk SSE hang watchdog timeout (Codex stream_idle_timeout): "
            "if no tokens/events arrive for this duration, the stalled stream is aborted "
            "and automatically retried."
        )
        form.addRow("Stream Idle Timeout:", self.stream_idle_timeout_spin)

        self.stream_max_retries_spin = QSpinBox(self._editor_container)
        self.stream_max_retries_spin.setObjectName("providerStreamMaxRetriesSpin")
        self.stream_max_retries_spin.setRange(0, 10)
        self.stream_max_retries_spin.setSingleStep(1)
        self.stream_max_retries_spin.setSuffix(" retries")
        self.stream_max_retries_spin.setToolTip(
            "Maximum automatic reconnect attempts with exponential backoff when a model "
            "stream stalls or disconnects (0 disables retries)."
        )
        form.addRow("Stream Max Retries:", self.stream_max_retries_spin)

        self.provider_context_window_spin = QSpinBox(self._editor_container)
        self.provider_context_window_spin.setObjectName("providerContextWindowSpin")
        self.provider_context_window_spin.setRange(0, 2_000_000)
        self.provider_context_window_spin.setSingleStep(8_192)
        self.provider_context_window_spin.setSuffix(" tokens")
        self.provider_context_window_spin.setSpecialValueText("Default (General Defaults)")
        self.provider_context_window_spin.setToolTip(
            "Override the context window for this provider (0 = use General Defaults)"
        )
        form.addRow("Context Window:", self.provider_context_window_spin)

        sessions_row = QHBoxLayout()
        sessions_row.setSpacing(8)
        self.provider_max_sessions_spin = QSpinBox(self._editor_container)
        self.provider_max_sessions_spin.setObjectName("providerMaxSessionsSpin")
        self.provider_max_sessions_spin.setRange(1, 64)
        self.provider_max_sessions_spin.setSingleStep(1)
        self.provider_max_sessions_spin.setSuffix(" sessions")
        self.provider_max_sessions_spin.setToolTip(
            "Total concurrent LLM sessions allowed by this provider (1 main session + "
            "up to N-1 concurrent subagents)."
        )
        sessions_row.addWidget(self.provider_max_sessions_spin)

        self.provider_subagent_slots_label = QLabel("", self._editor_container)
        self.provider_subagent_slots_label.setObjectName("providerSubagentSlotsLabel")
        self.provider_subagent_slots_label.setProperty("muted", True)
        sessions_row.addWidget(self.provider_subagent_slots_label, stretch=1)
        form.addRow("Max Concurrent Sessions:", sessions_row)

        editor_layout.addLayout(form)

        # Capabilities group
        caps_group = QGroupBox("Capabilities", self._editor_container)
        caps_grid = QGridLayout(caps_group)
        caps_grid.setSpacing(6)

        self.cap_streaming_tools = QCheckBox("streaming_tools", caps_group)
        self.cap_images = QCheckBox("images", caps_group)
        self.cap_structured_outputs = QCheckBox("structured_outputs", caps_group)
        self.cap_reasoning = QCheckBox("reasoning", caps_group)
        self.cap_usage = QCheckBox("usage", caps_group)
        self.cap_cache_usage = QCheckBox("cache_usage", caps_group)

        caps_grid.addWidget(self.cap_streaming_tools, 0, 0)
        caps_grid.addWidget(self.cap_images, 0, 1)
        caps_grid.addWidget(self.cap_structured_outputs, 1, 0)
        caps_grid.addWidget(self.cap_reasoning, 1, 1)
        caps_grid.addWidget(self.cap_usage, 2, 0)
        caps_grid.addWidget(self.cap_cache_usage, 2, 1)
        editor_layout.addWidget(caps_group)

        # Configured Models group (per-model context window & reasoning modes)
        models_group = QGroupBox(
            "Configured Models (Per-Model Context & Reasoning)",
            self._editor_container,
        )
        models_group_layout = QVBoxLayout(models_group)
        models_group_layout.setSpacing(8)

        models_list_row = QHBoxLayout()
        models_list_row.setSpacing(8)
        self.provider_models_list = QListWidget(models_group)
        self.provider_models_list.setObjectName("providerModelsList")
        self.provider_models_list.setMaximumHeight(110)
        models_list_row.addWidget(self.provider_models_list, stretch=1)

        models_btn_col = QVBoxLayout()
        models_btn_col.setSpacing(6)
        self.add_provider_model_button = QPushButton("+ Add Model", models_group)
        self.add_provider_model_button.setObjectName("addProviderModelButton")
        models_btn_col.addWidget(self.add_provider_model_button)

        self.remove_provider_model_button = QPushButton("Remove", models_group)
        self.remove_provider_model_button.setObjectName("removeProviderModelButton")
        self.remove_provider_model_button.setProperty("role", "danger")
        self.remove_provider_model_button.setEnabled(False)
        models_btn_col.addWidget(self.remove_provider_model_button)
        models_btn_col.addStretch(1)
        models_list_row.addLayout(models_btn_col)
        models_group_layout.addLayout(models_list_row)

        self._model_editor_widget = QWidget(models_group)
        model_form = QFormLayout(self._model_editor_widget)
        model_form.setContentsMargins(0, 2, 0, 0)
        model_form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        model_form.setSpacing(6)

        self.model_id_edit = QLineEdit(self._model_editor_widget)
        self.model_id_edit.setObjectName("providerModelIdEdit")
        self.model_id_edit.setPlaceholderText("e.g. MiniMax-M3.1-Flash, gpt-5.3-codex")
        model_form.addRow("Model ID:", self.model_id_edit)

        self.model_display_name_edit = QLineEdit(self._model_editor_widget)
        self.model_display_name_edit.setObjectName("providerModelDisplayNameEdit")
        self.model_display_name_edit.setPlaceholderText("Optional friendly display name")
        model_form.addRow("Display Name:", self.model_display_name_edit)

        self.model_context_window_spin = QSpinBox(self._model_editor_widget)
        self.model_context_window_spin.setObjectName("providerModelContextWindowSpin")
        self.model_context_window_spin.setRange(0, 2_000_000)
        self.model_context_window_spin.setSingleStep(8_192)
        self.model_context_window_spin.setSuffix(" tokens")
        self.model_context_window_spin.setSpecialValueText("Inherit provider/default")
        self.model_context_window_spin.setToolTip(
            "Override the context window for this model (0 = inherit provider/default)"
        )
        model_form.addRow("Model Context Window:", self.model_context_window_spin)

        reasoning_row = QHBoxLayout()
        reasoning_row.setSpacing(10)
        self.model_reasoning_supported_checkbox = QCheckBox(
            "Supports reasoning",
            self._model_editor_widget,
        )
        self.model_reasoning_supported_checkbox.setObjectName("providerModelReasoningCheckbox")
        reasoning_row.addWidget(self.model_reasoning_supported_checkbox)

        reasoning_row.addWidget(QLabel("Default:", self._model_editor_widget))
        self.model_default_reasoning_combo = QComboBox(self._model_editor_widget)
        self.model_default_reasoning_combo.setObjectName("providerModelDefaultReasoningCombo")
        for label, effort in _REASONING_EFFORT_OPTIONS:
            self.model_default_reasoning_combo.addItem(label, effort.value)
        reasoning_row.addWidget(self.model_default_reasoning_combo, stretch=1)
        model_form.addRow("Reasoning:", reasoning_row)

        efforts_row = QHBoxLayout()
        efforts_row.setSpacing(10)
        self.model_effort_low_cb = QCheckBox("Low", self._model_editor_widget)
        self.model_effort_medium_cb = QCheckBox("Medium", self._model_editor_widget)
        self.model_effort_high_cb = QCheckBox("High", self._model_editor_widget)
        self.model_effort_extra_high_cb = QCheckBox("Extra High", self._model_editor_widget)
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
        model_form.addRow("Allowed Modes:", efforts_row)

        self._model_editor_widget.setEnabled(False)
        models_group_layout.addWidget(self._model_editor_widget)
        editor_layout.addWidget(models_group)

        # Connection test & model discovery group
        probe_group = QGroupBox("Connection Test & Model Discovery", self._editor_container)
        probe_layout = QVBoxLayout(probe_group)
        probe_layout.setSpacing(8)

        probe_btn_row = QHBoxLayout()
        probe_btn_row.setSpacing(8)
        self.test_connection_button = QPushButton("Test Connection & Fetch Models", probe_group)
        self.test_connection_button.setObjectName("testConnectionButton")
        probe_btn_row.addWidget(self.test_connection_button)

        self.probe_status_label = QLabel("Not tested yet", probe_group)
        self.probe_status_label.setObjectName("probeStatusLabel")
        self.probe_status_label.setWordWrap(True)
        self.probe_status_label.setProperty("muted", True)
        probe_btn_row.addWidget(self.probe_status_label, stretch=1)
        probe_layout.addLayout(probe_btn_row)

        models_row = QHBoxLayout()
        models_row.setSpacing(8)
        self.discovered_models_combo = QComboBox(probe_group)
        self.discovered_models_combo.setObjectName("discoveredModelsCombo")
        self.discovered_models_combo.setPlaceholderText("No models fetched yet")
        models_row.addWidget(self.discovered_models_combo, stretch=1)

        self.add_discovered_model_button = QPushButton("+ Add to Provider", probe_group)
        self.add_discovered_model_button.setObjectName("addDiscoveredModelButton")
        self.add_discovered_model_button.setEnabled(False)
        models_row.addWidget(self.add_discovered_model_button)

        self.use_default_model_button = QPushButton("Use as Default Model", probe_group)
        self.use_default_model_button.setObjectName("useDefaultModelButton")
        self.use_default_model_button.setEnabled(False)
        models_row.addWidget(self.use_default_model_button)
        probe_layout.addLayout(models_row)

        editor_layout.addWidget(probe_group)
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
        tab = QWidget(self.tabs)
        outer = QVBoxLayout(tab)
        outer.setContentsMargins(16, 16, 16, 16)
        outer.setSpacing(12)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setSpacing(10)

        self.default_provider_combo = QComboBox(tab)
        self.default_provider_combo.setObjectName("defaultProviderCombo")
        form.addRow("Default Provider:", self.default_provider_combo)

        self.default_model_combo = QComboBox(tab)
        self.default_model_combo.setObjectName("defaultModelCombo")
        self.default_model_combo.setEditable(True)
        form.addRow("Default Model:", self.default_model_combo)

        self.approval_policy_combo = QComboBox(tab)
        self.approval_policy_combo.setObjectName("approvalPolicyCombo")
        for label, policy in _APPROVAL_POLICY_OPTIONS:
            self.approval_policy_combo.addItem(label, policy.value)
        form.addRow("Default Approval Policy:", self.approval_policy_combo)

        self.reasoning_effort_combo = QComboBox(tab)
        self.reasoning_effort_combo.setObjectName("reasoningEffortCombo")
        for label, effort in _REASONING_EFFORT_OPTIONS:
            self.reasoning_effort_combo.addItem(label, effort.value)
        form.addRow("Default Reasoning Effort:", self.reasoning_effort_combo)

        ctx_row = QHBoxLayout()
        ctx_row.setSpacing(6)
        self.context_window_spin = QSpinBox(tab)
        self.context_window_spin.setObjectName("contextWindowSpin")
        self.context_window_spin.setRange(1_024, 2_000_000)
        self.context_window_spin.setSingleStep(8_192)
        self.context_window_spin.setSuffix(" tokens")
        ctx_row.addWidget(self.context_window_spin, stretch=1)

        for preset_label, preset_tokens in (
            ("32k", 32_768),
            ("64k", 65_536),
            ("128k", 128_000),
            ("200k", 200_000),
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
        form.addRow("Context Window:", ctx_row)

        self.compact_threshold_spin = QSpinBox(tab)
        self.compact_threshold_spin.setObjectName("compactThresholdSpin")
        self.compact_threshold_spin.setRange(30, 95)
        self.compact_threshold_spin.setSingleStep(5)
        self.compact_threshold_spin.setSuffix(" %")
        self.compact_threshold_spin.setToolTip(
            "Automatically compact conversation history when token usage reaches this percentage"
        )
        form.addRow("Auto-compact at:", self.compact_threshold_spin)

        limit_row = QHBoxLayout()
        limit_row.setSpacing(10)
        self.max_turn_iterations_spin = QSpinBox(tab)
        self.max_turn_iterations_spin.setObjectName("maxTurnIterationsSpin")
        self.max_turn_iterations_spin.setRange(1, 10_000)
        self.max_turn_iterations_spin.setSingleStep(10)
        self.max_turn_iterations_spin.setSuffix(" steps")
        limit_row.addWidget(self.max_turn_iterations_spin, stretch=1)

        self.unlimited_iterations_checkbox = QCheckBox("Unlimited (без лимита)", tab)
        self.unlimited_iterations_checkbox.setObjectName("unlimitedIterationsCheckbox")
        self.unlimited_iterations_checkbox.setToolTip(
            "Allow the agent to run as many tool-call steps as needed until finished or stopped"
        )
        limit_row.addWidget(self.unlimited_iterations_checkbox)
        form.addRow("Turn Step Limit:", limit_row)

        self.debug_logging_checkbox = QCheckBox(
            "Enable debug log file (~/.codex-py/desktop.log)", tab
        )
        self.debug_logging_checkbox.setObjectName("debugLoggingCheckbox")
        self.debug_logging_checkbox.setToolTip(
            "Write application diagnostics and uncaught exceptions to desktop.log (off by default)"
        )
        form.addRow("Diagnostics:", self.debug_logging_checkbox)

        outer.addLayout(form)
        outer.addStretch(1)
        return tab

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

        list_header = QLabel("Skills (check to enable)", left_pane)
        list_header.setProperty("secondary", True)
        left_layout.addWidget(list_header)

        self.skills_list = QListWidget(left_pane)
        self.skills_list.setObjectName("skillsList")
        self.skills_list.setMinimumWidth(220)
        left_layout.addWidget(self.skills_list, stretch=1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        self.add_skill_button = QPushButton("+ New Skill", left_pane)
        self.add_skill_button.setObjectName("addSkillButton")
        btn_row.addWidget(self.add_skill_button, stretch=1)

        self.delete_skill_button = QPushButton("Delete", left_pane)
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
        self.skill_name_edit.setPlaceholderText("e.g. my-deploy-skill (lowercase kebab-case)")
        form.addRow("Skill Name:", self.skill_name_edit)

        self.skill_scope_label = QLabel("", right_pane)
        self.skill_scope_label.setObjectName("skillScopeLabel")
        self.skill_scope_label.setProperty("muted", True)
        form.addRow("Source:", self.skill_scope_label)

        self.skill_description_edit = QLineEdit(right_pane)
        self.skill_description_edit.setObjectName("skillDescriptionEdit")
        self.skill_description_edit.setPlaceholderText(
            "Short summary shown to the agent in the skills index"
        )
        form.addRow("Description:", self.skill_description_edit)

        self.skill_always_apply_checkbox = QCheckBox(
            "Always active when enabled (inject automatically without /skill)",
            right_pane,
        )
        self.skill_always_apply_checkbox.setObjectName("skillAlwaysApplyCheckbox")
        form.addRow("", self.skill_always_apply_checkbox)
        right_layout.addLayout(form)

        body_label = QLabel("Instructions (SKILL.md body):", right_pane)
        body_label.setProperty("secondary", True)
        right_layout.addWidget(body_label)

        self.skill_body_edit = QPlainTextEdit(right_pane)
        self.skill_body_edit.setObjectName("skillBodyEdit")
        self.skill_body_edit.setPlaceholderText(
            "Markdown instructions executed by the agent when this skill is active."
        )
        right_layout.addWidget(self.skill_body_edit, stretch=1)

        save_row = QHBoxLayout()
        save_row.setSpacing(8)
        self.save_skill_button = QPushButton("Save Skill", right_pane)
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
        defaults_group = QGroupBox("Long-Horizon Workflow Defaults", content)
        defaults_layout = QVBoxLayout(defaults_group)
        defaults_layout.setSpacing(8)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setSpacing(8)

        self._wf_strategy_combo = QComboBox(defaults_group)
        self._wf_strategy_combo.setObjectName("workflowStrategyCombo")
        for label, strategy in _WORKFLOW_STRATEGY_OPTIONS:
            self._wf_strategy_combo.addItem(label, strategy.value)
        form.addRow("Context Strategy:", self._wf_strategy_combo)

        self._wf_fix_policy_combo = QComboBox(defaults_group)
        self._wf_fix_policy_combo.setObjectName("workflowFixPolicyCombo")
        for label, policy in _SUPERVISOR_FIX_POLICY_OPTIONS:
            self._wf_fix_policy_combo.addItem(label, policy.value)
        form.addRow("Supervisor Remediation Policy:", self._wf_fix_policy_combo)

        self._wf_require_approval_cb = QCheckBox(
            "Require human Plan & Spec approval before coding",
            defaults_group,
        )
        self._wf_require_approval_cb.setObjectName("workflowRequireApprovalCb")
        form.addRow("", self._wf_require_approval_cb)

        self._wf_use_worktree_cb = QCheckBox(
            "Run workflow in isolated Git worktree",
            defaults_group,
        )
        self._wf_use_worktree_cb.setObjectName("workflowUseWorktreeCb")
        form.addRow("", self._wf_use_worktree_cb)

        self._wf_parallel_worktrees_cb = QCheckBox(
            "Isolate Ralph Workers in per-worker worktrees",
            defaults_group,
        )
        self._wf_parallel_worktrees_cb.setObjectName("workflowParallelWorktreesCb")
        form.addRow("", self._wf_parallel_worktrees_cb)

        self._wf_auto_checkpoint_cb = QCheckBox(
            "Auto-checkpoint before each iteration (Best-of-N rollback)",
            defaults_group,
        )
        self._wf_auto_checkpoint_cb.setObjectName("workflowAutoCheckpointCb")
        form.addRow("", self._wf_auto_checkpoint_cb)

        self._wf_visual_qa_cb = QCheckBox(
            "Enable Visual / E2E QA checks",
            defaults_group,
        )
        self._wf_visual_qa_cb.setObjectName("workflowVisualQaCb")
        form.addRow("", self._wf_visual_qa_cb)

        self._wf_max_iterations_spin = QSpinBox(defaults_group)
        self._wf_max_iterations_spin.setObjectName("workflowMaxIterationsSpin")
        self._wf_max_iterations_spin.setRange(1, 200)
        self._wf_max_iterations_spin.setSingleStep(1)
        form.addRow("Max Iterations:", self._wf_max_iterations_spin)

        self._wf_max_retries_spin = QSpinBox(defaults_group)
        self._wf_max_retries_spin.setObjectName("workflowMaxRetriesSpin")
        self._wf_max_retries_spin.setRange(1, 20)
        self._wf_max_retries_spin.setSingleStep(1)
        form.addRow("Max Worker Retries / Milestone:", self._wf_max_retries_spin)

        self._wf_stall_limit_spin = QSpinBox(defaults_group)
        self._wf_stall_limit_spin.setObjectName("workflowStallLimitSpin")
        self._wf_stall_limit_spin.setRange(1, 20)
        self._wf_stall_limit_spin.setSingleStep(1)
        form.addRow("Stall Limit (stop if no progress):", self._wf_stall_limit_spin)

        self._wf_verify_commands_edit = QPlainTextEdit(defaults_group)
        self._wf_verify_commands_edit.setObjectName("workflowVerifyCommandsEdit")
        self._wf_verify_commands_edit.setMaximumHeight(72)
        self._wf_verify_commands_edit.setPlaceholderText("One command per line (e.g. pytest -q)")
        form.addRow(
            "Default Verification Commands (one per line):",
            self._wf_verify_commands_edit,
        )

        defaults_layout.addLayout(form)
        content_layout.addWidget(defaults_group)

        # Section 2: Priority Failover Queues
        queues_group = QGroupBox(
            "Priority Failover Queues (Quota / Subscription / Rate-Limit Protection)",
            content,
        )
        queues_layout = QVBoxLayout(queues_group)
        queues_layout.setSpacing(8)

        queues_hint = QLabel(
            "Targets are attempted in priority order (#1 first). Rate-limited or quota-exhausted "
            "targets enter cooldown and automatically fail over to the next enabled target.",
            queues_group,
        )
        queues_hint.setWordWrap(True)
        queues_hint.setProperty("muted", True)
        queues_layout.addWidget(queues_hint)

        self._queue_tabs = QTabWidget(queues_group)
        self._queue_tabs.setObjectName("workflowQueueTabs")

        self._general_failover_editor = _ModelQueueEditorWidget(self._queue_tabs)
        self._lead_queue_editor = _ModelQueueEditorWidget(self._queue_tabs)
        self._worker_queue_editor = _ModelQueueEditorWidget(self._queue_tabs)
        self._evaluator_queue_editor = _ModelQueueEditorWidget(self._queue_tabs)

        self._queue_tabs.addTab(self._general_failover_editor, "General Failover")
        self._queue_tabs.addTab(
            self._lead_queue_editor,
            "Lead / Strong (Planner & Supervisor)",
        )
        self._queue_tabs.addTab(self._worker_queue_editor, "Worker (Ralph)")
        self._queue_tabs.addTab(self._evaluator_queue_editor, "Evaluator (QA)")
        queues_layout.addWidget(self._queue_tabs)

        content_layout.addWidget(queues_group)
        content_layout.addStretch(1)

        scroll.setWidget(content)
        tab_layout.addWidget(scroll)
        return tab

    def _wire_signals(self) -> None:
        self.tabs.currentChanged.connect(self._on_tab_changed)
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
        """Delete the currently selected custom provider (no-op for built-ins)."""
        pid = self._current_provider_id
        if pid is None or pid in BUILTIN_PROVIDER_IDS or pid not in self._providers:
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
        return True

    def discovered_models(self) -> list[str]:
        """Return all models discovered across connection tests during this dialog session."""
        return list(self._all_discovered_models)

    async def run_connection_test(self) -> ProviderProbeResult:
        """Run the configured async probe against the currently selected provider."""
        self._commit_current_provider()
        pid = self._current_provider_id
        if pid is None or pid not in self._providers:
            result = ProviderProbeResult(ok=False, error="No provider selected")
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
        self.probe_status_label.setText(f"Testing {provider_cfg.base_url} ...")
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
                self.probe_status_label.setText(
                    f"Connected — {len(models)} model(s) found ({result.latency_ms:.0f} ms)"
                )
            else:
                self.probe_status_label.setText(
                    f"Connected — no models reported ({result.latency_ms:.0f} ms)"
                )
        else:
            detail = result.error or "Unable to reach endpoint"
            self.probe_status_label.setText(f"Connection failed: {detail}")

    def result_config(self) -> CodexConfig:
        """Return the resulting ``CodexConfig`` reflecting all edits in the dialog."""
        self._commit_current_provider()
        updated = self._original_config.model_copy(deep=True)
        updated.model_providers = {
            pid: cfg.model_copy(deep=True) for pid, cfg in self._providers.items()
        }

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
            and self._current_provider_id not in BUILTIN_PROVIDER_IDS
        )

    def _populate_provider_list(self, *, select_id: str | None = None) -> None:
        self.provider_list.blockSignals(True)
        try:
            self.provider_list.clear()
            selected_row = -1
            for row_idx, (pid, cfg) in enumerate(self._providers.items()):
                label = f"{pid} — {cfg.name}" if cfg.name else pid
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
        label = f"{pid} — {cfg.name}" if cfg.name else pid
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

    def _on_unlimited_iterations_toggled(self, checked: bool) -> None:
        self.max_turn_iterations_spin.setEnabled(not checked)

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
            editor.refresh_providers(
                snapshot,
                discovered_models_by_provider=self._discovered_models_by_provider,
            )

    def _on_tab_changed(self, index: int) -> None:
        if self.tabs.widget(index) is self._workflow_tab:
            self._commit_current_provider()
            self._refresh_queue_editor_providers()

    # ------------------------------------------------------------------
    # Skills Management
    # ------------------------------------------------------------------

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
                scope_tag = (
                    "user override"
                    if skill.scope == "user" and skill.name in BUILTIN_SKILLS
                    else skill.scope
                )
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
                self.skill_body_edit.setPlainText(f"(failed to read skill body: {exc})")

            if skill.scope == "builtin":
                self.skill_scope_label.setText("Built-in (bundled with codex-py)")
                self.save_skill_button.setText("Customize as User Skill")
                self.save_skill_button.setEnabled(True)
                self.delete_skill_button.setEnabled(False)
                self.delete_skill_button.setText("Delete")
            elif skill.scope == "user":
                self.skill_scope_label.setText(f"User ({skill.path})")
                self.save_skill_button.setText("Save Skill")
                self.save_skill_button.setEnabled(True)
                self.delete_skill_button.setEnabled(True)
                self.delete_skill_button.setText(
                    "Reset to Built-in" if skill.name in BUILTIN_SKILLS else "Delete"
                )
            else:
                self.skill_scope_label.setText(f"{skill.scope.title()} ({skill.path})")
                self.save_skill_button.setText("Copy to User Skill")
                self.save_skill_button.setEnabled(True)
                self.delete_skill_button.setEnabled(False)
                self.delete_skill_button.setText("Delete")
            self.skill_status_label.setText("")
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
            self.skill_scope_label.setText("New user skill (~/.codex-py/skills/<name>/SKILL.md)")
            self.skill_description_edit.setText("")
            self.skill_always_apply_checkbox.setChecked(False)
            self.skill_body_edit.setPlainText("")
            self.save_skill_button.setText("Create Skill")
            self.save_skill_button.setEnabled(True)
            self.delete_skill_button.setEnabled(False)
            self.delete_skill_button.setText("Delete")
            self.skill_status_label.setText(
                "Fill in name, description, and instructions, then click Create Skill."
            )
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
            self.skill_status_label.setText(f"Error: {exc}")
            return

        if self._creating_new_skill:
            self._disabled_skills.discard(name)
        self._creating_new_skill = False
        self._refresh_skills_list(select_name=name)
        self.skill_status_label.setText(f"Saved: {saved_path}")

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
            self.skill_status_label.setText(f"Reset '{name}' to built-in definition.")
        else:
            self.skill_status_label.setText(f"Deleted skill '{name}'.")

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
            else (model_cfg.id.strip() or "(unnamed model)")
        )
        ctx_tag = (
            f"{model_cfg.context_window // 1000}k ctx"
            if model_cfg.context_window is not None
            else "inherit ctx"
        )
        if model_cfg.reasoning_supported:
            reasoning_tag = f"reasoning: {model_cfg.default_reasoning_effort.value}"
        else:
            reasoning_tag = "no reasoning"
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
                self.probe_status_label.setText(f"{len(models)} discovered model(s)")
            else:
                self.probe_status_label.setText("Not tested yet")
        finally:
            self._loading_form = False

    def _refresh_key_status_label(self, provider_id: str, cfg: ModelProviderConfig) -> None:
        if self._pending_keys.get(provider_id):
            self.key_status_label.setText("Key status: pending save (will store in keyring)")
            return
        if provider_id in self._cleared_keys:
            self.key_status_label.setText("Key status: cleared (will remove from keyring)")
            return

        available, source = has_api_key(cfg)
        if available and source == "keyring":
            self.key_status_label.setText("Key status: saved in keyring")
        elif available and source == "env":
            env_name = cfg.api_key_env or "env"
            self.key_status_label.setText(f"Key status: env ({env_name})")
        else:
            self.key_status_label.setText("Key status: not set")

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
            self.provider_subagent_slots_label.setText("-> 0 subagents (single session)")
        elif max_subagents == 1:
            self.provider_subagent_slots_label.setText("-> up to 1 concurrent subagent")
        else:
            self.provider_subagent_slots_label.setText(
                f"-> up to {max_subagents} concurrent subagents"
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
        self.probe_status_label.setText(f"Default set to {pid or ''} / {selected_model}".strip())

    def _on_save_clicked(self) -> None:
        self._commit_current_provider()
        self.accept()

    def _cancel_probe_task(self) -> None:
        if self._probe_task is not None and not self._probe_task.done():
            self._probe_task.cancel()
        self._probe_task = None

    def reject(self) -> None:
        self._cancel_probe_task()
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:
        self._cancel_probe_task()
        super().closeEvent(event)
