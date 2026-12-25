"""Headless offscreen Qt unit tests for SettingsDialog Workflow & Failover tab."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QScrollArea

from codex_core import ProviderProbeResult
from codex_desktop.widgets.settings_dialog import SettingsDialog
from codex_protocol import (
    CodexConfig,
    ModelQueueEntry,
    ProviderModelConfig,
    ReasoningEffort,
    SupervisorFixPolicy,
    WorkflowConfig,
    WorkflowContextStrategy,
)


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-workflow-settings-test"])


def test_settings_dialog_has_four_tabs_and_loads_initial_workflow_and_queues() -> None:
    """SettingsDialog opens with 4 tabs and hydrates workflow settings & all 4 failover queues."""
    app = _ensure_qapp()
    cfg = CodexConfig(
        model_failover_queue=[
            ModelQueueEntry(
                provider="openai",
                model="gpt-5.3-codex",
                reasoning_effort=ReasoningEffort.HIGH,
                enabled=True,
                cooldown_seconds=600,
            ),
            ModelQueueEntry(
                provider="ollama",
                model="qwen2.5-coder:14b",
                reasoning_effort=None,
                enabled=False,
                cooldown_seconds=120,
            ),
        ],
        workflow=WorkflowConfig(
            context_strategy=WorkflowContextStrategy.CONTINUOUS,
            supervisor_fix_policy=SupervisorFixPolicy.DELEGATE_FRESH_WORKER,
            require_plan_approval=False,
            use_worktree=True,
            parallel_worker_worktrees=True,
            auto_checkpoint=False,
            enable_visual_qa=True,
            verify_commands=["uv run pytest -q", "uv run ruff check ."],
            acceptance_criteria=["All unit tests pass"],
            max_iterations=25,
            max_worker_retries_per_milestone=4,
            stall_limit=5,
            lead_queue=[
                ModelQueueEntry(
                    provider="openai",
                    model="gpt-5.3-codex",
                    reasoning_effort=ReasoningEffort.EXTRA_HIGH,
                    cooldown_seconds=450,
                )
            ],
            worker_queue=[
                ModelQueueEntry(
                    provider="ollama",
                    model="qwen2.5-coder:14b",
                    reasoning_effort=ReasoningEffort.LOW,
                    cooldown_seconds=90,
                )
            ],
            evaluator_queue=[
                ModelQueueEntry(
                    provider="lmstudio",
                    model="deepseek-r1",
                    reasoning_effort=ReasoningEffort.MEDIUM,
                    cooldown_seconds=180,
                )
            ],
        ),
    )

    dialog = SettingsDialog(cfg)
    try:
        assert dialog.tabs.count() == 4
        assert dialog.tabs.tabText(0) == "API Providers"
        assert dialog.tabs.tabText(1) == "General Defaults"
        assert dialog.tabs.tabText(2) == "Skills"
        assert dialog.tabs.tabText(3) == "Workflow & Failover"

        wf_tab = dialog.tabs.widget(3)
        assert wf_tab is not None
        assert wf_tab.findChild(QScrollArea) is not None

        assert (
            dialog.workflow_strategy_combo.currentData()
            == WorkflowContextStrategy.CONTINUOUS.value
        )
        assert (
            dialog.workflow_fix_policy_combo.currentData()
            == SupervisorFixPolicy.DELEGATE_FRESH_WORKER.value
        )
        assert dialog._wf_require_approval_cb.isChecked() is False
        assert dialog._wf_use_worktree_cb.isChecked() is True
        assert dialog._wf_parallel_worktrees_cb.isChecked() is True
        assert dialog._wf_auto_checkpoint_cb.isChecked() is False
        assert dialog._wf_visual_qa_cb.isChecked() is True
        assert dialog._wf_max_iterations_spin.value() == 25
        assert dialog._wf_max_retries_spin.value() == 4
        assert dialog._wf_stall_limit_spin.value() == 5
        assert dialog._wf_verify_commands_edit.toPlainText().splitlines() == [
            "uv run pytest -q",
            "uv run ruff check .",
        ]

        # All 4 queue editors populated with formatted labels
        assert dialog.general_failover_editor.list_widget.count() == 2
        first_item = dialog.general_failover_editor.list_widget.item(0)
        second_item = dialog.general_failover_editor.list_widget.item(1)
        assert first_item is not None
        assert second_item is not None
        assert first_item.text() == "[ON] #1 openai / gpt-5.3-codex [high] (cooldown 600s)"
        assert second_item.text() == "[OFF] #2 ollama / qwen2.5-coder:14b [default] (cooldown 120s)"

        assert [e.model for e in dialog.lead_queue_editor.entries()] == ["gpt-5.3-codex"]
        assert [e.model for e in dialog.worker_queue_editor.entries()] == ["qwen2.5-coder:14b"]
        assert [e.model for e in dialog.evaluator_queue_editor.entries()] == ["deepseek-r1"]
    finally:
        dialog.close()
        app.processEvents()


def test_settings_dialog_workflow_defaults_round_trip() -> None:
    """Editing workflow strategy, policy, checkboxes, spinboxes & commands round-trips."""
    app = _ensure_qapp()
    cfg = CodexConfig(
        workflow=WorkflowConfig(
            acceptance_criteria=["Preserve existing acceptance criteria"],
        )
    )
    dialog = SettingsDialog(cfg)
    try:
        strategy_idx = dialog.workflow_strategy_combo.findData(
            WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR.value
        )
        assert strategy_idx >= 0
        dialog.workflow_strategy_combo.setCurrentIndex(strategy_idx)

        policy_idx = dialog.workflow_fix_policy_combo.findData(
            SupervisorFixPolicy.SUPERVISOR_FIXES.value
        )
        assert policy_idx >= 0
        dialog.workflow_fix_policy_combo.setCurrentIndex(policy_idx)

        dialog._wf_require_approval_cb.setChecked(False)
        dialog._wf_use_worktree_cb.setChecked(True)
        dialog._wf_parallel_worktrees_cb.setChecked(True)
        dialog._wf_auto_checkpoint_cb.setChecked(False)
        dialog._wf_visual_qa_cb.setChecked(True)

        dialog._wf_max_iterations_spin.setValue(42)
        dialog._wf_max_retries_spin.setValue(6)
        dialog._wf_stall_limit_spin.setValue(7)
        dialog._wf_verify_commands_edit.setPlainText(
            "  uv run ruff check packages tests  \n\n  uv run pytest -q \n"
        )

        dialog.button_box.accepted.emit()
        app.processEvents()

        result = dialog.result_config()
        wf = result.workflow
        assert wf.context_strategy is WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR
        assert wf.supervisor_fix_policy is SupervisorFixPolicy.SUPERVISOR_FIXES
        assert wf.require_plan_approval is False
        assert wf.use_worktree is True
        assert wf.parallel_worker_worktrees is True
        assert wf.auto_checkpoint is False
        assert wf.enable_visual_qa is True
        assert wf.max_iterations == 42
        assert wf.max_worker_retries_per_milestone == 6
        assert wf.stall_limit == 7
        assert wf.verify_commands == [
            "uv run ruff check packages tests",
            "uv run pytest -q",
        ]
        assert wf.acceptance_criteria == ["Preserve existing acceptance criteria"]
    finally:
        dialog.close()
        app.processEvents()


def test_failover_queue_editors_add_reorder_toggle_remove_and_provider_sync() -> None:
    """Queue editors support add, Move Up/Down, Toggle On/Off, Remove, and live provider sync."""
    app = _ensure_qapp()
    cfg = CodexConfig()
    cfg.model_providers["openai"].models = [
        ProviderModelConfig(id="gpt-5.3-codex"),
        ProviderModelConfig(id="gpt-4.1-mini"),
    ]
    cfg.model_providers["ollama"].models = [
        ProviderModelConfig(id="qwen2.5-coder:14b"),
    ]
    cfg.model_providers["lmstudio"].models = [
        ProviderModelConfig(id="deepseek-r1"),
    ]
    cfg.model_providers["lmstudio"].show_in_chat = False

    dialog = SettingsDialog(cfg)
    try:
        # 1. Adding a provider/model refreshes the grouped queue picker, not probe-only models.
        new_pid = dialog.add_preset("openrouter")
        dialog.add_provider_model(ProviderModelConfig(id="anthropic/claude-sonnet-4"))
        dialog.apply_probe_result(
            ProviderProbeResult(ok=True, models=["anthropic/discovered-only"])
        )
        dialog.tabs.setCurrentIndex(3)
        app.processEvents()

        gen = dialog.general_failover_editor
        assert not hasattr(gen, "provider_combo")
        assert not hasattr(gen, "model_combo")
        gen._rebuild_model_picker_menu()
        provider_action = next(
            action
            for action in gen.model_picker_menu.actions()
            if new_pid in action.text()
        )
        provider_menu = provider_action.menu()
        assert provider_menu is not None
        model_labels = [action.text() for action in provider_menu.actions()]
        assert model_labels == ["anthropic/claude-sonnet-4"]
        model_action = provider_menu.actions()[0]
        model_action.trigger()
        assert gen.model_picker_button.text() == "anthropic/claude-sonnet-4"

        # 2. General Failover queue: add 3 entries via UI controls, reorder, toggle, remove
        assert gen.select_provider_model("openai", "gpt-5.3-codex")
        gen.effort_combo.setCurrentIndex(gen.effort_combo.findData(ReasoningEffort.HIGH.value))
        gen.cooldown_spin.setValue(600)
        gen.add_button.click()

        assert gen.select_provider_model("ollama", "qwen2.5-coder:14b")
        gen.effort_combo.setCurrentIndex(0)  # Default (None)
        gen.cooldown_spin.setValue(120)
        gen.add_button.click()

        assert gen.select_provider_model(new_pid, "anthropic/claude-sonnet-4")
        gen.effort_combo.setCurrentIndex(gen.effort_combo.findData(ReasoningEffort.MEDIUM.value))
        gen.cooldown_spin.setValue(300)
        gen.add_button.click()
        app.processEvents()

        # Currently selected is row 2 (openrouter). Move Up twice -> becomes #1!
        assert gen.list_widget.currentRow() == 2
        gen.up_button.click()
        assert gen.list_widget.currentRow() == 1
        gen.up_button.click()
        assert gen.list_widget.currentRow() == 0

        # Move Down once -> becomes #2 (order: openai, openrouter, ollama)
        gen.down_button.click()
        assert gen.list_widget.currentRow() == 1

        # Toggle row 1 (openrouter) OFF
        gen.toggle_button.click()
        toggled_item = gen.list_widget.item(1)
        assert toggled_item is not None
        assert toggled_item.text().startswith("[OFF] #2 ")

        # Select row 2 (ollama) and Remove it -> leaves [openai(ON), openrouter(OFF)]
        gen.list_widget.setCurrentRow(2)
        gen.remove_button.click()
        app.processEvents()

        # 3. Lead queue: add 2 entries and move #2 up to #1
        lead = dialog.lead_queue_editor
        assert lead.select_provider_model("openai", "gpt-5.3-codex")
        lead.effort_combo.setCurrentIndex(
            lead.effort_combo.findData(ReasoningEffort.EXTRA_HIGH.value)
        )
        lead.cooldown_spin.setValue(900)
        lead.add_button.click()

        assert lead.select_provider_model(new_pid, "anthropic/claude-sonnet-4")
        lead.effort_combo.setCurrentIndex(lead.effort_combo.findData(ReasoningEffort.HIGH.value))
        lead.cooldown_spin.setValue(400)
        lead.add_button.click()

        lead.up_button.click()  # openrouter -> #1, openai -> #2

        # 4. Worker queue: add 2 entries, toggle #1 off, remove #2, add replacement
        worker = dialog.worker_queue_editor
        assert worker.select_provider_model("ollama", "qwen2.5-coder:14b")
        worker.effort_combo.setCurrentIndex(worker.effort_combo.findData(ReasoningEffort.LOW.value))
        worker.cooldown_spin.setValue(60)
        worker.add_button.click()

        assert worker.select_provider_model("openai", "gpt-4.1-mini")
        worker.effort_combo.setCurrentIndex(0)
        worker.cooldown_spin.setValue(240)
        worker.add_button.click()

        worker.list_widget.setCurrentRow(0)
        worker.toggle_button.click()

        # 5. Evaluator queue: add 2 entries, move #1 down to #2
        evaluator = dialog.evaluator_queue_editor
        assert evaluator.select_provider_model("lmstudio", "deepseek-r1")
        evaluator.effort_combo.setCurrentIndex(
            evaluator.effort_combo.findData(ReasoningEffort.HIGH.value)
        )
        evaluator.cooldown_spin.setValue(180)
        evaluator.add_button.click()

        assert evaluator.select_provider_model("openai", "gpt-5.3-codex")
        evaluator.effort_combo.setCurrentIndex(
            evaluator.effort_combo.findData(ReasoningEffort.MEDIUM.value)
        )
        evaluator.cooldown_spin.setValue(360)
        evaluator.add_button.click()

        evaluator.list_widget.setCurrentRow(0)
        evaluator.down_button.click()  # openai -> #1, lmstudio -> #2

        # Save and verify exact persisted order & attributes in result_config()
        result = dialog.result_config()

        def _summarize(
            entries: list[ModelQueueEntry],
        ) -> list[tuple[str, str, ReasoningEffort | None, bool, int]]:
            return [
                (e.provider, e.model, e.reasoning_effort, e.enabled, e.cooldown_seconds)
                for e in entries
            ]

        assert _summarize(result.model_failover_queue) == [
            ("openai", "gpt-5.3-codex", ReasoningEffort.HIGH, True, 600),
            (new_pid, "anthropic/claude-sonnet-4", ReasoningEffort.MEDIUM, False, 300),
        ]

        assert _summarize(result.workflow.lead_queue) == [
            (new_pid, "anthropic/claude-sonnet-4", ReasoningEffort.HIGH, True, 400),
            ("openai", "gpt-5.3-codex", ReasoningEffort.EXTRA_HIGH, True, 900),
        ]

        assert _summarize(result.workflow.worker_queue) == [
            ("ollama", "qwen2.5-coder:14b", ReasoningEffort.LOW, False, 60),
            ("openai", "gpt-4.1-mini", None, True, 240),
        ]

        assert _summarize(result.workflow.evaluator_queue) == [
            ("openai", "gpt-5.3-codex", ReasoningEffort.MEDIUM, True, 360),
            ("lmstudio", "deepseek-r1", ReasoningEffort.HIGH, True, 180),
        ]
    finally:
        dialog.close()
        app.processEvents()
