"""Offscreen Qt tests for Stage 5B-2: Workflow UI, Plan Approval, Steer, and Mission Tab."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QApplication

from codex_desktop.controller import DesktopBackendController
from codex_desktop.state import ThreadUiModel
from codex_desktop.theme import get_stylesheet
from codex_desktop.widgets.chat_panel import (
    ChatPanelWidget,
    PlanApprovalCardWidget,
    WorkStepGroupWidget,
)
from codex_desktop.window import CodexMainWindow
from codex_protocol import (
    AgentMessageItem,
    ItemStatus,
    SupervisorFixPolicy,
    TextInput,
    Thread,
    UserMessageItem,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkflowTerminalStatus,
    WorkflowUpdateItem,
    WorkMode,
)


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-workflow-test"])


def _send_key(widget: object, key: Qt.Key, modifiers: Qt.KeyboardModifier) -> None:
    ev = QKeyEvent(QEvent.Type.KeyPress, key, modifiers)
    QApplication.sendEvent(widget, ev)  # type: ignore[arg-type]


def test_main_window_mode_dropdown_and_workflow_config_bar(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mode dropdown exposes Long-Horizon and toggles Goal/Workflow bar controls cleanly."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()

    ctrl = DesktopBackendController(persist_state=False)
    window = CodexMainWindow(controller=ctrl, cwd=str(tmp_path))
    try:
        labels = [window.mode_combo.itemText(i) for i in range(window.mode_combo.count())]
        assert labels == ["Default", "Plan", "Goal", "Long-Horizon"]

        # Default mode -> workflow_bar hidden
        assert window.selected_mode() is WorkMode.DEFAULT
        assert window.workflow_bar.isHidden() is True

        # Switch to Goal -> workflow_bar visible with verify cmd + max rounds, no strategy combo
        goal_idx = window.mode_combo.findData(WorkMode.GOAL.value)
        assert goal_idx >= 0
        window.mode_combo.setCurrentIndex(goal_idx)
        app.processEvents()
        assert window.selected_mode() is WorkMode.GOAL
        assert window.workflow_bar.isHidden() is False
        assert window.verify_cmd_input.isHidden() is False
        assert window.goal_rounds_spin.isHidden() is False
        assert window.workflow_strategy_combo.isHidden() is True
        assert window.workflow_fix_policy_combo.isHidden() is True

        # Switch to Long-Horizon -> reveals strategy + fix-policy combos
        wf_idx = window.mode_combo.findData(WorkMode.WORKFLOW.value)
        assert wf_idx >= 0
        window.mode_combo.setCurrentIndex(wf_idx)
        app.processEvents()
        assert window.selected_mode() is WorkMode.WORKFLOW
        assert window.workflow_bar.isHidden() is False
        assert window.workflow_strategy_combo.isHidden() is False
        assert window.workflow_fix_policy_combo.isHidden() is False
        assert window.goal_rounds_spin.isHidden() is True

        # Fix Policy enabled ONLY when strategy == hierarchical_supervisor
        ralph_idx = window.workflow_strategy_combo.findData(
            WorkflowContextStrategy.RALPH_LOOP.value
        )
        sup_idx = window.workflow_strategy_combo.findData(
            WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR.value
        )
        assert ralph_idx >= 0
        assert sup_idx >= 0

        window.workflow_strategy_combo.setCurrentIndex(ralph_idx)
        app.processEvents()
        assert window.workflow_fix_policy_combo.isEnabled() is False

        window.workflow_strategy_combo.setCurrentIndex(sup_idx)
        app.processEvents()
        assert window.workflow_fix_policy_combo.isEnabled() is True

        # Effective workflow config picks up quick-bar selections
        window.verify_cmd_input.setText("pytest -q")
        fix_idx = window.workflow_fix_policy_combo.findData(
            SupervisorFixPolicy.SUPERVISOR_FIXES.value
        )
        assert fix_idx >= 0
        window.workflow_fix_policy_combo.setCurrentIndex(fix_idx)
        eff_cfg = window._build_effective_workflow_config()
        assert eff_cfg.context_strategy is WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR
        assert eff_cfg.supervisor_fix_policy is SupervisorFixPolicy.SUPERVISOR_FIXES
        assert eff_cfg.verify_commands == ["pytest -q"]

        # Switch back to Default -> workflow_bar hidden
        default_idx = window.mode_combo.findData(WorkMode.DEFAULT.value)
        window.mode_combo.setCurrentIndex(default_idx)
        app.processEvents()
        assert window.workflow_bar.isHidden() is True
    finally:
        window.close()
        app.processEvents()


def test_chat_panel_plan_approval_card_visibility_and_signals() -> None:
    """PlanApprovalCardWidget shows only on AWAITING_APPROVAL and emits all 3 workflow signals."""
    app = _ensure_qapp()
    panel = ChatPanelWidget()
    try:
        card = panel.plan_approval_card
        assert isinstance(card, PlanApprovalCardWidget)
        assert card.isHidden() is True

        approved_events: list[str] = []
        revised_events: list[str] = []
        cancelled_count = 0

        def _on_cancel() -> None:
            nonlocal cancelled_count
            cancelled_count += 1

        panel.workflow_plan_approved.connect(approved_events.append)
        panel.workflow_plan_revise_requested.connect(revised_events.append)
        panel.workflow_cancel_requested.connect(_on_cancel)

        thread = Thread(cwd="/repo", model="m1", provider="fake")
        model = ThreadUiModel(thread=thread)

        # No workflow -> hidden
        panel.render_thread(model)
        assert card.isHidden() is True

        # AWAITING_APPROVAL -> visible with milestone count, strategy, and clarifications
        wf_state = WorkflowState(
            thread_id=thread.id,
            goal="Build REST service",
            phase=WorkflowPhase.AWAITING_APPROVAL,
            config=WorkflowConfig(
                context_strategy=WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR
            ),
            clarification_questions=[
                "Should we use SQLite or Postgres?",
                "Include Docker support?",
            ],
            milestones=[
                WorkflowMilestone(id="M1", title="Scaffold API"),
                WorkflowMilestone(id="M2", title="Add tests"),
            ],
        )
        model.workflow_state = wf_state
        panel.render_thread(model)
        app.processEvents()

        assert card.isHidden() is False
        assert "2 milestone(s)" in card.summary_label.text()
        assert "hierarchical_supervisor" in card.summary_label.text()
        assert card.questions_label.isHidden() is False
        assert "SQLite or Postgres" in card.questions_label.text()

        # Approve & Start emits workflow_plan_approved(feedback)
        card.feedback_input.setText("Use SQLite, skip Docker")
        card.approve_button.click()
        assert approved_events == ["Use SQLite, skip Docker"]
        assert card.feedback_input.text() == ""

        # Revise Plan emits workflow_plan_revise_requested(feedback)
        card.feedback_input.setText("Split M1 into auth and routing")
        card.revise_button.click()
        assert revised_events == ["Split M1 into auth and routing"]
        assert card.feedback_input.text() == ""

        # Cancel emits workflow_cancel_requested()
        card.cancel_button.click()
        assert cancelled_count == 1

        # Transition to EXECUTING -> hides plan approval card
        model.workflow_state = wf_state.model_copy(
            update={"phase": WorkflowPhase.EXECUTING}
        )
        panel.render_thread(model)
        app.processEvents()
        assert card.isHidden() is True
    finally:
        panel.close()
        app.processEvents()


def test_chat_panel_mid_turn_steer_button_preserves_send_stop_exclusivity() -> None:
    """Steer button is visible only while running, emits steer_requested, keeps Send disabled."""
    app = _ensure_qapp()
    panel = ChatPanelWidget()
    try:
        submitted: list[str] = []
        steered: list[str] = []
        panel.prompt_submitted.connect(lambda text, _att: submitted.append(text))
        panel.steer_requested.connect(steered.append)

        # Idle: steer hidden, send enabled, stop disabled
        assert panel.steer_button.isHidden() is True
        assert panel.send_button.isEnabled() is True
        assert panel.stop_button.isEnabled() is False

        # Running: steer visible, send STILL disabled, stop enabled, Enter ignored
        panel.set_running(True)
        assert panel.steer_button.isHidden() is False
        assert panel.send_button.isEnabled() is False
        assert panel.stop_button.isEnabled() is True

        panel.prompt_edit.setPlainText("  Focus on unit tests next  ")
        _send_key(panel.prompt_edit, Qt.Key.Key_Return, Qt.KeyboardModifier.NoModifier)
        assert submitted == []
        assert steered == []

        # Clicking Steer emits trimmed text and clears composer
        panel.steer_button.click()
        assert steered == ["Focus on unit tests next"]
        assert panel.prompt_edit.toPlainText() == ""

        # Empty composer click is a no-op
        panel.steer_button.click()
        assert steered == ["Focus on unit tests next"]

        # Back to idle -> steer hidden again, send re-enabled
        panel.set_running(False)
        assert panel.steer_button.isHidden() is True
        assert panel.send_button.isEnabled() is True
        assert panel.stop_button.isEnabled() is False
    finally:
        panel.close()
        app.processEvents()


def test_workflow_update_item_folds_into_work_step_group() -> None:
    """WorkflowUpdateItem items fold cleanly into collapsible WorkStepGroupWidget."""
    app = _ensure_qapp()
    panel = ChatPanelWidget()
    try:
        thread = Thread(cwd="/repo", model="m1", provider="fake")
        model = ThreadUiModel(thread=thread, run_state="running")

        u_item = UserMessageItem(content=[TextInput(text="Run long-horizon build")])
        wf1 = WorkflowUpdateItem(
            workflow_id="wf_1",
            phase=WorkflowPhase.PLANNING,
            iteration=1,
            summary="Drafted SPEC.md and 3 milestones",
            status=ItemStatus.COMPLETED,
        )
        wf2 = WorkflowUpdateItem(
            workflow_id="wf_1",
            phase=WorkflowPhase.EXECUTING,
            iteration=2,
            summary="Implementing milestone M1 core API",
            status=ItemStatus.COMPLETED,
        )
        a_item = AgentMessageItem(text="Milestone M1 ready.", phase="final_answer")

        for it in (u_item, wf1, wf2, a_item):
            model.upsert_item(it)

        panel.render_thread(model)
        app.processEvents()

        assert len(panel.step_groups) == 1
        group = panel.step_groups[0]
        assert isinstance(group, WorkStepGroupWidget)
        assert group.step_count == 2
        assert panel.item_widgets[wf1.id] is group
        assert panel.item_widgets[wf2.id] is group
        assert "Workflow [planning] · Drafted SPEC.md and 3 milestones" in (
            group.step_buttons[wf1.id].text()
        )
        assert "Workflow [executing] · Implementing milestone M1 core API" in (
            group.step_buttons[wf2.id].text()
        )
        assert group.detail_widgets[wf1.id].toPlainText() == "Drafted SPEC.md and 3 milestones"
    finally:
        panel.close()
        app.processEvents()


def test_main_window_right_pane_mission_tab_and_theme_switching(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Right pane mounts Diff + Mission tabs, syncs MissionInspector, and switches themes."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()

    ctrl = DesktopBackendController(persist_state=False)
    window = CodexMainWindow(controller=ctrl, cwd=str(tmp_path))
    try:
        # Right pane tabs: Diff (0), Mission (1), and Subagents (2, disabled by default)
        assert window.right_tabs.count() == 3
        assert window.right_tabs.tabText(0) == "Diff"
        assert window.right_tabs.tabText(1) == "Mission"
        assert window.right_tabs.tabText(2) == "Subagents"
        assert window.right_tabs.widget(0) is window.diff_viewer
        assert window.right_tabs.widget(1) is window.mission_inspector
        assert window.right_tabs.widget(2) is window.subagents_panel
        assert window.right_tabs.isTabEnabled(2) is False
        assert window.right_tabs.currentIndex() == 0

        # Register a thread in controller and update its workflow_state
        thread = Thread(cwd=str(tmp_path), model="m1", provider="fake", title="Mission Thread")
        model = ctrl._ensure_thread_model(thread)
        window._thread_order.append(thread.id)
        window.select_thread(thread.id)
        app.processEvents()

        assert window.mission_inspector.workflow_state is None
        assert window.right_tabs.currentIndex() == 0

        # Workflow transitions to EXECUTING -> MissionInspector updates & auto-switches to Mission
        wf_state = WorkflowState(
            thread_id=thread.id,
            goal="Ship end-to-end feature",
            phase=WorkflowPhase.EXECUTING,
            terminal_status=WorkflowTerminalStatus.IN_PROGRESS,
            iteration=1,
            active_role="worker",
            active_provider="openai",
            active_model="gpt-5",
            milestones=[WorkflowMilestone(id="M1", title="Core module")],
        )
        model.workflow_state = wf_state
        window._on_backend_state_changed(thread.id)
        app.processEvents()

        assert window.mission_inspector.workflow_state is not None
        assert window.mission_inspector.goal_label.text() == "Ship end-to-end feature"
        assert window.mission_inspector.milestones_list.count() == 1
        assert window.right_tabs.currentWidget() is window.mission_inspector

        # Theme switching applies cleanly to both main window and MissionInspector
        window.set_theme("light")
        app.processEvents()
        assert window.current_theme == "light"
        assert window.mission_inspector.theme_mode == "light"

        window.set_theme("dark")
        app.processEvents()
        assert window.current_theme == "dark"
        assert window.mission_inspector.theme_mode == "dark"

        # Verify dark & light QSS define workflow / plan / mission / rightPaneTabs selectors
        for theme_name in ("dark", "light"):
            qss = get_stylesheet(theme_name)
            assert "QFrame#workflowBar" in qss
            assert "QFrame#planApprovalCard" in qss
            assert "QFrame#missionHeaderCard" in qss
            assert "QTabWidget#rightPaneTabs" in qss
    finally:
        window.close()
        app.processEvents()
