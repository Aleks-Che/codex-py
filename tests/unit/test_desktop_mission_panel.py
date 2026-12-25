"""Offscreen Qt tests for the Desktop MissionInspectorWidget."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import Qt, QUrl
from PySide6.QtWidgets import QApplication

from codex_desktop.theme import DARK_PALETTE, LIGHT_PALETTE
from codex_desktop.widgets.file_preview import FilePreviewRequest
from codex_desktop.widgets.mission_panel import MissionInspectorWidget
from codex_protocol import (
    EvaluationVerdict,
    MilestoneStatus,
    ReviewIssue,
    SupervisorFixPolicy,
    WorkflowCheckpointRecord,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkflowTerminalStatus,
)


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication([])


def _build_sample_state(
    *,
    phase: WorkflowPhase = WorkflowPhase.EXECUTING,
    terminal_status: WorkflowTerminalStatus = WorkflowTerminalStatus.IN_PROGRESS,
    failover_notices: list[str] | None = None,
) -> WorkflowState:
    return WorkflowState(
        thread_id="thread_mission_1",
        goal="Implement resilient Long-Horizon mission inspector",
        phase=phase,
        terminal_status=terminal_status,
        config=WorkflowConfig(
            context_strategy=WorkflowContextStrategy.RALPH_LOOP,
            supervisor_fix_policy=SupervisorFixPolicy.HYBRID,
            max_iterations=10,
        ),
        iteration=2,
        active_role="worker",
        active_provider="ollama",
        active_model="qwen3-coder:30b",
        failover_notices=(
            list(failover_notices)
            if failover_notices is not None
            else [
                "Switched worker from openai/gpt-5 to anthropic/claude-sonnet (429)",
                "Switched worker from anthropic/claude-sonnet to ollama/qwen3-coder:30b (timeout)",
            ]
        ),
        milestones=[
            WorkflowMilestone(
                id="m1",
                title="Design protocol schema",
                description="Define Pydantic models for long-horizon state.",
                acceptance_criteria=["Backwards-compatible defaults"],
                verify_commands=["uv run pytest tests/unit/test_workflow_store.py"],
                status=MilestoneStatus.PASSED,
                passes=True,
                assigned_role="supervisor",
                attempts=1,
                score=95.0,
            ),
            WorkflowMilestone(
                id="m2",
                title="Build MissionInspectorWidget",
                description="Render header, milestones, reviews, and checkpoints.",
                acceptance_criteria=["Works in dark and light mode"],
                verify_commands=["uv run pytest tests/unit/test_desktop_mission_panel.py"],
                status=MilestoneStatus.IN_PROGRESS,
                assigned_role="worker",
                attempts=2,
            ),
            WorkflowMilestone(
                id="m3",
                title="Fix flaky integration harness",
                status=MilestoneStatus.FAILED,
                assigned_role="worker",
                attempts=3,
                score=42.5,
            ),
            WorkflowMilestone(
                id="m4",
                title="Await external API key",
                status=MilestoneStatus.BLOCKED,
                assigned_role="supervisor",
                attempts=1,
            ),
            WorkflowMilestone(
                id="m5",
                title="Final polish and documentation",
                status=MilestoneStatus.PENDING,
                assigned_role="worker",
                attempts=0,
            ),
        ],
        reviews=[
            EvaluationVerdict(
                iteration=1,
                verdict="NEEDS_WORK",
                score=62.0,
                summary="Initial draft missing checkpoint controls.",
                evaluator_provider="openai",
                evaluator_model="gpt-4.1",
            ),
            EvaluationVerdict(
                iteration=2,
                verdict="NEEDS_WORK",
                score=88.0,
                summary="Almost ready; address two remaining review items.",
                evaluator_provider="openai",
                evaluator_model="gpt-5",
                issues=[
                    ReviewIssue(
                        id="iss_1",
                        severity="major",
                        criterion="Theme parity",
                        problem="Failover banner lacks border contrast in light mode",
                        expected="High-contrast amber border",
                        actual="Low-contrast border",
                        verification="Inspect light mode palette",
                    ),
                    ReviewIssue(
                        id="iss_2",
                        severity="minor",
                        criterion="Tooltips",
                        problem="Checkpoint summary not shown on hover",
                    ),
                ],
            ),
        ],
        checkpoints=[
            WorkflowCheckpointRecord(
                checkpoint_id="cp_iter1",
                iteration=1,
                milestone_id=None,
                score=62.0,
                summary="Baseline scaffolding",
            ),
            WorkflowCheckpointRecord(
                checkpoint_id="cp_iter2",
                iteration=2,
                milestone_id="m2",
                score=88.0,
                summary="Added review and checkpoint cards",
            ),
        ],
        best_checkpoint_id="cp_iter2",
        best_score=88.0,
        references=["/repo/docs/mission_spec.md", r"C:\design\wireframe.png"],
        artifacts=["/repo/.codex/workflows/PLAN.json", "/repo/.codex/workflows/REVIEW.json"],
    )


def test_empty_state_when_workflow_state_is_none() -> None:
    _ensure_qapp()
    widget = MissionInspectorWidget()

    assert widget.workflow_state is None
    assert not widget.empty_label.isHidden()
    assert "No active Long-Horizon workflow on this chat." in widget.empty_label.text()
    assert widget.phase_text == ""
    assert widget.status_text == ""
    assert widget.failover_text == ""
    assert widget.failover_label.isHidden()
    assert widget.milestones_list.count() == 0
    assert widget.issues_list.count() == 0
    assert widget.checkpoints_list.count() == 0
    assert not widget.pause_button.isEnabled()
    assert not widget.resume_button.isEnabled()
    assert not widget.cancel_button.isEnabled()
    assert not widget.rollback_button.isEnabled()
    assert not widget.attach_reference_button.isEnabled()

    # Transition populated -> None resets back to empty state
    widget.set_workflow_state(_build_sample_state())
    assert widget.empty_label.isHidden()
    widget.set_workflow_state(None)
    assert not widget.empty_label.isHidden()
    assert widget.milestones_list.count() == 0
    assert widget.issues_list.count() == 0
    assert widget.checkpoints_list.count() == 0
    assert not widget.pause_button.isEnabled()
    assert not widget.attach_reference_button.isEnabled()


def test_populated_workflow_state_renders_all_sections() -> None:
    _ensure_qapp()
    widget = MissionInspectorWidget()
    state = _build_sample_state()

    widget.set_workflow_state(state)

    assert widget.empty_label.isHidden()
    assert widget.goal_label.text() == "Implement resilient Long-Horizon mission inspector"
    assert widget.phase_text == "EXECUTING"
    assert widget.status_text == "IN PROGRESS"
    assert widget.iteration_label.text() == "Iter 2 / 10"
    assert "ralph_loop" in widget.strategy_label.text()
    assert "hybrid" in widget.strategy_label.text()
    assert widget.active_model_label.text() == "Active: worker · ollama / qwen3-coder:30b"

    # Failover banner visible with count and latest notice
    assert not widget.failover_label.isHidden()
    assert "(2)" in widget.failover_text
    assert "ollama/qwen3-coder:30b" in widget.failover_text

    # Milestones section (icons, text, scores, tooltip)
    assert widget.milestones_header_label.text() == "Milestones: 1 / 5 passed"
    assert widget.milestones_list.count() == 5
    ms_texts = [widget.milestones_list.item(i).text() for i in range(5)]
    assert ms_texts[0].startswith("✓ [m1] Design protocol schema (supervisor, attempts: 1)")
    assert "95/100" in ms_texts[0]
    assert ms_texts[1].startswith("▶ [m2] Build MissionInspectorWidget (worker, attempts: 2)")
    assert ms_texts[2].startswith("✖ [m3] Fix flaky integration harness (worker, attempts: 3)")
    assert "42.5/100" in ms_texts[2]
    assert ms_texts[3].startswith("⛔ [m4] Await external API key (supervisor, attempts: 1)")
    assert ms_texts[4].startswith("○ [m5] Final polish and documentation (worker, attempts: 0)")

    first_tooltip = widget.milestones_list.item(0).toolTip()
    assert "Define Pydantic models for long-horizon state." in first_tooltip
    assert "Backwards-compatible defaults" in first_tooltip
    assert "uv run pytest tests/unit/test_workflow_store.py" in first_tooltip

    # Evaluator Verdicts (REVIEW.json) uses latest verdict
    review_text = widget.review_summary_label.text()
    assert "NEEDS_WORK" in review_text
    assert "88/100" in review_text
    assert "openai / gpt-5" in review_text
    assert "Almost ready; address two remaining review items." in review_text

    assert widget.issues_list.count() == 2
    assert (
        widget.issues_list.item(0).text()
        == "[MAJOR] iss_1 (Theme parity): Failover banner lacks border contrast in light mode"
    )
    assert (
        widget.issues_list.item(1).text()
        == "[MINOR] iss_2 (Tooltips): Checkpoint summary not shown on hover"
    )

    # Checkpoints (Best-of-N Rollback)
    assert widget.checkpoints_list.count() == 2
    cp0 = widget.checkpoints_list.item(0)
    cp1 = widget.checkpoints_list.item(1)
    assert cp0.data(Qt.ItemDataRole.UserRole) == "cp_iter1"
    assert cp0.text() == "iter 1 · global · score 62"
    assert cp1.data(Qt.ItemDataRole.UserRole) == "cp_iter2"
    assert cp1.text() == "★ BEST iter 2 · m2 · score 88"

    # References & Artifacts basenames and counts
    refs_text = widget.refs_artifacts_label.text()
    assert "References (2): " in refs_text
    assert "Artifacts (2): " in refs_text
    assert "mission_spec.md" in refs_text
    assert "wireframe.png" in refs_text
    assert "PLAN.json" in refs_text
    assert "REVIEW.json" in refs_text
    assert "<a href=" in refs_text

    previews: list[FilePreviewRequest] = []
    widget.file_preview_requested.connect(
        lambda request: previews.append(request)
        if isinstance(request, FilePreviewRequest)
        else None
    )
    widget.refs_artifacts_label.linkActivated.emit(
        QUrl.fromLocalFile("/repo/docs/mission_spec.md").toString()
    )
    assert len(previews) == 1
    assert previews[0].path == "/repo/docs/mission_spec.md"

    # Clearing failover notices hides the banner
    no_failover = _build_sample_state(failover_notices=[])
    widget.set_workflow_state(no_failover)
    assert widget.failover_label.isHidden()
    assert widget.failover_text == ""


def test_control_buttons_and_checkpoint_rollback_emit_expected_signals() -> None:
    _ensure_qapp()
    widget = MissionInspectorWidget()

    paused: list[bool] = []
    resumed: list[bool] = []
    cancelled: list[bool] = []
    attached: list[bool] = []
    rolled_back: list[str] = []

    widget.pause_requested.connect(lambda: paused.append(True))
    widget.resume_requested.connect(lambda: resumed.append(True))
    widget.cancel_requested.connect(lambda: cancelled.append(True))
    widget.attach_reference_requested.connect(lambda: attached.append(True))
    widget.rollback_requested.connect(rolled_back.append)

    # Running state: Pause, Stop, + Reference enabled; Resume disabled
    widget.set_workflow_state(_build_sample_state(phase=WorkflowPhase.EXECUTING))
    assert widget.pause_button.isEnabled()
    assert not widget.resume_button.isEnabled()
    assert widget.cancel_button.isEnabled()
    assert widget.attach_reference_button.isEnabled()
    assert not widget.rollback_button.isEnabled()

    widget.pause_button.click()
    widget.cancel_button.click()
    widget.attach_reference_button.click()
    assert len(paused) == 1
    assert len(cancelled) == 1
    assert len(attached) == 1

    # Select checkpoint and click Rollback
    widget.checkpoints_list.setCurrentRow(1)
    assert widget.rollback_button.isEnabled()
    widget.rollback_button.click()
    assert rolled_back == ["cp_iter2"]

    # Paused state: Resume enabled, Pause disabled, Stop enabled
    widget.set_workflow_state(_build_sample_state(phase=WorkflowPhase.PAUSED))
    assert not widget.pause_button.isEnabled()
    assert widget.resume_button.isEnabled()
    assert widget.cancel_button.isEnabled()
    assert widget.attach_reference_button.isEnabled()

    widget.resume_button.click()
    assert len(resumed) == 1

    # Completed state: Pause/Resume/Stop disabled, + Reference remains enabled
    widget.set_workflow_state(
        _build_sample_state(
            phase=WorkflowPhase.COMPLETED,
            terminal_status=WorkflowTerminalStatus.ACCEPTED,
        )
    )
    assert not widget.pause_button.isEnabled()
    assert not widget.resume_button.isEnabled()
    assert not widget.cancel_button.isEnabled()
    assert widget.attach_reference_button.isEnabled()


def test_theme_mode_switching_light_and_dark() -> None:
    _ensure_qapp()
    widget = MissionInspectorWidget(theme="dark")
    widget.set_workflow_state(_build_sample_state())

    assert str(widget.theme_mode) == "dark"
    assert DARK_PALETTE.bg_surface in widget.styleSheet()

    widget.set_theme_mode("light")
    assert str(widget.theme_mode) == "light"
    assert LIGHT_PALETTE.bg_surface in widget.styleSheet()
    assert LIGHT_PALETTE.status_approval_bg in widget.styleSheet()

    widget.set_theme_mode("dark")
    assert str(widget.theme_mode) == "dark"
    assert DARK_PALETTE.bg_surface in widget.styleSheet()
    assert DARK_PALETTE.status_approval_bg in widget.styleSheet()

    with pytest.raises(ValueError, match="Unsupported theme"):
        widget.set_theme_mode("sepia")  # type: ignore[arg-type]
