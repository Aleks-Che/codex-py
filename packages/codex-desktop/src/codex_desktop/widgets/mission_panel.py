"""Native PySide6 Mission Inspector widget for Long-Horizon workflows."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from codex_desktop.i18n import tr
from codex_desktop.theme import THEME_PALETTES, ThemeName, ThemePalette
from codex_desktop.widgets.file_preview import (
    FilePreviewRequest,
    file_link_html,
    local_path_from_link,
)
from codex_protocol import (
    EvaluationVerdict,
    MilestoneStatus,
    ReviewIssue,
    WorkflowCheckpointRecord,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkflowTerminalStatus,
)

_MILESTONE_ICONS: dict[MilestoneStatus, str] = {
    MilestoneStatus.PASSED: "✓",
    MilestoneStatus.IN_PROGRESS: "▶",
    MilestoneStatus.FAILED: "✖",
    MilestoneStatus.BLOCKED: "⛔",
    MilestoneStatus.PENDING: "○",
}

_ACTIVE_RUNNING_PHASES: frozenset[WorkflowPhase] = frozenset(
    {
        WorkflowPhase.PLANNING,
        WorkflowPhase.EXECUTING,
        WorkflowPhase.VERIFYING,
        WorkflowPhase.EVALUATING,
    }
)

_STOPPABLE_PHASES: frozenset[WorkflowPhase] = _ACTIVE_RUNNING_PHASES | frozenset(
    {
        WorkflowPhase.PAUSED,
        WorkflowPhase.AWAITING_APPROVAL,
    }
)


def _repolish(widget: QWidget) -> None:
    """Re-apply Qt stylesheet rules after a dynamic property changes."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


def _format_score(score: float) -> str:
    """Format a 0..100 score cleanly without redundant trailing decimals."""
    if score.is_integer():
        return str(int(score))
    return f"{score:.1f}"


def _phase_status_token(phase: WorkflowPhase) -> str:
    if phase in _ACTIVE_RUNNING_PHASES:
        return "running"
    if phase in {WorkflowPhase.AWAITING_APPROVAL, WorkflowPhase.PAUSED}:
        return "needs_approval"
    if phase is WorkflowPhase.COMPLETED:
        return "success"
    if phase is WorkflowPhase.FAILED:
        return "error"
    return "idle"


def _terminal_status_token(status: WorkflowTerminalStatus) -> str:
    if status is WorkflowTerminalStatus.IN_PROGRESS:
        return "running"
    if status is WorkflowTerminalStatus.ACCEPTED:
        return "success"
    if status in {
        WorkflowTerminalStatus.BLOCKED,
        WorkflowTerminalStatus.BUDGET_EXCEEDED,
        WorkflowTerminalStatus.STAGNATED,
    }:
        return "needs_approval"
    return "error"


def _format_active_model(state: WorkflowState) -> str:
    role = (state.active_role or "").strip()
    provider = (state.active_provider or "").strip()
    model = (state.active_model or "").strip()

    target = ""
    if provider and model:
        target = f"{provider} / {model}"
    elif model:
        target = model
    elif provider:
        target = provider

    if role and target:
        return tr("mission.active_role_target", role=role, target=target)
    if role:
        return tr("mission.active_single", value=role)
    if target:
        return tr("mission.active_single", value=target)
    return tr("mission.active_none")


def _format_milestone_text(ms: WorkflowMilestone) -> str:
    icon = _MILESTONE_ICONS.get(ms.status, "○")
    text = tr(
        "mission.milestone_entry",
        icon=icon,
        id=ms.id,
        title=ms.title,
        role=ms.assigned_role,
        attempts=ms.attempts,
    )
    if ms.score is not None:
        return f"{text} · {_format_score(ms.score)}/100"
    return text


def _format_milestone_tooltip(ms: WorkflowMilestone) -> str:
    parts: list[str] = [f"[{ms.id}] {ms.title}"]
    if ms.description:
        parts.append(ms.description)
    if ms.acceptance_criteria:
        criteria = "\n".join(f"• {item}" for item in ms.acceptance_criteria)
        parts.append(f"{tr('mission.milestone.acceptance_criteria')}\n{criteria}")
    if ms.verify_commands:
        commands = "\n".join(f"$ {cmd}" for cmd in ms.verify_commands)
        parts.append(f"{tr('mission.milestone.verify_commands')}\n{commands}")
    if ms.notes:
        parts.append(tr("mission.milestone.notes", notes=ms.notes))
    return "\n\n".join(parts)


def _format_review_summary(verdict: EvaluationVerdict) -> str:
    parts: list[str] = [verdict.verdict, f"{_format_score(verdict.score)}/100"]
    if verdict.evaluator_provider and verdict.evaluator_model:
        parts.append(f"{verdict.evaluator_provider} / {verdict.evaluator_model}")
    elif verdict.evaluator_model:
        parts.append(verdict.evaluator_model)
    elif verdict.evaluator_provider:
        parts.append(verdict.evaluator_provider)
    header = " · ".join(parts)
    if verdict.summary:
        return f"{header} — {verdict.summary}"
    return header


def _format_issue_text(issue: ReviewIssue) -> str:
    severity = issue.severity.upper()
    if issue.criterion:
        return f"[{severity}] {issue.id} ({issue.criterion}): {issue.problem}"
    return f"[{severity}] {issue.id}: {issue.problem}"


def _format_issue_tooltip(issue: ReviewIssue) -> str:
    parts: list[str] = [f"[{issue.severity.upper()}] {issue.id}: {issue.problem}"]
    if issue.criterion:
        parts.append(tr("mission.issue.criterion", value=issue.criterion))
    if issue.expected:
        parts.append(tr("mission.issue.expected", value=issue.expected))
    if issue.actual:
        parts.append(tr("mission.issue.actual", value=issue.actual))
    if issue.verification:
        parts.append(tr("mission.issue.verification", value=issue.verification))
    return "\n".join(parts)


def _format_checkpoint_text(cp: WorkflowCheckpointRecord, best_checkpoint_id: str | None) -> str:
    is_best = best_checkpoint_id is not None and cp.checkpoint_id == best_checkpoint_id
    prefix = tr("mission.checkpoint.best_prefix") if is_best else ""
    milestone = cp.milestone_id or tr("mission.checkpoint.global")
    score_text = _format_score(cp.score) if cp.score is not None else "—"
    return tr(
        "mission.checkpoint.entry",
        prefix=prefix,
        iteration=cp.iteration,
        milestone=milestone,
        score=score_text,
    )


def _format_checkpoint_tooltip(cp: WorkflowCheckpointRecord, best_checkpoint_id: str | None) -> str:
    parts: list[str] = [tr("mission.checkpoint.id", id=cp.checkpoint_id)]
    if best_checkpoint_id is not None and cp.checkpoint_id == best_checkpoint_id:
        parts.append(tr("mission.checkpoint.best_status"))
    parts.append(tr("mission.checkpoint.iteration", iteration=cp.iteration))
    milestone_label = cp.milestone_id or tr("mission.checkpoint.global")
    parts.append(tr("mission.checkpoint.milestone", milestone=milestone_label))
    if cp.score is not None:
        parts.append(tr("mission.checkpoint.score", score=_format_score(cp.score)))
    if cp.summary:
        parts.append(tr("mission.checkpoint.summary", summary=cp.summary))
    return "\n".join(parts)


def _format_refs_artifacts(references: list[str], artifacts: list[str]) -> str:
    none_text = tr("common.none")
    ref_summary = (
        ", ".join(file_link_html(path) for path in references) if references else none_text
    )
    art_summary = (
        ", ".join(file_link_html(path) for path in artifacts) if artifacts else none_text
    )
    return tr(
        "mission.refs_artifacts_body",
        ref_count=len(references),
        refs=ref_summary,
        art_count=len(artifacts),
        arts=art_summary,
    )


def _render_panel_qss(p: ThemePalette) -> str:
    return f"""
QWidget#missionPanel,
QScrollArea#missionScrollArea,
QWidget#missionScrollContent {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
}}

QLabel#missionEmptyState {{
    color: {p.fg_muted};
    background: transparent;
    padding: 24px 16px;
    font-size: 12.5px;
}}

QFrame#missionHeaderCard,
QFrame#missionMilestonesCard,
QFrame#missionReviewCard,
QFrame#missionCheckpointsCard,
QFrame#missionRefsArtifactsCard {{
    background-color: {p.bg_elevated};
    border: 1px solid {p.border_subtle};
    border-radius: 8px;
}}

QLabel#missionGoalLabel {{
    color: {p.fg_primary};
    font-size: 13px;
    font-weight: 700;
}}

QLabel#missionSectionTitle {{
    color: {p.fg_primary};
    font-size: 12px;
    font-weight: 600;
}}

QLabel#missionStrategyLabel,
QLabel#missionActiveModelLabel,
QLabel#missionRefsArtifactsLabel {{
    color: {p.fg_secondary};
    font-size: 11.5px;
}}

QLabel#missionIterationLabel {{
    color: {p.fg_muted};
    font-family: "Cascadia Code", "JetBrains Mono", "Consolas", "SF Mono", monospace;
    font-size: 11px;
    font-weight: 600;
}}

QLabel#missionReviewSummary {{
    color: {p.fg_primary};
    font-size: 12px;
}}

QLabel#missionFailoverBanner {{
    background-color: {p.status_approval_bg};
    color: {p.status_approval_fg};
    border: 1px solid {p.status_approval_fg};
    border-radius: 6px;
    padding: 6px 8px;
    font-size: 11.5px;
    font-weight: 600;
}}

QLabel[badge="true"] {{
    border-radius: 9px;
    padding: 2px 8px;
    font-size: 11px;
    font-weight: 600;
    background-color: {p.status_idle_bg};
    color: {p.status_idle_fg};
    border: 1px solid {p.border_subtle};
}}

QLabel[badge="true"][status="idle"] {{
    background-color: {p.status_idle_bg};
    color: {p.status_idle_fg};
    border: 1px solid {p.border_subtle};
}}

QLabel[badge="true"][status="running"] {{
    background-color: {p.status_running_bg};
    color: {p.status_running_fg};
    border: 1px solid {p.status_running_fg};
}}

QLabel[badge="true"][status="needs_approval"] {{
    background-color: {p.status_approval_bg};
    color: {p.status_approval_fg};
    border: 1px solid {p.status_approval_fg};
}}

QLabel[badge="true"][status="error"] {{
    background-color: {p.status_error_bg};
    color: {p.status_error_fg};
    border: 1px solid {p.status_error_fg};
}}

QLabel[badge="true"][status="success"] {{
    background-color: {p.bg_surface};
    color: {p.diff_add_fg};
    border: 1px solid {p.diff_add_fg};
}}

QListWidget#missionMilestonesList,
QListWidget#missionIssuesList,
QListWidget#missionCheckpointsList {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    outline: none;
    padding: 3px;
}}

QListWidget#missionMilestonesList::item,
QListWidget#missionIssuesList::item,
QListWidget#missionCheckpointsList::item {{
    padding: 5px 7px;
    border-radius: 4px;
    margin: 1px 0px;
}}

QListWidget#missionMilestonesList::item:hover,
QListWidget#missionIssuesList::item:hover,
QListWidget#missionCheckpointsList::item:hover {{
    background-color: {p.bg_hover};
}}

QListWidget#missionMilestonesList::item:selected,
QListWidget#missionIssuesList::item:selected,
QListWidget#missionCheckpointsList::item:selected {{
    background-color: {p.bg_selected};
    color: {p.fg_primary};
}}

QPushButton#missionPauseButton,
QPushButton#missionResumeButton,
QPushButton#missionAttachRefButton,
QPushButton#missionRollbackButton {{
    background-color: {p.bg_surface};
    color: {p.fg_primary};
    border: 1px solid {p.border_subtle};
    border-radius: 6px;
    padding: 4px 10px;
    font-size: 11.5px;
    font-weight: 500;
}}

QPushButton#missionPauseButton:hover,
QPushButton#missionResumeButton:hover,
QPushButton#missionAttachRefButton:hover,
QPushButton#missionRollbackButton:hover {{
    background-color: {p.bg_hover};
    border-color: {p.border_strong};
}}

QPushButton#missionPauseButton:disabled,
QPushButton#missionResumeButton:disabled,
QPushButton#missionAttachRefButton:disabled,
QPushButton#missionRollbackButton:disabled {{
    color: {p.fg_muted};
    border-color: {p.border_subtle};
    background-color: {p.bg_elevated};
}}

QPushButton[role="danger"] {{
    background-color: {p.decline_bg};
    color: {p.accent_on_primary};
    border: 1px solid {p.decline_bg};
    border-radius: 6px;
    padding: 4px 10px;
    font-size: 11.5px;
    font-weight: 600;
}}

QPushButton[role="danger"]:hover {{
    background-color: {p.decline_hover};
    border-color: {p.decline_hover};
}}

QPushButton[role="danger"]:disabled {{
    background-color: {p.bg_elevated};
    color: {p.fg_muted};
    border: 1px solid {p.border_subtle};
}}
"""


class MissionInspectorWidget(QWidget):
    """Scrollable native PySide6 Mission Inspector for Long-Horizon workflows."""

    pause_requested = Signal()
    resume_requested = Signal()
    cancel_requested = Signal()
    rollback_requested = Signal(str)
    attach_reference_requested = Signal()
    file_preview_requested = Signal(object)

    def __init__(self, parent: QWidget | None = None, *, theme: ThemeName = "dark") -> None:
        super().__init__(parent)
        self.setObjectName("missionPanel")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        self._theme: ThemeName = theme
        self._state: WorkflowState | None = None

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. Empty State Label
        self._empty_label = QLabel(tr("mission.empty_state"), self)
        self._empty_label.setObjectName("missionEmptyState")
        self._empty_label.setWordWrap(True)
        self._empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_label.setProperty("muted", True)
        root_layout.addWidget(self._empty_label, stretch=1)

        # Scrollable Mission Body
        self._scroll_area = QScrollArea(self)
        self._scroll_area.setObjectName("missionScrollArea")
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._scroll_content = QWidget(self._scroll_area)
        self._scroll_content.setObjectName("missionScrollContent")
        self._scroll_content.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        content_layout = QVBoxLayout(self._scroll_content)
        content_layout.setContentsMargins(8, 8, 8, 8)
        content_layout.setSpacing(8)

        # 2. Mission Header Card
        self._header_card = QFrame(self._scroll_content)
        self._header_card.setObjectName("missionHeaderCard")
        self._header_card.setProperty("card", True)
        header_layout = QVBoxLayout(self._header_card)
        header_layout.setContentsMargins(10, 10, 10, 10)
        header_layout.setSpacing(6)

        self._goal_label = QLabel("", self._header_card)
        self._goal_label.setObjectName("missionGoalLabel")
        self._goal_label.setWordWrap(True)
        header_layout.addWidget(self._goal_label)

        badge_row = QHBoxLayout()
        badge_row.setContentsMargins(0, 0, 0, 0)
        badge_row.setSpacing(6)

        self._phase_badge = QLabel("", self._header_card)
        self._phase_badge.setObjectName("missionPhaseBadge")
        self._phase_badge.setProperty("badge", True)
        self._phase_badge.setProperty("status", "idle")
        badge_row.addWidget(self._phase_badge)

        self._status_badge = QLabel("", self._header_card)
        self._status_badge.setObjectName("missionStatusBadge")
        self._status_badge.setProperty("badge", True)
        self._status_badge.setProperty("status", "idle")
        badge_row.addWidget(self._status_badge)

        self._iteration_label = QLabel("", self._header_card)
        self._iteration_label.setObjectName("missionIterationLabel")
        self._iteration_label.setProperty("muted", True)
        badge_row.addWidget(self._iteration_label)
        badge_row.addStretch(1)
        header_layout.addLayout(badge_row)

        self._strategy_label = QLabel("", self._header_card)
        self._strategy_label.setObjectName("missionStrategyLabel")
        self._strategy_label.setWordWrap(True)
        self._strategy_label.setProperty("secondary", True)
        header_layout.addWidget(self._strategy_label)

        self._active_model_label = QLabel("", self._header_card)
        self._active_model_label.setObjectName("missionActiveModelLabel")
        self._active_model_label.setWordWrap(True)
        self._active_model_label.setProperty("secondary", True)
        header_layout.addWidget(self._active_model_label)

        self._failover_label = QLabel("", self._header_card)
        self._failover_label.setObjectName("missionFailoverBanner")
        self._failover_label.setWordWrap(True)
        self._failover_label.hide()
        header_layout.addWidget(self._failover_label)

        controls_row = QHBoxLayout()
        controls_row.setContentsMargins(0, 2, 0, 0)
        controls_row.setSpacing(6)

        self._pause_btn = QPushButton(tr("mission.pause_btn"), self._header_card)
        self._pause_btn.setObjectName("missionPauseButton")
        self._pause_btn.setToolTip(tr("mission.pause_tooltip"))
        self._pause_btn.clicked.connect(self.pause_requested.emit)
        controls_row.addWidget(self._pause_btn)

        self._resume_btn = QPushButton(tr("mission.resume_btn"), self._header_card)
        self._resume_btn.setObjectName("missionResumeButton")
        self._resume_btn.setToolTip(tr("mission.resume_tooltip"))
        self._resume_btn.clicked.connect(self.resume_requested.emit)
        controls_row.addWidget(self._resume_btn)

        self._cancel_btn = QPushButton(tr("mission.stop_btn"), self._header_card)
        self._cancel_btn.setObjectName("missionCancelButton")
        self._cancel_btn.setProperty("role", "danger")
        self._cancel_btn.setToolTip(tr("mission.stop_tooltip"))
        self._cancel_btn.clicked.connect(self.cancel_requested.emit)
        controls_row.addWidget(self._cancel_btn)

        controls_row.addStretch(1)

        self._attach_ref_btn = QPushButton(tr("mission.attach_ref_btn"), self._header_card)
        self._attach_ref_btn.setObjectName("missionAttachRefButton")
        self._attach_ref_btn.setToolTip(tr("mission.attach_ref_tooltip"))
        self._attach_ref_btn.clicked.connect(self.attach_reference_requested.emit)
        controls_row.addWidget(self._attach_ref_btn)

        header_layout.addLayout(controls_row)
        content_layout.addWidget(self._header_card)

        # 3. Milestones (PLAN.json) Section
        milestones_card = QFrame(self._scroll_content)
        milestones_card.setObjectName("missionMilestonesCard")
        milestones_card.setProperty("card", True)
        milestones_layout = QVBoxLayout(milestones_card)
        milestones_layout.setContentsMargins(10, 8, 10, 10)
        milestones_layout.setSpacing(6)

        self._milestones_header_label = QLabel(
            tr("mission.milestones_header", passed=0, total=0), milestones_card
        )
        self._milestones_header_label.setObjectName("missionSectionTitle")
        self._milestones_header_label.setToolTip(tr("mission.milestones_tooltip"))
        milestones_layout.addWidget(self._milestones_header_label)

        self._milestones_list = QListWidget(milestones_card)
        self._milestones_list.setObjectName("missionMilestonesList")
        self._milestones_list.setWordWrap(True)
        self._milestones_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._milestones_list.setMinimumHeight(88)
        self._milestones_list.setMaximumHeight(220)
        milestones_layout.addWidget(self._milestones_list)
        content_layout.addWidget(milestones_card)

        # 4. Evaluator Verdicts (REVIEW.json) Section
        review_card = QFrame(self._scroll_content)
        review_card.setObjectName("missionReviewCard")
        review_card.setProperty("card", True)
        review_layout = QVBoxLayout(review_card)
        review_layout.setContentsMargins(10, 8, 10, 10)
        review_layout.setSpacing(6)

        self._review_title_label = QLabel(tr("mission.reviews_title"), review_card)
        self._review_title_label.setObjectName("missionSectionTitle")
        review_layout.addWidget(self._review_title_label)

        self._review_summary_label = QLabel(tr("mission.reviews_empty"), review_card)
        self._review_summary_label.setObjectName("missionReviewSummary")
        self._review_summary_label.setWordWrap(True)
        review_layout.addWidget(self._review_summary_label)

        self._issues_list = QListWidget(review_card)
        self._issues_list.setObjectName("missionIssuesList")
        self._issues_list.setWordWrap(True)
        self._issues_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._issues_list.setMinimumHeight(72)
        self._issues_list.setMaximumHeight(180)
        review_layout.addWidget(self._issues_list)
        content_layout.addWidget(review_card)

        # 5. Checkpoints (Best-of-N Rollback) Section
        checkpoints_card = QFrame(self._scroll_content)
        checkpoints_card.setObjectName("missionCheckpointsCard")
        checkpoints_card.setProperty("card", True)
        checkpoints_layout = QVBoxLayout(checkpoints_card)
        checkpoints_layout.setContentsMargins(10, 8, 10, 10)
        checkpoints_layout.setSpacing(6)

        cp_header = QHBoxLayout()
        cp_header.setContentsMargins(0, 0, 0, 0)
        cp_header.setSpacing(6)

        self._checkpoints_title_label = QLabel(tr("mission.checkpoints_title"), checkpoints_card)
        self._checkpoints_title_label.setObjectName("missionSectionTitle")
        cp_header.addWidget(self._checkpoints_title_label)
        cp_header.addStretch(1)
        checkpoints_layout.addLayout(cp_header)

        self._checkpoints_list = QListWidget(checkpoints_card)
        self._checkpoints_list.setObjectName("missionCheckpointsList")
        self._checkpoints_list.setWordWrap(True)
        self._checkpoints_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._checkpoints_list.setMinimumHeight(72)
        self._checkpoints_list.setMaximumHeight(160)
        self._checkpoints_list.currentItemChanged.connect(self._on_checkpoint_selection_changed)
        self._checkpoints_list.itemSelectionChanged.connect(self._sync_rollback_button)
        checkpoints_layout.addWidget(self._checkpoints_list)

        cp_actions = QHBoxLayout()
        cp_actions.setContentsMargins(0, 0, 0, 0)
        cp_actions.addStretch(1)

        self._rollback_btn = QPushButton(tr("mission.rollback_btn"), checkpoints_card)
        self._rollback_btn.setObjectName("missionRollbackButton")
        self._rollback_btn.setEnabled(False)
        self._rollback_btn.setToolTip(tr("mission.rollback_tooltip"))
        self._rollback_btn.clicked.connect(self._on_rollback_clicked)
        cp_actions.addWidget(self._rollback_btn)
        checkpoints_layout.addLayout(cp_actions)
        content_layout.addWidget(checkpoints_card)

        # 6. References & Artifacts Section
        refs_card = QFrame(self._scroll_content)
        refs_card.setObjectName("missionRefsArtifactsCard")
        refs_card.setProperty("card", True)
        refs_layout = QVBoxLayout(refs_card)
        refs_layout.setContentsMargins(10, 8, 10, 10)
        refs_layout.setSpacing(4)

        self._refs_title_label = QLabel(tr("mission.refs_artifacts_title"), refs_card)
        self._refs_title_label.setObjectName("missionSectionTitle")
        refs_layout.addWidget(self._refs_title_label)

        self._refs_artifacts_label = QLabel("", refs_card)
        self._refs_artifacts_label.setObjectName("missionRefsArtifactsLabel")
        self._refs_artifacts_label.setWordWrap(True)
        self._refs_artifacts_label.setProperty("secondary", True)
        self._refs_artifacts_label.setTextFormat(Qt.TextFormat.RichText)
        self._refs_artifacts_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
        )
        self._refs_artifacts_label.setOpenExternalLinks(False)
        self._refs_artifacts_label.linkActivated.connect(self._on_reference_link_activated)
        refs_layout.addWidget(self._refs_artifacts_label)
        content_layout.addWidget(refs_card)

        content_layout.addStretch(1)

        self._scroll_area.setWidget(self._scroll_content)
        root_layout.addWidget(self._scroll_area, stretch=1)

        self.set_theme_mode(theme)
        self.set_workflow_state(None)

    # --- Public Properties ---

    @property
    def workflow_state(self) -> WorkflowState | None:
        return self._state

    @property
    def theme_mode(self) -> ThemeName:
        return self._theme

    @property
    def phase_text(self) -> str:
        return self._phase_badge.text()

    @property
    def status_text(self) -> str:
        return self._status_badge.text()

    @property
    def failover_text(self) -> str:
        return self._failover_label.text()

    @property
    def empty_label(self) -> QLabel:
        return self._empty_label

    @property
    def goal_label(self) -> QLabel:
        return self._goal_label

    @property
    def iteration_label(self) -> QLabel:
        return self._iteration_label

    @property
    def strategy_label(self) -> QLabel:
        return self._strategy_label

    @property
    def active_model_label(self) -> QLabel:
        return self._active_model_label

    @property
    def failover_label(self) -> QLabel:
        return self._failover_label

    @property
    def milestones_header_label(self) -> QLabel:
        return self._milestones_header_label

    @property
    def milestones_list(self) -> QListWidget:
        return self._milestones_list

    @property
    def review_summary_label(self) -> QLabel:
        return self._review_summary_label

    @property
    def issues_list(self) -> QListWidget:
        return self._issues_list

    @property
    def checkpoints_list(self) -> QListWidget:
        return self._checkpoints_list

    @property
    def refs_artifacts_label(self) -> QLabel:
        return self._refs_artifacts_label

    @property
    def pause_button(self) -> QPushButton:
        return self._pause_btn

    @property
    def resume_button(self) -> QPushButton:
        return self._resume_btn

    @property
    def cancel_button(self) -> QPushButton:
        return self._cancel_btn

    @property
    def rollback_button(self) -> QPushButton:
        return self._rollback_btn

    @property
    def attach_reference_button(self) -> QPushButton:
        return self._attach_ref_btn

    # --- Public Methods ---

    def retranslate_ui(self) -> None:
        """Refresh all user-facing strings for the active desktop UI language."""
        self._empty_label.setText(tr("mission.empty_state"))
        self._pause_btn.setText(tr("mission.pause_btn"))
        self._pause_btn.setToolTip(tr("mission.pause_tooltip"))
        self._resume_btn.setText(tr("mission.resume_btn"))
        self._resume_btn.setToolTip(tr("mission.resume_tooltip"))
        self._cancel_btn.setText(tr("mission.stop_btn"))
        self._cancel_btn.setToolTip(tr("mission.stop_tooltip"))
        self._attach_ref_btn.setText(tr("mission.attach_ref_btn"))
        self._attach_ref_btn.setToolTip(tr("mission.attach_ref_tooltip"))
        self._milestones_header_label.setToolTip(tr("mission.milestones_tooltip"))
        self._review_title_label.setText(tr("mission.reviews_title"))
        self._checkpoints_title_label.setText(tr("mission.checkpoints_title"))
        self._rollback_btn.setText(tr("mission.rollback_btn"))
        self._rollback_btn.setToolTip(tr("mission.rollback_tooltip"))
        self._refs_title_label.setText(tr("mission.refs_artifacts_title"))
        self.set_workflow_state(self._state)

    def set_theme_mode(self, theme: ThemeName) -> None:
        """Apply dark or light palette colors cleanly across cards, banners, and list items."""
        palette = THEME_PALETTES.get(theme)
        if palette is None:
            raise ValueError(f"Unsupported theme: {theme!r}. Expected 'dark' or 'light'.")
        self._theme = theme
        self.setStyleSheet(_render_panel_qss(palette))
        _repolish(self._phase_badge)
        _repolish(self._status_badge)
        _repolish(self._failover_label)
        if self._state is not None:
            self._apply_list_item_colors(palette)
        self.update()

    def set_workflow_state(self, state: WorkflowState | None) -> None:
        """Render a WorkflowState snapshot or revert to the empty placeholder view."""
        self._state = state
        if state is None:
            self._render_empty_state()
            return

        self._empty_label.hide()
        self._scroll_area.show()

        palette = THEME_PALETTES[self._theme]
        self._render_header(state)
        self._render_milestones(state, palette)
        self._render_reviews(state, palette)
        self._render_checkpoints(state, palette)
        self._render_refs_artifacts(state)

    # --- Private Rendering Helpers ---

    def _render_empty_state(self) -> None:
        self._scroll_area.hide()
        self._empty_label.show()

        self._goal_label.setText("")
        self._phase_badge.setText("")
        self._phase_badge.setProperty("status", "idle")
        _repolish(self._phase_badge)

        self._status_badge.setText("")
        self._status_badge.setProperty("status", "idle")
        _repolish(self._status_badge)

        self._iteration_label.setText("")
        self._strategy_label.setText("")
        self._active_model_label.setText("")
        self._failover_label.setText("")
        self._failover_label.setToolTip("")
        self._failover_label.hide()

        self._milestones_header_label.setText(tr("mission.milestones_header", passed=0, total=0))
        self._milestones_list.clear()
        self._review_summary_label.setText(tr("mission.reviews_empty"))
        self._issues_list.clear()
        self._checkpoints_list.clear()
        self._refs_artifacts_label.setText("")
        self._refs_artifacts_label.setToolTip("")

        self._pause_btn.setEnabled(False)
        self._resume_btn.setEnabled(False)
        self._cancel_btn.setEnabled(False)
        self._attach_ref_btn.setEnabled(False)
        self._rollback_btn.setEnabled(False)

    def _render_header(self, state: WorkflowState) -> None:
        goal_text = state.goal.strip() or tr("mission.untitled_goal")
        self._goal_label.setText(goal_text)

        phase_label = state.phase.value.replace("_", " ").upper()
        self._phase_badge.setText(phase_label)
        self._phase_badge.setProperty("status", _phase_status_token(state.phase))
        _repolish(self._phase_badge)

        status_label = state.terminal_status.value.replace("_", " ").upper()
        self._status_badge.setText(status_label)
        self._status_badge.setProperty("status", _terminal_status_token(state.terminal_status))
        _repolish(self._status_badge)

        self._iteration_label.setText(
            tr("mission.iteration", current=state.iteration, max=state.config.max_iterations)
        )
        self._strategy_label.setText(
            tr(
                "mission.strategy_line",
                strategy=state.config.context_strategy.value,
                policy=state.config.supervisor_fix_policy.value,
            )
        )
        self._active_model_label.setText(_format_active_model(state))

        if state.failover_notices:
            latest = state.failover_notices[-1]
            count = len(state.failover_notices)
            self._failover_label.setText(
                tr("mission.failover_banner", count=count, latest=latest)
            )
            self._failover_label.setToolTip("\n".join(state.failover_notices))
            self._failover_label.show()
        else:
            self._failover_label.setText("")
            self._failover_label.setToolTip("")
            self._failover_label.hide()

        is_in_progress = state.terminal_status is WorkflowTerminalStatus.IN_PROGRESS
        self._pause_btn.setEnabled(is_in_progress and state.phase in _ACTIVE_RUNNING_PHASES)
        self._resume_btn.setEnabled(state.phase is WorkflowPhase.PAUSED)
        self._cancel_btn.setEnabled(is_in_progress and state.phase in _STOPPABLE_PHASES)
        self._attach_ref_btn.setEnabled(True)

    def _render_milestones(self, state: WorkflowState, palette: ThemePalette) -> None:
        total = len(state.milestones)
        passed = sum(
            1 for ms in state.milestones if ms.status is MilestoneStatus.PASSED or ms.passes
        )
        self._milestones_header_label.setText(
            tr("mission.milestones_header", passed=passed, total=total)
        )

        self._milestones_list.clear()
        for ms in state.milestones:
            item = QListWidgetItem(_format_milestone_text(ms))
            item.setData(Qt.ItemDataRole.UserRole, ms.id)
            item.setData(Qt.ItemDataRole.UserRole + 1, ms.status.value)
            item.setToolTip(_format_milestone_tooltip(ms))
            item.setForeground(self._milestone_brush(ms.status, palette))
            self._milestones_list.addItem(item)

    def _render_reviews(self, state: WorkflowState, palette: ThemePalette) -> None:
        self._issues_list.clear()
        if not state.reviews:
            self._review_summary_label.setText(tr("mission.reviews_empty"))
            return

        latest = state.reviews[-1]
        self._review_summary_label.setText(_format_review_summary(latest))
        for issue in latest.issues:
            item = QListWidgetItem(_format_issue_text(issue))
            item.setData(Qt.ItemDataRole.UserRole, issue.id)
            item.setData(Qt.ItemDataRole.UserRole + 1, issue.severity)
            item.setToolTip(_format_issue_tooltip(issue))
            item.setForeground(self._issue_brush(issue.severity, palette))
            self._issues_list.addItem(item)

    def _render_checkpoints(self, state: WorkflowState, palette: ThemePalette) -> None:
        previous_cp_id = self._selected_checkpoint_id()
        self._checkpoints_list.blockSignals(True)
        try:
            self._checkpoints_list.clear()
            restore_row: int | None = None
            for idx, cp in enumerate(state.checkpoints):
                is_best = (
                    state.best_checkpoint_id is not None
                    and cp.checkpoint_id == state.best_checkpoint_id
                )
                item = QListWidgetItem(_format_checkpoint_text(cp, state.best_checkpoint_id))
                item.setData(Qt.ItemDataRole.UserRole, cp.checkpoint_id)
                item.setData(Qt.ItemDataRole.UserRole + 1, is_best)
                item.setToolTip(_format_checkpoint_tooltip(cp, state.best_checkpoint_id))
                item.setForeground(self._checkpoint_brush(is_best, palette))
                self._checkpoints_list.addItem(item)
                if previous_cp_id is not None and cp.checkpoint_id == previous_cp_id:
                    restore_row = idx
            if restore_row is not None:
                self._checkpoints_list.setCurrentRow(restore_row)
        finally:
            self._checkpoints_list.blockSignals(False)

        self._sync_rollback_button()

    def _on_reference_link_activated(self, link: str) -> None:
        path = local_path_from_link(link)
        if path:
            self.file_preview_requested.emit(FilePreviewRequest(path=path))

    def _render_refs_artifacts(self, state: WorkflowState) -> None:
        self._refs_artifacts_label.setText(
            _format_refs_artifacts(state.references, state.artifacts)
        )
        tooltip_parts: list[str] = []
        if state.references:
            tooltip_parts.append(
                f"{tr('mission.tooltip.references')}\n" + "\n".join(state.references)
            )
        if state.artifacts:
            tooltip_parts.append(
                f"{tr('mission.tooltip.artifacts')}\n" + "\n".join(state.artifacts)
            )
        self._refs_artifacts_label.setToolTip("\n\n".join(tooltip_parts))

    def _apply_list_item_colors(self, palette: ThemePalette) -> None:
        for idx in range(self._milestones_list.count()):
            item = self._milestones_list.item(idx)
            if item is None:
                continue
            raw_status = item.data(Qt.ItemDataRole.UserRole + 1)
            try:
                status = MilestoneStatus(str(raw_status))
            except ValueError:
                status = MilestoneStatus.PENDING
            item.setForeground(self._milestone_brush(status, palette))

        for idx in range(self._issues_list.count()):
            item = self._issues_list.item(idx)
            if item is None:
                continue
            severity = str(item.data(Qt.ItemDataRole.UserRole + 1) or "major")
            item.setForeground(self._issue_brush(severity, palette))

        for idx in range(self._checkpoints_list.count()):
            item = self._checkpoints_list.item(idx)
            if item is None:
                continue
            is_best = bool(item.data(Qt.ItemDataRole.UserRole + 1))
            item.setForeground(self._checkpoint_brush(is_best, palette))

    @staticmethod
    def _milestone_brush(status: MilestoneStatus, palette: ThemePalette) -> QBrush:
        if status is MilestoneStatus.PASSED:
            return QBrush(QColor(palette.diff_add_fg))
        if status is MilestoneStatus.IN_PROGRESS:
            return QBrush(QColor(palette.status_running_fg))
        if status is MilestoneStatus.FAILED:
            return QBrush(QColor(palette.status_error_fg))
        if status is MilestoneStatus.BLOCKED:
            return QBrush(QColor(palette.status_approval_fg))
        return QBrush(QColor(palette.fg_secondary))

    @staticmethod
    def _issue_brush(severity: str, palette: ThemePalette) -> QBrush:
        lowered = severity.lower()
        if lowered == "critical":
            return QBrush(QColor(palette.status_error_fg))
        if lowered == "major":
            return QBrush(QColor(palette.status_approval_fg))
        return QBrush(QColor(palette.fg_secondary))

    @staticmethod
    def _checkpoint_brush(is_best: bool, palette: ThemePalette) -> QBrush:
        if is_best:
            return QBrush(QColor(palette.diff_add_fg))
        return QBrush(QColor(palette.fg_primary))

    # --- Selection & Signal Handlers ---

    def _selected_checkpoint_id(self) -> str | None:
        current = self._checkpoints_list.currentItem()
        if current is None:
            return None
        cp_id = current.data(Qt.ItemDataRole.UserRole)
        if isinstance(cp_id, str) and cp_id:
            return cp_id
        return None

    def _sync_rollback_button(self) -> None:
        has_selection = self._state is not None and self._selected_checkpoint_id() is not None
        self._rollback_btn.setEnabled(has_selection)

    def _on_checkpoint_selection_changed(
        self,
        _current: QListWidgetItem | None,
        _previous: QListWidgetItem | None,
    ) -> None:
        self._sync_rollback_button()

    def _on_rollback_clicked(self) -> None:
        checkpoint_id = self._selected_checkpoint_id()
        if checkpoint_id is not None:
            self.rollback_requested.emit(checkpoint_id)
