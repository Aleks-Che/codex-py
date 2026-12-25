"""Core domain models: Thread, Turn, InputItem, and ThreadItem union."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

from codex_protocol.security import ToolExecutionStatus


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:12]}"


class WorkMode(StrEnum):
    """Agent execution mode for a turn."""

    DEFAULT = "default"
    PLAN = "plan"
    GOAL = "goal"
    REVIEW = "review"
    WORKFLOW = "workflow"


class WorkflowContextStrategy(StrEnum):
    """Context lifecycle strategy across workflow iterations."""

    CONTINUOUS = "continuous"
    RALPH_LOOP = "ralph_loop"
    HIERARCHICAL_SUPERVISOR = "hierarchical_supervisor"


class SupervisorFixPolicy(StrEnum):
    """How a supervisor handles milestone failures or review issues."""

    DELEGATE_FRESH_WORKER = "delegate_fresh_worker"
    SUPERVISOR_FIXES = "supervisor_fixes"
    HYBRID = "hybrid"


class WorkflowPhase(StrEnum):
    """Lifecycle phase of a long-horizon workflow."""

    IDLE = "idle"
    PLANNING = "planning"
    AWAITING_APPROVAL = "awaiting_approval"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    EVALUATING = "evaluating"
    COMPLETED = "completed"
    PAUSED = "paused"
    FAILED = "failed"


class WorkflowTerminalStatus(StrEnum):
    """Terminal or active outcome of a workflow."""

    IN_PROGRESS = "in_progress"
    ACCEPTED = "accepted"
    BLOCKED = "blocked"
    BUDGET_EXCEEDED = "budget_exceeded"
    STAGNATED = "stagnated"
    CANCELLED = "cancelled"


class MilestoneStatus(StrEnum):
    """Lifecycle status of an individual workflow milestone."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    PASSED = "passed"
    FAILED = "failed"
    BLOCKED = "blocked"


class ReasoningEffort(StrEnum):
    """Requested reasoning depth."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    EXTRA_HIGH = "extra_high"


class TurnStatus(StrEnum):
    """Lifecycle status of a Turn."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    INTERRUPTED = "interrupted"

    @property
    def is_terminal(self) -> bool:
        return self in {TurnStatus.COMPLETED, TurnStatus.FAILED, TurnStatus.INTERRUPTED}


class ItemStatus(StrEnum):
    """Lifecycle status of a ThreadItem."""

    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    DECLINED = "declined"
    UNKNOWN = "unknown"

    @property
    def is_terminal(self) -> bool:
        return self is not ItemStatus.IN_PROGRESS


# --- Workflow Models ---


class ModelQueueEntry(BaseModel):
    """Single prioritized provider/model target in a failover queue."""

    provider: str
    model: str
    reasoning_effort: ReasoningEffort | None = None
    enabled: bool = True
    cooldown_seconds: int = Field(default=300, ge=5, le=86400)


class WorkflowMilestone(BaseModel):
    """Trackable unit of work within a workflow plan."""

    id: str
    title: str
    description: str = ""
    acceptance_criteria: list[str] = Field(default_factory=list)
    verify_commands: list[str] = Field(default_factory=list)
    status: MilestoneStatus = MilestoneStatus.PENDING
    passes: bool = False
    assigned_role: Literal["supervisor", "worker"] = "worker"
    attempts: int = 0
    checkpoint_ref: str | None = None
    score: float | None = None
    notes: str = ""


class ReviewIssue(BaseModel):
    """Structured issue raised during workflow evaluation."""

    id: str
    severity: Literal["critical", "major", "minor"] = "major"
    criterion: str = ""
    problem: str
    expected: str = ""
    actual: str = ""
    verification: str = ""


class EvaluationVerdict(BaseModel):
    """Evaluator outcome for a workflow iteration."""

    iteration: int
    verdict: Literal["PASS", "NEEDS_WORK", "BLOCKED"]
    score: float = Field(default=0.0, ge=0.0, le=100.0)
    summary: str = ""
    issues: list[ReviewIssue] = Field(default_factory=list)
    evidence_checked: list[str] = Field(default_factory=list)
    evaluator_provider: str | None = None
    evaluator_model: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)


class WorkflowCheckpointRecord(BaseModel):
    """Recorded checkpoint created during workflow execution."""

    checkpoint_id: str
    iteration: int
    milestone_id: str | None = None
    score: float | None = None
    summary: str = ""
    created_at: datetime = Field(default_factory=_utcnow)


class WorkflowConfig(BaseModel):
    """Configuration for long-horizon agent workflows and role failover queues."""

    context_strategy: WorkflowContextStrategy = WorkflowContextStrategy.RALPH_LOOP
    supervisor_fix_policy: SupervisorFixPolicy = SupervisorFixPolicy.HYBRID
    require_plan_approval: bool = True
    use_worktree: bool = False
    parallel_worker_worktrees: bool = False
    auto_checkpoint: bool = True
    enable_visual_qa: bool = False
    verify_commands: list[str] = Field(default_factory=list)
    acceptance_criteria: list[str] = Field(default_factory=list)
    max_iterations: int = Field(default=10, ge=1, le=200)
    max_worker_retries_per_milestone: int = Field(default=2, ge=1, le=20)
    stall_limit: int = Field(default=3, ge=1, le=20)
    lead_queue: list[ModelQueueEntry] = Field(default_factory=list)
    worker_queue: list[ModelQueueEntry] = Field(default_factory=list)
    evaluator_queue: list[ModelQueueEntry] = Field(default_factory=list)


class WorkflowState(BaseModel):
    """Persistent state snapshot of an active or finished workflow."""

    workflow_id: str = Field(default_factory=lambda: _new_id("wf"))
    thread_id: str
    goal: str = ""
    spec_markdown: str = ""
    clarification_questions: list[str] = Field(default_factory=list)
    phase: WorkflowPhase = WorkflowPhase.IDLE
    terminal_status: WorkflowTerminalStatus = WorkflowTerminalStatus.IN_PROGRESS
    config: WorkflowConfig = Field(default_factory=WorkflowConfig)
    milestones: list[WorkflowMilestone] = Field(default_factory=list)
    current_milestone_id: str | None = None
    iteration: int = 0
    stall_count: int = 0
    reviews: list[EvaluationVerdict] = Field(default_factory=list)
    checkpoints: list[WorkflowCheckpointRecord] = Field(default_factory=list)
    best_checkpoint_id: str | None = None
    best_score: float | None = None
    active_role: str | None = None
    active_provider: str | None = None
    active_model: str | None = None
    failover_notices: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)
    final_report: str = ""
    worktree_path: str | None = None
    updated_at: datetime = Field(default_factory=_utcnow)


# --- Turn Inputs ---


class TextInput(BaseModel):
    type: Literal["text"] = "text"
    text: str


class ImageInput(BaseModel):
    type: Literal["image"] = "image"
    url: str


class LocalImageInput(BaseModel):
    type: Literal["localImage"] = "localImage"
    path: str


class SkillInput(BaseModel):
    type: Literal["skill"] = "skill"
    name: str
    arguments: str = ""


class MentionInput(BaseModel):
    type: Literal["mention"] = "mention"
    kind: Literal["file", "folder", "thread"] = "file"
    target: str


class ExternalMessage(BaseModel):
    """Untrusted external data injected with lower tool-output priority."""

    type: Literal["externalMessage"] = "externalMessage"
    tool_name: str
    content: str


InputItem = Annotated[
    TextInput
    | ImageInput
    | LocalImageInput
    | SkillInput
    | MentionInput
    | ExternalMessage,
    Field(discriminator="type"),
]


# --- Thread Items ---


class BaseThreadItem(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("item"))
    status: ItemStatus = ItemStatus.IN_PROGRESS
    error: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)


class UserMessageItem(BaseThreadItem):
    type: Literal["userMessage"] = "userMessage"
    content: list[InputItem] = Field(default_factory=list)


class AgentMessageItem(BaseThreadItem):
    type: Literal["agentMessage"] = "agentMessage"
    text: str = ""
    phase: Literal["commentary", "partial_answer", "final_answer"] = "final_answer"


class ReasoningItem(BaseThreadItem):
    type: Literal["reasoning"] = "reasoning"
    summary: str = ""
    raw: str | None = None


class PlanItem(BaseThreadItem):
    type: Literal["plan"] = "plan"
    markdown: str = ""
    approved: bool | None = None


class CommandExecutionItem(BaseThreadItem):
    type: Literal["commandExecution"] = "commandExecution"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    execution_status: ToolExecutionStatus = ToolExecutionStatus.PLANNED
    command: str
    cwd: str
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    exit_code: int | None = None


class FileChangeEntry(BaseModel):
    path: str
    kind: Literal["create", "modify", "delete", "rename"] = "modify"
    diff: str = ""


class FileChangeItem(BaseThreadItem):
    type: Literal["fileChange"] = "fileChange"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    execution_status: ToolExecutionStatus = ToolExecutionStatus.PLANNED
    changes: list[FileChangeEntry] = Field(default_factory=list)


class McpToolCallItem(BaseThreadItem):
    type: Literal["mcpToolCall"] = "mcpToolCall"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    execution_status: ToolExecutionStatus = ToolExecutionStatus.PLANNED
    server: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: str = ""


class CollabToolCallItem(BaseThreadItem):
    type: Literal["collabToolCall"] = "collabToolCall"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    execution_status: ToolExecutionStatus = ToolExecutionStatus.PLANNED
    agent_role: str
    child_thread_id: str | None = None
    prompt: str = ""
    result: str = ""


class WebSearchActionType(StrEnum):
    """Action performed by a web search tool call (mirrors Codex ``WebSearchAction``)."""

    SEARCH = "search"
    OPEN_PAGE = "open_page"
    FIND_IN_PAGE = "find_in_page"
    OTHER = "other"


class WebSearchItem(BaseThreadItem):
    type: Literal["webSearch"] = "webSearch"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    execution_status: ToolExecutionStatus = ToolExecutionStatus.PLANNED
    action: WebSearchActionType = WebSearchActionType.SEARCH
    query: str = ""
    queries: list[str] = Field(default_factory=list)
    url: str | None = None
    pattern: str | None = None
    results: list[dict[str, Any]] = Field(default_factory=list)
    output: str = ""


class ContextCompactionItem(BaseThreadItem):
    type: Literal["contextCompaction"] = "contextCompaction"
    summary: str = ""
    tokens_before: int = 0
    tokens_after: int = 0
    snapshot_messages: list[dict[str, Any]] | None = None


class FunctionCallOutputItem(BaseThreadItem):
    type: Literal["functionCallOutput"] = "functionCallOutput"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    tool_name: str
    output: str = ""
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None


class WorkflowUpdateItem(BaseThreadItem):
    type: Literal["workflowUpdate"] = "workflowUpdate"
    workflow_id: str
    phase: WorkflowPhase
    terminal_status: WorkflowTerminalStatus = WorkflowTerminalStatus.IN_PROGRESS
    iteration: int = 0
    summary: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


ThreadItem = Annotated[
    UserMessageItem
    | AgentMessageItem
    | ReasoningItem
    | PlanItem
    | CommandExecutionItem
    | FileChangeItem
    | McpToolCallItem
    | CollabToolCallItem
    | WebSearchItem
    | ContextCompactionItem
    | FunctionCallOutputItem
    | WorkflowUpdateItem,
    Field(discriminator="type"),
]


# --- Usage, Turn, Thread ---


class TokenUsage(BaseModel):
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    context_tokens: int = 0  # Latest single-request context window occupancy (not cumulative sum)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class Turn(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("turn"))
    thread_id: str
    task_id: str | None = None
    workflow_id: str | None = None
    phase: str | None = None
    is_continuation: bool = False
    idempotency_key: str | None = None
    mode: WorkMode = WorkMode.DEFAULT
    status: TurnStatus = TurnStatus.QUEUED
    items: list[ThreadItem] = Field(default_factory=list)
    usage: TokenUsage = Field(default_factory=TokenUsage)
    duration_seconds: float | None = None
    tokens_per_second: float | None = None
    checkpoint_ref: str | None = None
    error: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    completed_at: datetime | None = None


class Thread(BaseModel):
    id: str = Field(default_factory=lambda: _new_id("thr"))
    title: str = "New thread"
    cwd: str
    model: str
    provider: str = "ollama"
    reasoning_effort: ReasoningEffort | None = None
    worktree_path: str | None = None
    parent_thread_id: str | None = None
    subagent_role: str | None = None
    last_seq: int = 0
    archived: bool = False
    ephemeral: bool = False
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)
