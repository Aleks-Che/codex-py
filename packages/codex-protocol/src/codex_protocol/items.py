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


class WebSearchItem(BaseThreadItem):
    type: Literal["webSearch"] = "webSearch"
    query: str
    results: list[dict[str, Any]] = Field(default_factory=list)


class ContextCompactionItem(BaseThreadItem):
    type: Literal["contextCompaction"] = "contextCompaction"
    summary: str = ""
    tokens_before: int = 0
    tokens_after: int = 0


class FunctionCallOutputItem(BaseThreadItem):
    type: Literal["functionCallOutput"] = "functionCallOutput"
    tool_call_id: str = Field(default_factory=lambda: _new_id("call"))
    tool_name: str
    output: str = ""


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
    | FunctionCallOutputItem,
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
    last_seq: int = 0
    archived: bool = False
    ephemeral: bool = False
    created_at: datetime = Field(default_factory=_utcnow)
    updated_at: datetime = Field(default_factory=_utcnow)
