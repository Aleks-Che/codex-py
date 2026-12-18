"""Typed ordered streaming events emitted by codex-core and codex-server."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field

from codex_protocol.items import Thread, ThreadItem, TokenUsage, TurnStatus, WorkflowState
from codex_protocol.rpc import ROLLOUT_SCHEMA_VERSION
from codex_protocol.security import ApprovalDecision, ToolExecutionStatus


def _utcnow() -> datetime:
    return datetime.now(UTC)


class BaseEvent(BaseModel):
    """Base event with monotonic per-thread sequence and schema version."""

    schema_version: int = ROLLOUT_SCHEMA_VERSION
    seq: int = 0
    timestamp: datetime = Field(default_factory=_utcnow)


class ThreadStartedEvent(BaseEvent):
    type: Literal["thread.started"] = "thread.started"
    thread: Thread


class ThreadMetadataUpdatedEvent(BaseEvent):
    """Durable snapshot of updated thread metadata."""

    type: Literal["thread.metadataUpdated"] = "thread.metadataUpdated"
    thread: Thread


class TurnStartedEvent(BaseEvent):
    type: Literal["turn.started"] = "turn.started"
    thread_id: str
    turn_id: str
    task_id: str | None = None
    is_continuation: bool = False
    idempotency_key: str | None = None


class TurnCompletedEvent(BaseEvent):
    type: Literal["turn.completed"] = "turn.completed"
    thread_id: str
    turn_id: str
    status: TurnStatus = TurnStatus.COMPLETED
    final_response: str = ""
    usage: TokenUsage = Field(default_factory=TokenUsage)
    duration_seconds: float | None = None
    tokens_per_second: float | None = None


class TurnFailedEvent(BaseEvent):
    type: Literal["turn.failed"] = "turn.failed"
    thread_id: str
    turn_id: str
    error: str


class ItemStartedEvent(BaseEvent):
    type: Literal["item.started"] = "item.started"
    thread_id: str
    turn_id: str
    item: ThreadItem


class ItemDeltaEvent(BaseEvent):
    type: Literal["item.delta"] = "item.delta"
    thread_id: str
    turn_id: str
    item_id: str
    field: Literal["text", "summary", "stdout", "stderr", "diff", "markdown"] = "text"
    delta: str


class ItemStatusChangedEvent(BaseEvent):
    """Durable state transition for crash-safe tool execution recovery."""

    type: Literal["item.statusChanged"] = "item.statusChanged"
    thread_id: str
    turn_id: str
    item_id: str
    tool_call_id: str
    execution_status: ToolExecutionStatus


class ItemCompletedEvent(BaseEvent):
    type: Literal["item.completed"] = "item.completed"
    thread_id: str
    turn_id: str
    item: ThreadItem


class ApprovalRequestedEvent(BaseEvent):
    type: Literal["approval.requested"] = "approval.requested"
    request_id: str
    thread_id: str
    turn_id: str
    item_id: str
    tool_call_id: str | None = None
    kind: Literal["commandExecution", "fileChange", "permissions", "mcpToolCall"]
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)


class UserInputQuestion(BaseModel):
    question: str
    options: list[str] = Field(default_factory=list)
    allow_freeform: bool = True


class UserInputRequestedEvent(BaseEvent):
    type: Literal["userInput.requested"] = "userInput.requested"
    request_id: str
    thread_id: str
    turn_id: str
    questions: list[UserInputQuestion]


class ServerRequestResolvedEvent(BaseEvent):
    type: Literal["serverRequest.resolved"] = "serverRequest.resolved"
    request_id: str
    thread_id: str
    decision: ApprovalDecision | None = None


class WorkflowStateChangedEvent(BaseEvent):
    type: Literal["workflow.stateChanged"] = "workflow.stateChanged"
    thread_id: str
    state: WorkflowState


class ErrorEvent(BaseEvent):
    type: Literal["error"] = "error"
    code: str = "internal_error"
    message: str
    thread_id: str | None = None
    turn_id: str | None = None
    recoverable: bool = False


ProtocolEvent = Annotated[
    ThreadStartedEvent
    | ThreadMetadataUpdatedEvent
    | TurnStartedEvent
    | TurnCompletedEvent
    | TurnFailedEvent
    | ItemStartedEvent
    | ItemDeltaEvent
    | ItemStatusChangedEvent
    | ItemCompletedEvent
    | ApprovalRequestedEvent
    | UserInputRequestedEvent
    | ServerRequestResolvedEvent
    | WorkflowStateChangedEvent
    | ErrorEvent,
    Field(discriminator="type"),
]
