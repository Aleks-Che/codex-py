"""JSON-RPC 2.0 wire envelope, ID namespacing, and handshake models for codex-py."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from codex_protocol.items import (
    ContextCompactionItem,
    InputItem,
    ReasoningEffort,
    Thread,
    Turn,
    WorkflowConfig,
    WorkflowMilestone,
    WorkflowState,
    WorkMode,
)
from codex_protocol.security import ApprovalPolicy

PROTOCOL_VERSION = "2.0.0"
ROLLOUT_SCHEMA_VERSION = 1

RequestId = int | str


def make_client_request_id(counter: int) -> str:
    """Create a client-initiated JSON-RPC request ID (`c_<n>`)."""
    return f"c_{counter}"


def make_server_request_id(counter: int) -> str:
    """Create a server-initiated JSON-RPC request ID (`s_<n>`)."""
    return f"s_{counter}"


class RpcError(BaseModel):
    """Structured JSON-RPC error object."""

    code: int
    message: str
    data: Any = None


class RpcRequest(BaseModel):
    """Bidirectional JSON-RPC request (matches Codex app-server wire style)."""

    id: RequestId
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class RpcNotification(BaseModel):
    """One-way JSON-RPC notification (no id)."""

    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class RpcResponse(BaseModel):
    """JSON-RPC response matching a prior RpcRequest."""

    id: RequestId
    result: Any = None
    error: RpcError | None = None

    @property
    def is_error(self) -> bool:
        return self.error is not None


class ClientCapabilities(BaseModel):
    """Capabilities advertised by a client during initialize."""

    experimental_api: bool = False
    supports_approvals: bool = True
    supports_user_input: bool = True
    opt_out_notification_methods: list[str] = Field(default_factory=list)


class ClientInfo(BaseModel):
    """Identity of the connecting client (CLI, Desktop, SDK, IDE)."""

    name: str
    version: str


class InitializeParams(BaseModel):
    """Handshake parameters sent by client on connection."""

    client_info: ClientInfo
    capabilities: ClientCapabilities = Field(default_factory=ClientCapabilities)


class ServerCapabilities(BaseModel):
    """Capabilities advertised by codex-server."""

    supports_worktrees: bool = False
    supports_pty: bool = False
    supports_mcp: bool = False
    supports_subagents: bool = False
    supports_os_sandbox: bool = False
    supports_workflow: bool = True


class ServerInfo(BaseModel):
    """Identity of codex-server."""

    name: str = "codex-py-server"
    version: str = "0.1.0"


class InitializeResult(BaseModel):
    """Server handshake response."""

    protocol_version: str = PROTOCOL_VERSION
    rollout_schema_version: int = ROLLOUT_SCHEMA_VERSION
    server_info: ServerInfo = Field(default_factory=ServerInfo)
    capabilities: ServerCapabilities = Field(default_factory=ServerCapabilities)


class ThreadStartParams(BaseModel):
    """Parameters for `thread/start`."""

    cwd: str
    model: str | None = None
    provider: str | None = None
    reasoning_effort: ReasoningEffort | None = None
    title: str = "New thread"
    worktree_path: str | None = None
    ephemeral: bool = False
    approval_policy: ApprovalPolicy | None = None


class ThreadStartResult(BaseModel):
    """Response for `thread/start`."""

    thread: Thread


class TurnStartParams(BaseModel):
    """Parameters for `turn/start`."""

    thread_id: str
    input: list[InputItem]
    mode: WorkMode = WorkMode.DEFAULT
    provider: str | None = None
    model: str | None = None
    reasoning_effort: ReasoningEffort | None = None
    idempotency_key: str | None = None
    output_schema: dict[str, Any] | None = None
    goal_verify_command: str | None = None
    max_goal_rounds: int = Field(default=3, ge=1, le=50)
    workflow_config: WorkflowConfig | None = None


class TurnStartResult(BaseModel):
    """Response for `turn/start` (returns immediately once queued/running)."""

    turn: Turn


class TurnSteerParams(BaseModel):
    """Parameters for `turn/steer` (applied strictly at iteration boundaries)."""

    thread_id: str
    expected_turn_id: str
    input: list[InputItem]


class TurnSteerResult(BaseModel):
    """Response for `turn/steer`."""

    accepted: bool


class TurnInterruptParams(BaseModel):
    """Parameters for `turn/interrupt`."""

    thread_id: str
    turn_id: str


class TurnInterruptResult(BaseModel):
    """Response for `turn/interrupt`."""

    interrupted: bool


class ThreadResumeParams(BaseModel):
    """Parameters for `thread/resume`."""

    thread_id: str
    include_events: bool = False


class ThreadResumeResult(BaseModel):
    """Response for `thread/resume`, reporting any crash-interrupted `unknown` tool calls."""

    thread: Thread
    unknown_tool_calls: list[str] = Field(default_factory=list)
    events: list[dict[str, Any]] = Field(default_factory=list)


class ThreadForkParams(BaseModel):
    """Parameters for `thread/fork` (strict copy matrix: history only, no allowlists/in-flight)."""

    thread_id: str
    up_to_seq: int | None = None
    before_item_id: str | None = None
    title: str | None = None
    cwd: str | None = None
    worktree_path: str | None = None
    model: str | None = None
    provider: str | None = None


class ThreadForkResult(BaseModel):
    """Response for `thread/fork`."""

    thread: Thread


class ThreadRevertParams(BaseModel):
    """Parameters for `thread/revert` (conversation history only; never touches workspace files)."""

    thread_id: str
    to_seq: int


class ThreadRevertResult(BaseModel):
    """Response for `thread/revert`."""

    thread: Thread
    reverted_to_seq: int


class ThreadListParams(BaseModel):
    """Parameters for `thread/list`."""

    include_archived: bool = False
    query: str | None = None
    limit: int = 50


class ThreadListResult(BaseModel):
    """Response for `thread/list`."""

    threads: list[Thread] = Field(default_factory=list)


class ThreadArchiveParams(BaseModel):
    """Parameters for `thread/archive`."""

    thread_id: str
    archived: bool = True


class ThreadArchiveResult(BaseModel):
    """Response for `thread/archive`."""

    thread: Thread


class ThreadDeleteParams(BaseModel):
    """Parameters for `thread/delete`."""

    thread_id: str


class ThreadDeleteResult(BaseModel):
    """Response for `thread/delete`."""

    deleted: bool


class ThreadCompactParams(BaseModel):
    """Parameters for `thread/compact/start`."""

    thread_id: str


class ThreadCompactResult(BaseModel):
    """Response for `thread/compact/start`."""

    item: ContextCompactionItem


class ThreadSubscribeParams(BaseModel):
    """Subscribe to ordered thread events starting strictly after `after_seq`."""

    thread_id: str
    after_seq: int = 0


class WorkflowStatusParams(BaseModel):
    """Parameters for `workflow/status`."""

    thread_id: str


class WorkflowStatusResult(BaseModel):
    """Response for `workflow/status`."""

    state: WorkflowState | None = None


class WorkflowApprovePlanParams(BaseModel):
    """Parameters for `workflow/approvePlan`."""

    thread_id: str
    approved: bool = True
    feedback: str = ""
    updated_spec: str | None = None
    updated_milestones: list[WorkflowMilestone] | None = None


class WorkflowApprovePlanResult(BaseModel):
    """Response for `workflow/approvePlan`."""

    accepted: bool
    state: WorkflowState | None = None


class WorkflowControlParams(BaseModel):
    """Parameters for `workflow/control`."""

    thread_id: str
    action: Literal["pause", "resume", "cancel"]


class WorkflowControlResult(BaseModel):
    """Response for `workflow/control`."""

    ok: bool
    state: WorkflowState | None = None


class WorkflowRollbackParams(BaseModel):
    """Parameters for `workflow/rollback`."""

    thread_id: str
    checkpoint_id: str


class WorkflowRollbackResult(BaseModel):
    """Response for `workflow/rollback`."""

    restored: bool
    state: WorkflowState | None = None


class WorkflowAttachReferenceParams(BaseModel):
    """Parameters for `workflow/attachReference`."""

    thread_id: str
    path: str


class WorkflowAttachReferenceResult(BaseModel):
    """Response for `workflow/attachReference`."""

    attached_path: str
    state: WorkflowState | None = None
