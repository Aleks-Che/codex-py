"""JSON-RPC 2.0 wire envelope, ID namespacing, and handshake models for codex-py."""

from __future__ import annotations

import json
from typing import Any, Literal, TypeGuard

from pydantic import (
    BaseModel,
    Field,
    SerializerFunctionWrapHandler,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)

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
JSONRPC_VERSION: Literal["2.0"] = "2.0"

# Standard JSON-RPC 2.0 error codes
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

RequestId = int | str


def _is_valid_request_id(value: Any) -> TypeGuard[RequestId]:
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


class RpcEnvelopeError(ValueError):
    """Raised when an incoming JSON-RPC 2.0 wire frame fails strict validation."""

    def __init__(
        self,
        code: int,
        message: str,
        *,
        request_id: RequestId | None = None,
        data: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.request_id = request_id
        self.data = data

    def to_error_dict(self) -> dict[str, Any]:
        """Serialize as a strict JSON-RPC 2.0 error response dictionary."""
        error_obj: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            error_obj["data"] = self.data
        return {
            "jsonrpc": JSONRPC_VERSION,
            "id": self.request_id,
            "error": error_obj,
        }

    def to_error_json(self) -> str:
        """Serialize as a strict JSON-RPC 2.0 error response JSON string."""
        return json.dumps(self.to_error_dict(), separators=(",", ":"))


def make_client_request_id(counter: int) -> str:
    """Create a client-initiated JSON-RPC request ID (`c_<n>`)."""
    return f"c_{counter}"


def make_server_request_id(counter: int) -> str:
    """Create a server-initiated JSON-RPC request ID (`s_<n>`)."""
    return f"s_{counter}"


class RpcError(BaseModel):
    """Structured JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: Any = None

    @field_validator("code", mode="before")
    @classmethod
    def _reject_bool_code(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("JSON-RPC error code must be an integer, not bool")
        return value


class RpcRequest(BaseModel):
    """Bidirectional JSON-RPC 2.0 request (matches Codex app-server wire style)."""

    jsonrpc: Literal["2.0"] = JSONRPC_VERSION
    id: RequestId
    method: str
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("id", mode="before")
    @classmethod
    def _reject_bool_id(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("JSON-RPC request id must be int or str, not bool")
        return value


class RpcNotification(BaseModel):
    """One-way JSON-RPC 2.0 notification (no id)."""

    jsonrpc: Literal["2.0"] = JSONRPC_VERSION
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


class RpcResponse(BaseModel):
    """JSON-RPC 2.0 response matching a prior RpcRequest."""

    jsonrpc: Literal["2.0"] = JSONRPC_VERSION
    id: RequestId
    result: Any = None
    error: RpcError | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _reject_bool_id(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("JSON-RPC response id must be int or str, not bool")
        return value

    @model_validator(mode="before")
    @classmethod
    def _validate_input_keys(cls, data: Any) -> Any:
        if (
            isinstance(data, dict)
            and "result" in data
            and "error" in data
            and data["error"] is not None
        ):
            raise ValueError("RpcResponse cannot contain both 'result' and 'error'")
        return data

    @model_validator(mode="after")
    def _validate_exclusive_result_or_error(self) -> RpcResponse:
        if self.error is not None and self.result is not None:
            raise ValueError("RpcResponse cannot contain both 'result' and 'error'")
        return self

    @model_serializer(mode="wrap")
    def _serialize_rpc(
        self,
        handler: SerializerFunctionWrapHandler,
    ) -> dict[str, Any]:
        raw = handler(self)
        data: dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
        if self.error is not None:
            data.pop("result", None)
        else:
            data.pop("error", None)
            if "result" not in data:
                data["result"] = None
        return data

    def model_dump_rpc(self) -> dict[str, Any]:
        """Serialize as a strict JSON-RPC 2.0 response dictionary."""
        data: dict[str, Any] = self.model_dump(mode="json")
        if (
            self.error is not None
            and self.error.data is None
            and isinstance(data.get("error"), dict)
        ):
            data["error"].pop("data", None)
        return data

    def model_dump_rpc_json(self) -> str:
        """Serialize as a strict JSON-RPC 2.0 response JSON string."""
        return json.dumps(self.model_dump_rpc(), separators=(",", ":"))

    @property
    def is_error(self) -> bool:
        return self.error is not None


def parse_rpc_envelope(
    raw: str | bytes | dict[str, Any],
) -> RpcRequest | RpcNotification | RpcResponse:
    """Strictly validate an incoming JSON-RPC 2.0 wire frame.

    Raises ``RpcEnvelopeError`` with ``JSONRPC_PARSE_ERROR`` (-32700) on invalid JSON/UTF-8
    or ``JSONRPC_INVALID_REQUEST`` (-32600) on protocol envelope violations.
    """
    payload: Any
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RpcEnvelopeError(
                JSONRPC_PARSE_ERROR,
                f"Parse error: invalid UTF-8 ({exc})",
            ) from exc
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RpcEnvelopeError(
                JSONRPC_PARSE_ERROR,
                f"Parse error: {exc}",
            ) from exc
    elif isinstance(raw, str):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RpcEnvelopeError(
                JSONRPC_PARSE_ERROR,
                f"Parse error: {exc}",
            ) from exc
    else:
        payload = raw

    if not isinstance(payload, dict):
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: JSON-RPC message must be a JSON object",
        )

    raw_id = payload.get("id")
    valid_id: RequestId | None = raw_id if _is_valid_request_id(raw_id) else None

    if "jsonrpc" not in payload or not isinstance(payload["jsonrpc"], str):
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: missing required 'jsonrpc' version field",
            request_id=valid_id,
        )
    if payload["jsonrpc"] != JSONRPC_VERSION:
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            f"Invalid Request: unsupported 'jsonrpc' version {payload['jsonrpc']!r}",
            request_id=valid_id,
        )

    if "method" in payload:
        if "result" in payload or "error" in payload:
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: request/notification cannot include 'result' or 'error'",
                request_id=valid_id,
            )
        method = payload["method"]
        if not isinstance(method, str) or not method:
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'method' must be a non-empty string",
                request_id=valid_id,
            )
        if "params" in payload and not isinstance(payload["params"], dict):
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: 'params' must be a JSON object",
                request_id=valid_id,
            )
        params: dict[str, Any] = payload.get("params", {})

        if "id" in payload:
            if valid_id is None:
                raise RpcEnvelopeError(
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: 'id' must be a string or integer",
                    request_id=None,
                )
            try:
                return RpcRequest(
                    jsonrpc=JSONRPC_VERSION,
                    id=valid_id,
                    method=method,
                    params=params,
                )
            except ValidationError as exc:
                raise RpcEnvelopeError(
                    JSONRPC_INVALID_REQUEST,
                    f"Invalid Request: {exc}",
                    request_id=valid_id,
                ) from exc

        try:
            return RpcNotification(
                jsonrpc=JSONRPC_VERSION,
                method=method,
                params=params,
            )
        except ValidationError as exc:
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                f"Invalid Notification: {exc}",
            ) from exc

    # Response envelope
    if "id" not in payload or valid_id is None:
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Response: 'id' must be a string or integer",
            request_id=None,
        )

    has_result = "result" in payload
    has_error = "error" in payload
    if has_result and has_error:
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Response: cannot contain both 'result' and 'error'",
            request_id=valid_id,
        )
    if not has_result and not has_error:
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Response: must contain either 'result' or 'error'",
            request_id=valid_id,
        )

    if has_error:
        error_payload = payload["error"]
        if not isinstance(error_payload, dict):
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                "Invalid Response: 'error' must be a JSON object",
                request_id=valid_id,
            )
        raw_code = error_payload.get("code")
        raw_message = error_payload.get("message")
        if not isinstance(raw_code, int) or isinstance(raw_code, bool):
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                "Invalid Response: 'error.code' must be an integer",
                request_id=valid_id,
            )
        if not isinstance(raw_message, str):
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                "Invalid Response: 'error.message' must be a string",
                request_id=valid_id,
            )
        try:
            err_obj = RpcError.model_validate(error_payload)
            return RpcResponse(jsonrpc=JSONRPC_VERSION, id=valid_id, error=err_obj)
        except ValidationError as exc:
            raise RpcEnvelopeError(
                JSONRPC_INVALID_REQUEST,
                f"Invalid Response: {exc}",
                request_id=valid_id,
            ) from exc

    try:
        return RpcResponse(jsonrpc=JSONRPC_VERSION, id=valid_id, result=payload["result"])
    except ValidationError as exc:
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            f"Invalid Response: {exc}",
            request_id=valid_id,
        ) from exc


def parse_rpc_request(raw: str | bytes | dict[str, Any]) -> RpcRequest:
    """Strictly parse a JSON-RPC 2.0 request frame."""
    envelope = parse_rpc_envelope(raw)
    if not isinstance(envelope, RpcRequest):
        req_id = envelope.id if isinstance(envelope, RpcResponse) else None
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected a JSON-RPC request",
            request_id=req_id,
        )
    return envelope


def parse_rpc_notification(raw: str | bytes | dict[str, Any]) -> RpcNotification:
    """Strictly parse a JSON-RPC 2.0 notification frame."""
    envelope = parse_rpc_envelope(raw)
    if not isinstance(envelope, RpcNotification):
        req_id = envelope.id if isinstance(envelope, (RpcRequest, RpcResponse)) else None
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Request: expected a JSON-RPC notification",
            request_id=req_id,
        )
    return envelope


def parse_rpc_response(raw: str | bytes | dict[str, Any]) -> RpcResponse:
    """Strictly parse a JSON-RPC 2.0 response frame."""
    envelope = parse_rpc_envelope(raw)
    if not isinstance(envelope, RpcResponse):
        req_id = envelope.id if isinstance(envelope, RpcRequest) else None
        raise RpcEnvelopeError(
            JSONRPC_INVALID_REQUEST,
            "Invalid Response: expected a JSON-RPC response",
            request_id=req_id,
        )
    return envelope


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
    approval_policy: ApprovalPolicy | None = None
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


class ThreadPruneParams(BaseModel):
    """Parameters for `thread/prune`."""

    retention_days: int | None = Field(default=None, ge=1)
    max_sessions: int | None = Field(default=None, ge=1)
    archived_only: bool | None = None
    dry_run: bool = False


class ThreadPruneResult(BaseModel):
    """Response for `thread/prune`."""

    pruned_thread_ids: list[str] = Field(default_factory=list)
    skipped_active_ids: list[str] = Field(default_factory=list)
    freed_bytes: int = 0
    dry_run: bool = False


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


PermissionPathAccess = Literal["ro", "rw"]


class PermissionPathGrantParams(BaseModel):
    """Parameters for `permissions/path/grant`."""

    path: str
    access: PermissionPathAccess = "ro"
    profile: str | None = None


class PermissionPathGrantResult(BaseModel):
    """Response for `permissions/path/grant`."""

    path: str
    access: PermissionPathAccess
    profile: str | None = None
    readable_roots: list[str] = Field(default_factory=list)
    writable_roots: list[str] = Field(default_factory=list)


class PermissionPathRevokeParams(BaseModel):
    """Parameters for `permissions/path/revoke`."""

    path: str
    access: Literal["ro", "rw", "all"] = "all"
    profile: str | None = None


class PermissionPathRevokeResult(BaseModel):
    """Response for `permissions/path/revoke`."""

    path: str
    removed: bool
    profile: str | None = None
    readable_roots: list[str] = Field(default_factory=list)
    writable_roots: list[str] = Field(default_factory=list)


class PermissionPathListParams(BaseModel):
    """Parameters for `permissions/path/list`."""

    profile: str | None = None


class PermissionPathListResult(BaseModel):
    """Response for `permissions/path/list`."""

    profile: str | None = None
    readable_roots: list[str] = Field(default_factory=list)
    writable_roots: list[str] = Field(default_factory=list)
