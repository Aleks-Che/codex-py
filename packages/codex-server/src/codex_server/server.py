"""Headless JSON-RPC 2.0 app-server for codex-py."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import logging
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field, ValidationError

from codex_protocol import (
    JSONRPC_INVALID_PARAMS,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    InitializeParams,
    InitializeResult,
    PermissionPathGrantParams,
    PermissionPathGrantResult,
    PermissionPathListParams,
    PermissionPathListResult,
    PermissionPathRevokeParams,
    PermissionPathRevokeResult,
    PermissionProfile,
    ProtocolEvent,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    SandboxMode,
    ServerCapabilities,
    ServerRequestResolvedEvent,
    ThreadArchiveParams,
    ThreadArchiveResult,
    ThreadCompactParams,
    ThreadCompactResult,
    ThreadDeleteParams,
    ThreadDeleteResult,
    ThreadForkParams,
    ThreadForkResult,
    ThreadListParams,
    ThreadListResult,
    ThreadPruneParams,
    ThreadPruneResult,
    ThreadResumeParams,
    ThreadResumeResult,
    ThreadRevertParams,
    ThreadRevertResult,
    ThreadStartedEvent,
    ThreadStartParams,
    ThreadStartResult,
    ThreadSubscribeParams,
    Turn,
    TurnInterruptParams,
    TurnInterruptResult,
    TurnStartParams,
    TurnStartResult,
    TurnSteerParams,
    TurnSteerResult,
    WorkflowApprovePlanParams,
    WorkflowApprovePlanResult,
    WorkflowAttachReferenceParams,
    WorkflowAttachReferenceResult,
    WorkflowControlParams,
    WorkflowControlResult,
    WorkflowRollbackParams,
    WorkflowRollbackResult,
    WorkflowState,
    WorkflowStatusParams,
    WorkflowStatusResult,
    make_server_request_id,
)
from codex_server.automations import AutomationScheduler, AutomationSecurityError
from codex_server.pty_backend import PtyManager

if TYPE_CHECKING:
    from codex_core import CodexEngine

logger = logging.getLogger(__name__)

RpcHandler = Callable[[dict[str, Any]], Awaitable[Any]]
NotificationSink = Callable[[RpcNotification], Awaitable[None]]
RequestSink = Callable[[RpcRequest], Awaitable[RpcResponse]]
ApprovalKind = Literal["commandExecution", "fileChange", "permissions", "mcpToolCall"]
WireMessage = RpcNotification | RpcRequest | RpcResponse | str

DEFAULT_MAX_COALESCED_BYTES = 256 * 1024  # 256 KiB per coalesced delta frame
DEFAULT_MAX_QUEUED_BYTES = 8 * 1024 * 1024  # 8 MiB total queued payload budget

_CURRENT_CLIENT_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "codex_server_current_client_id",
    default=None,
)


@dataclass
class _ClientSession:
    """Per-connection client session isolating sinks, subscriptions, and delivery cursors."""

    client_id: str
    notification_sink: NotificationSink | None = None
    request_sink: RequestSink | None = None
    subscribed_threads: set[str] = field(default_factory=set)
    delivered_seq: dict[str, int] = field(default_factory=dict)
    owned_terminals: set[str] = field(default_factory=set)


def _coerce_approval_kind(kind: str) -> ApprovalKind:
    if kind == "commandExecution":
        return "commandExecution"
    if kind == "fileChange":
        return "fileChange"
    if kind == "permissions":
        return "permissions"
    if kind == "mcpToolCall":
        return "mcpToolCall"
    return "permissions"


def _parse_approval_decision(response: RpcResponse) -> ApprovalDecision:
    if response.is_error or not isinstance(response.result, dict):
        return ApprovalDecision.CANCEL
    raw_decision = response.result.get("decision")
    if not isinstance(raw_decision, str):
        return ApprovalDecision.CANCEL
    try:
        return ApprovalDecision(raw_decision)
    except ValueError:
        return ApprovalDecision.CANCEL


def _extract_delta_key(message: WireMessage) -> tuple[str, str, str, str] | None:
    """Return ``(thread_id, turn_id, item_id, field)`` if ``message`` is an ItemDeltaEvent."""
    if not isinstance(message, RpcNotification) or message.method != "event":
        return None
    params = message.params
    if params.get("type") != "item.delta":
        return None
    thread_id = params.get("thread_id")
    turn_id = params.get("turn_id")
    item_id = params.get("item_id")
    field = params.get("field")
    if (
        isinstance(thread_id, str)
        and isinstance(turn_id, str)
        and isinstance(item_id, str)
        and isinstance(field, str)
    ):
        return (thread_id, turn_id, item_id, field)
    return None


def _wire_message_bytes(message: WireMessage) -> int:
    """Return the exact UTF-8 byte length of a serialized JSON-RPC wire frame."""
    if isinstance(message, str):
        return len(message.encode("utf-8"))
    if isinstance(message, RpcResponse):
        return len(message.model_dump_rpc_json().encode("utf-8"))
    return len(message.model_dump_json().encode("utf-8"))


def _json_str_content_bytes(text: str) -> int:
    """Return UTF-8 byte length of JSON-encoded string contents (excluding quotes)."""
    return len(json.dumps(text, ensure_ascii=False).encode("utf-8")) - 2


def _merge_delta_notifications(
    previous: RpcNotification,
    incoming: RpcNotification,
) -> RpcNotification:
    merged = dict(previous.params)
    merged["delta"] = str(merged.get("delta", "")) + str(incoming.params.get("delta", ""))
    if "seq" in incoming.params:
        merged["seq"] = incoming.params["seq"]
    if "timestamp" in incoming.params:
        merged["timestamp"] = incoming.params["timestamp"]
    return RpcNotification(method=previous.method, params=merged)


class BoundedEventQueue:
    """Bounded outgoing message queue with count + byte backpressure and capped delta coalescing.

    When queue occupancy reaches ``coalesce_threshold`` (or the byte threshold), consecutive
    ``ItemDeltaEvent`` notifications matching the same ``(thread_id, turn_id, item_id, field)``
    are merged in place up to ``max_coalesced_bytes`` per frame and ``max_queued_bytes`` total.
    Non-delta lifecycle events and RPC responses are never dropped; producers asynchronously wait
    when at ``max_size`` or ``max_queued_bytes``.
    """

    def __init__(
        self,
        max_size: int = 1024,
        *,
        coalesce_threshold: int | None = None,
        max_coalesced_bytes: int = DEFAULT_MAX_COALESCED_BYTES,
        max_queued_bytes: int = DEFAULT_MAX_QUEUED_BYTES,
    ) -> None:
        if max_size < 1:
            raise ValueError("max_size must be >= 1")
        if max_coalesced_bytes < 1:
            raise ValueError("max_coalesced_bytes must be >= 1")
        if max_queued_bytes < 1:
            raise ValueError("max_queued_bytes must be >= 1")
        self._max_size = max_size
        self._coalesce_threshold = (
            coalesce_threshold
            if coalesce_threshold is not None
            else max(1, (max_size * 3) // 4)
        )
        self._max_coalesced_bytes = max_coalesced_bytes
        self._max_queued_bytes = max_queued_bytes
        self._coalesce_byte_threshold = max(1, (max_queued_bytes * 3) // 4)
        self._items: deque[tuple[WireMessage, int]] = deque()
        self._queued_bytes = 0
        self._closed = False
        self._coalesced_count = 0
        self._cond: asyncio.Condition | None = None

    def _get_cond(self) -> asyncio.Condition:
        if self._cond is None:
            self._cond = asyncio.Condition()
        return self._cond

    @property
    def max_size(self) -> int:
        return self._max_size

    @property
    def coalesce_threshold(self) -> int:
        return self._coalesce_threshold

    @property
    def max_coalesced_bytes(self) -> int:
        return self._max_coalesced_bytes

    @property
    def max_queued_bytes(self) -> int:
        return self._max_queued_bytes

    @property
    def queued_bytes(self) -> int:
        return self._queued_bytes

    @property
    def coalesced_count(self) -> int:
        return self._coalesced_count

    @property
    def qsize(self) -> int:
        return len(self._items)

    def _should_coalesce(self) -> bool:
        return (
            len(self._items) >= self._coalesce_threshold
            or self._queued_bytes >= self._coalesce_byte_threshold
        )

    def _is_full_for(self, item_bytes: int) -> bool:
        # Always allow enqueueing into an empty queue so a single large frame never deadlocks.
        if not self._items:
            return False
        return (
            len(self._items) >= self._max_size
            or self._queued_bytes + item_bytes > self._max_queued_bytes
        )

    def _try_coalesce_tail(
        self,
        item: WireMessage,
        delta_key: tuple[str, str, str, str] | None,
    ) -> bool:
        if delta_key is None or not self._items:
            return False
        tail, tail_bytes = self._items[-1]
        if _extract_delta_key(tail) != delta_key:
            return False
        if not isinstance(tail, RpcNotification) or not isinstance(item, RpcNotification):
            return False

        added_delta_bytes = _json_str_content_bytes(str(item.params.get("delta", "")))
        if tail_bytes + added_delta_bytes > self._max_coalesced_bytes:
            return False

        merged = _merge_delta_notifications(tail, item)

        # Compute exact merged byte size efficiently; verify with full serialization near cap.
        recompute_exact = False
        meta_diff = 0
        for meta_key in ("seq", "timestamp"):
            if meta_key in item.params:
                if meta_key in tail.params:
                    old_json = json.dumps(tail.params[meta_key], ensure_ascii=False)
                    new_json = json.dumps(item.params[meta_key], ensure_ascii=False)
                    meta_diff += len(new_json.encode("utf-8")) - len(old_json.encode("utf-8"))
                else:
                    recompute_exact = True

        est_bytes = tail_bytes + added_delta_bytes + meta_diff
        if recompute_exact or est_bytes > self._max_coalesced_bytes - 64:
            merged_bytes = _wire_message_bytes(merged)
        else:
            merged_bytes = est_bytes

        if merged_bytes > self._max_coalesced_bytes:
            return False

        byte_growth = merged_bytes - tail_bytes
        if self._queued_bytes + byte_growth > self._max_queued_bytes:
            return False

        self._items[-1] = (merged, merged_bytes)
        self._queued_bytes = max(0, self._queued_bytes + byte_growth)
        self._coalesced_count += 1
        return True

    async def put(self, item: WireMessage) -> bool:
        """Enqueue a message, coalescing consecutive deltas within byte caps under pressure."""
        item_bytes = _wire_message_bytes(item)
        delta_key = _extract_delta_key(item)
        cond = self._get_cond()
        async with cond:
            if self._closed:
                return False

            if self._should_coalesce() and self._try_coalesce_tail(item, delta_key):
                cond.notify()
                return True

            while self._is_full_for(item_bytes) and not self._closed:
                if self._try_coalesce_tail(item, delta_key):
                    cond.notify()
                    return True
                await cond.wait()

            if self._closed:
                return False

            if self._should_coalesce() and self._try_coalesce_tail(item, delta_key):
                cond.notify()
                return True

            self._items.append((item, item_bytes))
            self._queued_bytes += item_bytes
            cond.notify()
            return True

    async def get(self) -> WireMessage | None:
        """Pop the next message in FIFO order, or ``None`` when closed and drained."""
        cond = self._get_cond()
        async with cond:
            while not self._items and not self._closed:
                await cond.wait()
            if not self._items:
                return None
            item, item_bytes = self._items.popleft()
            self._queued_bytes = max(0, self._queued_bytes - item_bytes)
            cond.notify_all()
            return item

    async def close(self) -> None:
        """Close the queue and wake all waiting producers and consumers."""
        cond = self._get_cond()
        async with cond:
            self._closed = True
            cond.notify_all()


class _ServerApprovalGate:
    """Server-side ApprovalGate implementing bidirectional JSON-RPC approvals."""

    def __init__(self, server: CodexAppServer) -> None:
        self._server = server
        self._session_allowed: dict[str, set[str]] = {}
        self._pending: dict[str, tuple[str | None, asyncio.Future[ApprovalDecision]]] = {}
        self._server_req_counter = 0

    async def request_approval(
        self,
        *,
        thread_id: str,
        turn_id: str,
        item_id: str,
        kind: str,
        summary: str,
        details: dict[str, Any],
    ) -> ApprovalDecision:
        self._server_req_counter += 1
        req_id = make_server_request_id(self._server_req_counter)

        raw_policy = details.get("approval_policy", ApprovalPolicy.ON_REQUEST.value)
        policy_str = (
            raw_policy.value if isinstance(raw_policy, ApprovalPolicy) else str(raw_policy)
        )
        raw_tool_call_id = details.get("tool_call_id")
        tool_call_id = raw_tool_call_id if isinstance(raw_tool_call_id, str) else None

        approval_event = ApprovalRequestedEvent(
            request_id=req_id,
            thread_id=thread_id,
            turn_id=turn_id,
            item_id=item_id,
            tool_call_id=tool_call_id,
            kind=_coerce_approval_kind(kind),
            summary=summary,
            details=dict(details),
        )
        stamped_approval = await self._server._emit_thread_event(thread_id, approval_event)

        if policy_str == ApprovalPolicy.NEVER.value:
            await self._server._emit_thread_event(
                thread_id,
                ServerRequestResolvedEvent(
                    request_id=req_id,
                    thread_id=thread_id,
                    decision=ApprovalDecision.ACCEPT,
                ),
            )
            return ApprovalDecision.ACCEPT

        if kind in self._session_allowed.get(thread_id, set()):
            await self._server._emit_thread_event(
                thread_id,
                ServerRequestResolvedEvent(
                    request_id=req_id,
                    thread_id=thread_id,
                    decision=ApprovalDecision.ACCEPT,
                ),
            )
            return ApprovalDecision.ACCEPT

        owner_client_id, sink = self._server._resolve_request_sink(
            turn_id=turn_id,
            thread_id=thread_id,
        )
        if sink is None:
            await self._server._emit_thread_event(
                thread_id,
                ServerRequestResolvedEvent(
                    request_id=req_id,
                    thread_id=thread_id,
                    decision=ApprovalDecision.CANCEL,
                ),
            )
            return ApprovalDecision.CANCEL

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[ApprovalDecision] = loop.create_future()
        self._pending[req_id] = (owner_client_id, fut)

        rpc_req = RpcRequest(
            id=req_id,
            method="item/approval/request",
            params=stamped_approval.model_dump(mode="json"),
        )

        async def _invoke_sink() -> RpcResponse:
            return await sink(rpc_req)

        send_task: asyncio.Task[RpcResponse] = asyncio.create_task(_invoke_sink())

        decision = ApprovalDecision.CANCEL
        try:
            wait_set: set[asyncio.Future[Any]] = {fut, send_task}
            done, _ = await asyncio.wait(
                wait_set,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if fut in done:
                decision = fut.result()
            else:
                try:
                    response = send_task.result()
                except BaseException:
                    decision = ApprovalDecision.CANCEL
                else:
                    decision = _parse_approval_decision(response)
                if not fut.done():
                    fut.set_result(decision)
        finally:
            self._pending.pop(req_id, None)
            if not send_task.done():
                send_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await send_task
            else:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    _ = send_task.exception()

        if decision == ApprovalDecision.ACCEPT_FOR_SESSION:
            self._session_allowed.setdefault(thread_id, set()).add(kind)

        await self._server._emit_thread_event(
            thread_id,
            ServerRequestResolvedEvent(
                request_id=req_id,
                thread_id=thread_id,
                decision=decision,
            ),
        )
        return decision

    def cancel_pending_for_client(self, client_id: str) -> None:
        """Fail-closed: cancel only pending approval futures owned by ``client_id``."""
        for owner_id, fut in list(self._pending.values()):
            if owner_id == client_id and not fut.done():
                fut.set_result(ApprovalDecision.CANCEL)

    def cancel_all_pending(self) -> None:
        """Fail-closed: resolve all unfinished pending approval futures with CANCEL."""
        for _owner_id, fut in list(self._pending.values()):
            if not fut.done():
                fut.set_result(ApprovalDecision.CANCEL)


class _TerminalStartParams(BaseModel):
    cwd: str
    command: list[str] | None = None
    cols: int = Field(default=80, ge=1)
    rows: int = Field(default=24, ge=1)


class _TerminalInputParams(BaseModel):
    session_id: str
    data: str


class _TerminalResizeParams(BaseModel):
    session_id: str
    cols: int = Field(ge=1)
    rows: int = Field(ge=1)


class _TerminalSessionParams(BaseModel):
    session_id: str


class _AutomationCreateParams(BaseModel):
    name: str
    prompt: str
    cwd: str
    schedule_rrule: str
    use_worktree: bool = True
    model: str | None = None
    provider: str | None = None
    enabled: bool = True


class _AutomationTaskIdParams(BaseModel):
    task_id: str


class _AutomationTriageListParams(BaseModel):
    unacknowledged_only: bool = False


class _AutomationTriageAckParams(BaseModel):
    item_id: str


class _InvalidParamsError(ValueError):
    """Raised by RPC handlers when semantic parameter validation fails (-32602)."""


class CodexAppServer:
    """Routes bidirectional JSON-RPC requests to codex-core subsystems."""

    def __init__(
        self,
        engine: CodexEngine | None = None,
        notification_sink: NotificationSink | None = None,
        request_sink: RequestSink | None = None,
        config: CodexConfig | None = None,
        automations: AutomationScheduler | None = None,
    ) -> None:
        self._engine: CodexEngine | None = engine
        self._config: CodexConfig | None = config
        self._notification_sink: NotificationSink | None = notification_sink
        self._request_sink: RequestSink | None = request_sink
        self._approval_gate = _ServerApprovalGate(self)
        if self._engine is not None:
            self._engine.set_global_event_listener(self._emit_event)
            if getattr(self._engine, "_approval_gate", None) is None:
                self._engine.set_approval_gate(self._approval_gate)

        effective_cfg = (
            config
            if config is not None
            else (self._engine.config if self._engine is not None else None)
        )
        env_policy = (
            effective_cfg.shell_environment_policy
            if effective_cfg is not None
            else None
        )
        self._pty_manager = PtyManager(env_policy=env_policy)
        self._automations: AutomationScheduler | None = automations
        self._initialized = False
        self._retention_applied = False
        self._turn_tasks: set[asyncio.Task[Turn]] = set()
        self._known_threads: set[str] = set()
        self._unsubscribed_threads: set[str] = set()
        self._sink_delivered_seq: dict[str, int] = {}
        self._clients: dict[str, _ClientSession] = {}
        self._turn_owners: dict[str, str] = {}
        self._thread_owners: dict[str, str] = {}
        self._terminal_owners: dict[str, str] = {}
        self._handlers: dict[str, RpcHandler] = {
            "initialize": self._handle_initialize,
            "config/read": self._handle_config_read,
            "config/update": self._handle_config_update,
            "permissions/grantPath": self._handle_permissions_grant_path,
            "permissions/revokePath": self._handle_permissions_revoke_path,
            "permissions/listPaths": self._handle_permissions_list_paths,
            "thread/start": self._handle_thread_start,
            "thread/resume": self._handle_thread_resume,
            "thread/fork": self._handle_thread_fork,
            "thread/revert": self._handle_thread_revert,
            "thread/list": self._handle_thread_list,
            "thread/archive": self._handle_thread_archive,
            "thread/delete": self._handle_thread_delete,
            "thread/prune": self._handle_thread_prune,
            "thread/compact/start": self._handle_thread_compact_start,
            "thread/subscribe": self._handle_thread_subscribe,
            "thread/read_events": self._handle_thread_read_events,
            "turn/start": self._handle_turn_start,
            "turn/steer": self._handle_turn_steer,
            "turn/interrupt": self._handle_turn_interrupt,
            "workflow/status": self._handle_workflow_status,
            "workflow/approve_plan": self._handle_workflow_approve_plan,
            "workflow/control": self._handle_workflow_control,
            "workflow/rollback": self._handle_workflow_rollback,
            "workflow/attach_reference": self._handle_workflow_attach_reference,
            "terminal/start": self._handle_terminal_start,
            "terminal/input": self._handle_terminal_input,
            "terminal/resize": self._handle_terminal_resize,
            "terminal/read": self._handle_terminal_read,
            "terminal/close": self._handle_terminal_close,
            "terminal/list": self._handle_terminal_list,
            "automations/create": self._handle_automations_create,
            "automations/list": self._handle_automations_list,
            "automations/delete": self._handle_automations_delete,
            "automations/run": self._handle_automations_run,
            "automations/triage/list": self._handle_automations_triage_list,
            "automations/triage/ack": self._handle_automations_triage_ack,
        }

    @property
    def initialized(self) -> bool:
        return self._initialized

    @property
    def approval_gate(self) -> _ServerApprovalGate:
        return self._approval_gate

    @property
    def pty_manager(self) -> PtyManager:
        return self._pty_manager

    @property
    def engine(self) -> CodexEngine:
        if self._engine is None:
            from codex_core import CodexEngine

            self._engine = CodexEngine(
                config=self._config,
                approval_gate=self._approval_gate,
            )
            self._engine.set_global_event_listener(self._emit_event)
            self._pty_manager.update_environment_policy(
                self._engine.config.shell_environment_policy
            )
        return self._engine

    @property
    def automations(self) -> AutomationScheduler:
        if self._automations is None:
            trust_mode = (
                self._config.execution_trust_mode
                if self._config is not None
                else self.engine.config.execution_trust_mode
            )
            self._automations = AutomationScheduler(
                self.engine,
                trust_mode=trust_mode,
            )
        return self._automations

    def register_client(
        self,
        client_id: str,
        notification_sink: NotificationSink | None = None,
        request_sink: RequestSink | None = None,
    ) -> None:
        """Register an isolated per-connection client session."""
        self._clients[client_id] = _ClientSession(
            client_id=client_id,
            notification_sink=notification_sink,
            request_sink=request_sink,
        )

    def unregister_client(self, client_id: str) -> None:
        """Unregister ``client_id`` and cancel only its pending approvals (fail-closed)."""
        session = self._clients.pop(client_id, None)
        self._approval_gate.cancel_pending_for_client(client_id)
        if session is not None:
            for term_id in list(session.owned_terminals):
                if self._terminal_owners.get(term_id) == client_id:
                    self._terminal_owners.pop(term_id, None)
            session.owned_terminals.clear()

    def _current_client_id(self) -> str | None:
        return _CURRENT_CLIENT_ID.get()

    def _resolve_request_sink(
        self,
        *,
        turn_id: str,
        thread_id: str,
    ) -> tuple[str | None, RequestSink | None]:
        """Resolve the owning client's request sink; fail-closed if owner disconnected."""
        owner_id = self._turn_owners.get(turn_id)
        if owner_id is not None:
            session = self._clients.get(owner_id)
            return owner_id, (session.request_sink if session is not None else None)

        thread_owner_id = self._thread_owners.get(thread_id)
        if thread_owner_id is not None:
            session = self._clients.get(thread_owner_id)
            return thread_owner_id, (session.request_sink if session is not None else None)

        return None, self._request_sink

    def set_notification_sink(self, sink: NotificationSink | None) -> None:
        """Attach or detach the legacy single-client notification sink."""
        self._notification_sink = sink
        self._sink_delivered_seq.clear()
        if sink is not None:
            self._unsubscribed_threads = set(self._known_threads)
        else:
            self._unsubscribed_threads.clear()

    def set_request_sink(self, sink: RequestSink | None) -> None:
        """Attach or detach the legacy single-client request sink."""
        self._request_sink = sink

    def cancel_pending_approvals(self) -> None:
        """Fail-closed: resolve all pending approval requests with CANCEL."""
        self._approval_gate.cancel_all_pending()

    def _mark_thread_subscribed(
        self,
        thread_id: str,
        *,
        client_id: str | None = None,
    ) -> None:
        self._known_threads.add(thread_id)
        if client_id is not None:
            session = self._clients.get(client_id)
            if session is not None:
                session.subscribed_threads.add(thread_id)
        else:
            self._unsubscribed_threads.discard(thread_id)

    async def handle_request(
        self,
        request: RpcRequest,
        *,
        client_id: str | None = None,
    ) -> RpcResponse:
        handler = self._handlers.get(request.method)
        if handler is None:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32601, message=f"Method not found: {request.method}"),
            )

        token = _CURRENT_CLIENT_ID.set(client_id)
        try:
            result = await handler(request.params)
            return RpcResponse(id=request.id, result=result)
        except ValidationError as exc:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=JSONRPC_INVALID_PARAMS, message=f"Invalid params: {exc}"),
            )
        except _InvalidParamsError as exc:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=JSONRPC_INVALID_PARAMS, message=str(exc)),
            )
        except AutomationSecurityError as exc:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32003, message=str(exc)),
            )
        except Exception as exc:  # pragma: no cover - safety net
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32603, message=str(exc)),
            )
        finally:
            _CURRENT_CLIENT_ID.reset(token)

    async def handle_notification(
        self,
        notification: RpcNotification,
        *,
        client_id: str | None = None,
    ) -> None:
        del client_id
        if notification.method == "initialized":
            self._initialized = True

    async def shutdown(self) -> None:
        """Cancel pending approvals, active turns, workflows, automations, and PTYs."""
        self._approval_gate.cancel_all_pending()
        self._request_sink = None
        self._notification_sink = None
        self._clients.clear()
        self._turn_owners.clear()
        self._thread_owners.clear()
        self._terminal_owners.clear()
        tasks = list(self._turn_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._turn_tasks.clear()
        if self._engine is not None:
            await self._engine.shutdown_workflows()
        if self._automations is not None:
            await self._automations.shutdown()
        await self._pty_manager.close_all()

    async def _emit_event(self, event: ProtocolEvent) -> None:
        thread_id: str | None = getattr(event, "thread_id", None)
        if thread_id is None and hasattr(event, "thread"):
            thread_obj = getattr(event, "thread", None)
            if thread_obj is not None and hasattr(thread_obj, "id"):
                thread_id = str(thread_obj.id)

        notification = RpcNotification(method="event", params=event.model_dump(mode="json"))

        # Snapshot all recipients and advance delivery cursors synchronously (no lock across await).
        deliveries: list[NotificationSink] = []

        if thread_id is None:
            if self._notification_sink is not None:
                deliveries.append(self._notification_sink)
            for session in list(self._clients.values()):
                if session.notification_sink is not None:
                    deliveries.append(session.notification_sink)
        else:
            self._known_threads.add(thread_id)

            if isinstance(event, ThreadStartedEvent):
                origin_client_id = self._current_client_id()
                if origin_client_id is not None and origin_client_id in self._clients:
                    self._clients[origin_client_id].subscribed_threads.add(thread_id)
                    self._thread_owners[thread_id] = origin_client_id
                parent_id = event.thread.parent_thread_id
                if parent_id is not None:
                    parent_owner = self._thread_owners.get(parent_id)
                    if parent_owner is not None:
                        self._thread_owners.setdefault(thread_id, parent_owner)
                    for session in self._clients.values():
                        if parent_id in session.subscribed_threads:
                            session.subscribed_threads.add(thread_id)

            # Per-client routing for registered sessions
            for session in list(self._clients.values()):
                if session.notification_sink is None:
                    continue
                if thread_id not in session.subscribed_threads:
                    continue
                if event.seq > 0:
                    last_seq = session.delivered_seq.get(thread_id, 0)
                    if event.seq <= last_seq:
                        continue
                    session.delivered_seq[thread_id] = event.seq
                deliveries.append(session.notification_sink)

            # Legacy single-sink routing (stdio / InProcessTransport)
            legacy_sink = self._notification_sink
            if legacy_sink is not None and thread_id not in self._unsubscribed_threads:
                should_deliver = True
                if event.seq > 0:
                    last_delivered = self._sink_delivered_seq.get(thread_id, 0)
                    if event.seq <= last_delivered:
                        should_deliver = False
                    else:
                        self._sink_delivered_seq[thread_id] = event.seq
                if should_deliver:
                    deliveries.append(legacy_sink)

        # Deliver outside any lock so reentrant callbacks (e.g. thread/subscribe) never deadlock.
        for sink in deliveries:
            try:
                await sink(notification)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Notification sink failed while delivering event")

    async def _emit_thread_event(
        self,
        thread_id: str,
        event: ProtocolEvent,
    ) -> ProtocolEvent:
        """Sequence and persist a thread-scoped server event via CodexEngine before emitting."""
        return await self.engine.emit_thread_event(
            thread_id,
            event,
            fsync=True,
            on_event=self._emit_event,
        )

    def _on_turn_task_done(self, task: asyncio.Task[Turn]) -> None:
        self._turn_tasks.discard(task)
        if not task.cancelled():
            _ = task.exception()

    def _forget_thread(self, thread_id: str) -> None:
        self._known_threads.discard(thread_id)
        self._unsubscribed_threads.discard(thread_id)
        self._sink_delivered_seq.pop(thread_id, None)
        self._thread_owners.pop(thread_id, None)
        for session in self._clients.values():
            session.subscribed_threads.discard(thread_id)
            session.delivered_seq.pop(thread_id, None)

    def _sync_live_permission_config(
        self,
        persisted_cfg: CodexConfig,
        *,
        updated_profile_name: str | None = None,
    ) -> CodexConfig:
        """Apply persisted permission roots/profiles to live engine config narrowly."""
        readable_roots = list(persisted_cfg.sandbox_extra_readable_roots)
        writable_roots = list(persisted_cfg.sandbox_extra_writable_roots)
        profile_key = (
            updated_profile_name.strip()
            if isinstance(updated_profile_name, str) and updated_profile_name.strip()
            else None
        )

        updated_permissions: dict[str, PermissionProfile] | None = None
        if profile_key is not None:
            updated_permissions = {}
            if profile_key in persisted_cfg.permissions:
                updated_permissions[profile_key] = persisted_cfg.permissions[
                    profile_key
                ].model_copy(deep=True)

        self.engine.update_permission_roots(
            sandbox_extra_readable_roots=readable_roots,
            sandbox_extra_writable_roots=writable_roots,
            permissions=updated_permissions,
            updated_profile_name=profile_key,
        )
        if self._config is not None:
            update_fields: dict[str, Any] = {
                "sandbox_extra_readable_roots": list(readable_roots),
                "sandbox_extra_writable_roots": list(writable_roots),
            }
            if profile_key is not None:
                cfg_permissions = {
                    name: prof.model_copy(deep=True)
                    for name, prof in self._config.permissions.items()
                }
                if profile_key in persisted_cfg.permissions:
                    cfg_permissions[profile_key] = persisted_cfg.permissions[
                        profile_key
                    ].model_copy(deep=True)
                else:
                    cfg_permissions.pop(profile_key, None)
                update_fields["permissions"] = cfg_permissions
            self._config = self._config.model_copy(update=update_fields, deep=True)
        return self.engine.config

    async def _apply_startup_retention_once(self) -> None:
        if self._retention_applied:
            return
        self._retention_applied = True
        try:
            if self._engine is not None:
                engine_cfg = self._engine.config
                if (
                    engine_cfg.session_retention_days is None
                    and engine_cfg.max_retained_sessions is None
                ):
                    return
                report = await self._engine.apply_retention_policy_if_configured()
                if report is None:
                    report = await self._engine.prune_threads(
                        retention_days=engine_cfg.session_retention_days,
                        max_sessions=engine_cfg.max_retained_sessions,
                        archived_only=engine_cfg.retention_archived_only,
                        dry_run=False,
                    )
            else:
                if self._config is not None:
                    effective_cfg = self._config
                else:
                    from codex_core import load_config

                    effective_cfg = load_config(cwd=None).config
                if (
                    effective_cfg.session_retention_days is None
                    and effective_cfg.max_retained_sessions is None
                ):
                    return
                if self._config is None:
                    self._config = effective_cfg
                report = await self.engine.apply_retention_policy_if_configured()

            if report is not None and not report.dry_run:
                for thread_id in report.pruned_thread_ids:
                    self._forget_thread(thread_id)
        except Exception:
            logger.exception("Failed to apply session retention policy during initialize")

    async def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        InitializeParams.model_validate(params)
        await self._apply_startup_retention_once()
        result = InitializeResult(
            capabilities=ServerCapabilities(
                supports_pty=True,
                supports_worktrees=True,
                supports_subagents=True,
                supports_workflow=True,
            )
        )
        return result.model_dump(mode="json")

    @staticmethod
    def _serialize_config_for_rpc(cfg: CodexConfig) -> dict[str, Any]:
        from codex_core.permissions import is_sandbox_mode_compatible_with_default_permissions

        dumped = cfg.model_dump(mode="json")
        if (
            cfg.default_permissions is not None
            and cfg.default_permissions.strip()
            and "sandbox_mode" not in cfg.model_fields_set
            and not is_sandbox_mode_compatible_with_default_permissions(cfg)
        ):
            dumped.pop("sandbox_mode", None)
        return dumped

    async def _handle_config_read(self, _params: dict[str, Any]) -> dict[str, Any]:
        return {"config": self._serialize_config_for_rpc(self.engine.config)}

    async def _handle_config_update(self, params: dict[str, Any]) -> dict[str, Any]:
        from codex_core.permissions import (
            is_sandbox_mode_compatible_with_default_permissions,
            validate_permission_config,
        )

        raw_input = params.get("config", params)
        if isinstance(raw_input, dict):
            raw_cfg: Any = dict(raw_input)
            default_perms = raw_cfg.get("default_permissions")
            if (
                isinstance(default_perms, str)
                and default_perms.strip()
                and "sandbox_mode" in raw_cfg
            ):
                incoming_mode = raw_cfg["sandbox_mode"]
                incoming_mode_val = (
                    incoming_mode.value
                    if isinstance(incoming_mode, SandboxMode)
                    else str(incoming_mode)
                )
                current_cfg = self.engine.config
                if incoming_mode_val == SandboxMode.WORKSPACE_WRITE.value:
                    should_strip = "sandbox_mode" not in current_cfg.model_fields_set
                    if not should_strip and incoming_mode_val == current_cfg.sandbox_mode.value:
                        try:
                            probe_cfg = CodexConfig.model_validate(raw_cfg)
                        except ValidationError:
                            probe_cfg = None
                        if (
                            probe_cfg is not None
                            and not is_sandbox_mode_compatible_with_default_permissions(probe_cfg)
                        ):
                            should_strip = True
                    if should_strip:
                        raw_cfg.pop("sandbox_mode", None)
        else:
            raw_cfg = raw_input

        new_cfg = CodexConfig.model_validate(raw_cfg)
        try:
            validate_permission_config(new_cfg)
        except ValueError as exc:
            raise _InvalidParamsError(str(exc)) from exc

        self.engine.update_config(new_cfg)
        self._config = new_cfg
        self._pty_manager.update_environment_policy(new_cfg.shell_environment_policy)
        if params.get("persist", False) is True:
            from codex_core import save_user_config

            save_user_config(new_cfg)
        return {"config": self._serialize_config_for_rpc(new_cfg)}

    async def _handle_permissions_grant_path(self, params: dict[str, Any]) -> dict[str, Any]:
        from codex_core import grant_permission_path, list_permission_paths

        parsed = PermissionPathGrantParams.model_validate(params)
        try:
            persisted_cfg, canonical = grant_permission_path(
                parsed.path,
                access=parsed.access,
                profile=parsed.profile,
            )
        except ValueError as exc:
            raise _InvalidParamsError(str(exc)) from exc

        live_cfg = self._sync_live_permission_config(
            persisted_cfg,
            updated_profile_name=parsed.profile,
        )
        ro_roots, rw_roots = list_permission_paths(profile=parsed.profile, config=live_cfg)
        return PermissionPathGrantResult(
            path=str(canonical),
            access=parsed.access,
            profile=parsed.profile,
            readable_roots=ro_roots,
            writable_roots=rw_roots,
        ).model_dump(mode="json")

    async def _handle_permissions_revoke_path(self, params: dict[str, Any]) -> dict[str, Any]:
        from codex_core import list_permission_paths, revoke_permission_path

        parsed = PermissionPathRevokeParams.model_validate(params)
        try:
            persisted_cfg, removed, canonical = revoke_permission_path(
                parsed.path,
                access=parsed.access,
                profile=parsed.profile,
            )
            live_cfg = (
                self._sync_live_permission_config(
                    persisted_cfg,
                    updated_profile_name=parsed.profile,
                )
                if removed
                else self.engine.config
            )
            ro_roots, rw_roots = list_permission_paths(profile=parsed.profile, config=live_cfg)
        except ValueError as exc:
            raise _InvalidParamsError(str(exc)) from exc
        return PermissionPathRevokeResult(
            path=str(canonical),
            removed=removed,
            profile=parsed.profile,
            readable_roots=ro_roots,
            writable_roots=rw_roots,
        ).model_dump(mode="json")

    async def _handle_permissions_list_paths(self, params: dict[str, Any]) -> dict[str, Any]:
        from codex_core import list_permission_paths

        parsed = PermissionPathListParams.model_validate(params)
        try:
            ro_roots, rw_roots = list_permission_paths(
                profile=parsed.profile,
                config=self.engine.config,
            )
        except ValueError as exc:
            raise _InvalidParamsError(str(exc)) from exc
        return PermissionPathListResult(
            profile=parsed.profile,
            readable_roots=ro_roots,
            writable_roots=rw_roots,
        ).model_dump(mode="json")

    async def _handle_thread_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadStartParams.model_validate(params)
        client_id = self._current_client_id()
        thread = await self.engine.start_thread(
            cwd=parsed.cwd,
            model=parsed.model,
            provider=parsed.provider,
            reasoning_effort=parsed.reasoning_effort,
            title=parsed.title,
            worktree_path=parsed.worktree_path,
            ephemeral=parsed.ephemeral,
            approval_policy=parsed.approval_policy,
            on_event=self._emit_event,
        )
        self._mark_thread_subscribed(thread.id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[thread.id] = client_id
        return ThreadStartResult(thread=thread).model_dump(mode="json")

    async def _handle_thread_resume(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadResumeParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[parsed.thread_id] = client_id
        thread, unknown_tool_calls, events = await self.engine.resume_thread(
            parsed.thread_id,
            include_events=parsed.include_events,
            on_event=self._emit_event,
        )
        return ThreadResumeResult(
            thread=thread,
            unknown_tool_calls=unknown_tool_calls,
            events=[ev.model_dump(mode="json") for ev in events],
        ).model_dump(mode="json")

    async def _handle_thread_fork(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadForkParams.model_validate(params)
        client_id = self._current_client_id()
        thread = await self.engine.fork_thread(
            parsed.thread_id,
            up_to_seq=parsed.up_to_seq,
            before_item_id=parsed.before_item_id,
            title=parsed.title,
            cwd=parsed.cwd,
            worktree_path=parsed.worktree_path,
            model=parsed.model,
            provider=parsed.provider,
        )
        self._mark_thread_subscribed(thread.id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[thread.id] = client_id
        return ThreadForkResult(thread=thread).model_dump(mode="json")

    async def _handle_thread_revert(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadRevertParams.model_validate(params)
        thread = await self.engine.revert_thread(
            parsed.thread_id,
            to_seq=parsed.to_seq,
        )
        current_delivered = self._sink_delivered_seq.get(parsed.thread_id, 0)
        if current_delivered > parsed.to_seq:
            self._sink_delivered_seq[parsed.thread_id] = parsed.to_seq
        for session in self._clients.values():
            client_delivered = session.delivered_seq.get(parsed.thread_id, 0)
            if client_delivered > parsed.to_seq:
                session.delivered_seq[parsed.thread_id] = parsed.to_seq
        return ThreadRevertResult(
            thread=thread,
            reverted_to_seq=parsed.to_seq,
        ).model_dump(mode="json")

    async def _handle_thread_list(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadListParams.model_validate(params)
        threads = await self.engine.list_threads(
            include_archived=parsed.include_archived,
            query=parsed.query,
            limit=parsed.limit,
        )
        return ThreadListResult(threads=threads).model_dump(mode="json")

    async def _handle_thread_archive(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadArchiveParams.model_validate(params)
        thread = await self.engine.archive_thread(
            parsed.thread_id,
            archived=parsed.archived,
        )
        return ThreadArchiveResult(thread=thread).model_dump(mode="json")

    async def _handle_thread_delete(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadDeleteParams.model_validate(params)
        deleted = await self.engine.delete_thread(parsed.thread_id)
        if deleted:
            self._forget_thread(parsed.thread_id)
        return ThreadDeleteResult(deleted=deleted).model_dump(mode="json")

    async def _handle_thread_prune(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadPruneParams.model_validate(params)
        report = await self.engine.prune_threads(
            retention_days=parsed.retention_days,
            max_sessions=parsed.max_sessions,
            archived_only=parsed.archived_only,
            dry_run=parsed.dry_run,
        )
        if not report.dry_run:
            for thread_id in report.pruned_thread_ids:
                self._forget_thread(thread_id)
        return ThreadPruneResult(
            pruned_thread_ids=list(report.pruned_thread_ids),
            skipped_active_ids=list(report.skipped_active_ids),
            freed_bytes=report.freed_bytes,
            dry_run=report.dry_run,
        ).model_dump(mode="json")

    async def _handle_thread_compact_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadCompactParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        item = await self.engine.compact_thread(
            parsed.thread_id,
            on_event=self._emit_event,
        )
        return ThreadCompactResult(item=item).model_dump(mode="json")

    async def _handle_thread_subscribe(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadSubscribeParams.model_validate(params)
        client_id = self._current_client_id()
        self._known_threads.add(parsed.thread_id)

        replayed = 0
        last_seq = parsed.after_seq

        # Replay persisted events strictly after after_seq outside any lock so reentrant
        # callbacks never deadlock while catching up to concurrent live appends.
        for _ in range(64):
            events = await self.engine.read_events(
                parsed.thread_id,
                after_seq=last_seq,
            )
            batch = [ev for ev in events if ev.seq > last_seq]
            if not batch:
                break
            for ev in batch:
                if client_id is not None:
                    session = self._clients.get(client_id)
                    sink = session.notification_sink if session is not None else None
                else:
                    sink = self._notification_sink
                if sink is not None:
                    await sink(
                        RpcNotification(
                            method="event",
                            params=ev.model_dump(mode="json"),
                        )
                    )
                replayed += 1
                if ev.seq > last_seq:
                    last_seq = ev.seq

        # Synchronously (no await) advance delivery cursor and enable live delivery.
        if client_id is not None:
            session = self._clients.get(client_id)
            if session is not None:
                session.delivered_seq[parsed.thread_id] = max(
                    session.delivered_seq.get(parsed.thread_id, 0),
                    last_seq,
                )
                session.subscribed_threads.add(parsed.thread_id)
        else:
            self._sink_delivered_seq[parsed.thread_id] = max(
                self._sink_delivered_seq.get(parsed.thread_id, 0),
                last_seq,
            )
            self._unsubscribed_threads.discard(parsed.thread_id)
        return {"replayed": replayed, "last_seq": last_seq}

    async def _handle_turn_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = TurnStartParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[parsed.thread_id] = client_id
        turn, task = await self.engine.start_turn_task(
            thread_id=parsed.thread_id,
            inputs=parsed.input,
            mode=parsed.mode,
            provider=parsed.provider,
            model=parsed.model,
            reasoning_effort=parsed.reasoning_effort,
            approval_policy=parsed.approval_policy,
            idempotency_key=parsed.idempotency_key,
            output_schema=parsed.output_schema,
            goal_verify_command=parsed.goal_verify_command,
            max_goal_rounds=parsed.max_goal_rounds,
            workflow_config=parsed.workflow_config,
            on_event=self._emit_event,
        )
        if client_id is not None:
            self._turn_owners.setdefault(turn.id, client_id)
        self._turn_tasks.add(task)

        def _cleanup_turn_task(done_task: asyncio.Task[Turn], tid: str = turn.id) -> None:
            self._turn_owners.pop(tid, None)
            self._on_turn_task_done(done_task)

        task.add_done_callback(_cleanup_turn_task)
        return TurnStartResult(turn=turn).model_dump(mode="json")

    async def _handle_workflow_status(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowStatusParams.model_validate(params)
        state = self.engine.workflow_runner.get_state(parsed.thread_id)
        return WorkflowStatusResult(state=state).model_dump(mode="json")

    async def _handle_workflow_approve_plan(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowApprovePlanParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[parsed.thread_id] = client_id
        state = await self.engine.workflow_runner.approve_plan_and_start(
            parsed.thread_id,
            approved=parsed.approved,
            feedback=parsed.feedback,
            updated_spec=parsed.updated_spec,
            updated_milestones=parsed.updated_milestones,
            on_event=self._emit_event,
        )
        return WorkflowApprovePlanResult(accepted=True, state=state).model_dump(mode="json")

    async def _handle_workflow_control(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowControlParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[parsed.thread_id] = client_id
        runner = self.engine.workflow_runner
        state: WorkflowState | None
        if parsed.action == "pause":
            state = await runner.pause(parsed.thread_id, on_event=self._emit_event)
        elif parsed.action == "resume":
            state = await runner.resume(parsed.thread_id, on_event=self._emit_event)
        else:
            state = await runner.cancel(parsed.thread_id, on_event=self._emit_event)
        return WorkflowControlResult(ok=state is not None, state=state).model_dump(mode="json")

    async def _handle_workflow_rollback(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowRollbackParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[parsed.thread_id] = client_id
        runner = self.engine.workflow_runner
        restore_res = await runner.rollback(
            parsed.thread_id,
            parsed.checkpoint_id,
            on_event=self._emit_event,
        )
        state = runner.get_state(parsed.thread_id)
        return WorkflowRollbackResult(
            restored=bool(restore_res.checkpoint_id),
            state=state,
        ).model_dump(mode="json")

    async def _handle_workflow_attach_reference(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowAttachReferenceParams.model_validate(params)
        client_id = self._current_client_id()
        self._mark_thread_subscribed(parsed.thread_id, client_id=client_id)
        if client_id is not None:
            self._thread_owners[parsed.thread_id] = client_id
        dest, state = await self.engine.workflow_runner.attach_reference(
            parsed.thread_id,
            parsed.path,
            on_event=self._emit_event,
        )
        return WorkflowAttachReferenceResult(
            attached_path=str(dest),
            state=state,
        ).model_dump(mode="json")

    async def _handle_turn_steer(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = TurnSteerParams.model_validate(params)
        accepted = await self.engine.steer_turn(
            parsed.thread_id,
            parsed.expected_turn_id,
            parsed.input,
        )
        return TurnSteerResult(accepted=accepted).model_dump(mode="json")

    async def _handle_turn_interrupt(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = TurnInterruptParams.model_validate(params)
        interrupted = await self.engine.interrupt_turn(parsed.thread_id, parsed.turn_id)
        return TurnInterruptResult(interrupted=interrupted).model_dump(mode="json")

    async def _handle_thread_read_events(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadSubscribeParams.model_validate(params)
        events = await self.engine.read_events(parsed.thread_id, after_seq=parsed.after_seq)
        return {"events": [ev.model_dump(mode="json") for ev in events]}

    async def _emit_terminal_output(
        self,
        session_id: str,
        data: str,
        *,
        owner_client_id: str | None = None,
    ) -> None:
        resolved_owner = (
            owner_client_id
            if owner_client_id is not None
            else self._terminal_owners.get(session_id)
        )
        sink: NotificationSink | None
        if resolved_owner is not None:
            session = self._clients.get(resolved_owner)
            sink = session.notification_sink if session is not None else None
        else:
            sink = self._notification_sink

        if sink is None:
            return
        await sink(
            RpcNotification(
                method="terminal/output",
                params={"session_id": session_id, "data": data},
            )
        )

    async def _handle_terminal_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _TerminalStartParams.model_validate(params)
        client_id = self._current_client_id()

        async def _on_output(sid: str, data: str) -> None:
            await self._emit_terminal_output(sid, data, owner_client_id=client_id)

        session_id = await self._pty_manager.start(
            cwd=parsed.cwd,
            command=parsed.command,
            cols=parsed.cols,
            rows=parsed.rows,
            on_output=_on_output,
        )
        if client_id is not None:
            self._terminal_owners[session_id] = client_id
            session = self._clients.get(client_id)
            if session is not None:
                session.owned_terminals.add(session_id)
        return {"session_id": session_id, "cols": parsed.cols, "rows": parsed.rows}

    async def _handle_terminal_input(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _TerminalInputParams.model_validate(params)
        await self._pty_manager.write(parsed.session_id, parsed.data)
        return {"ok": True}

    async def _handle_terminal_resize(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _TerminalResizeParams.model_validate(params)
        resized = await self._pty_manager.resize(parsed.session_id, parsed.cols, parsed.rows)
        return {"resized": resized}

    async def _handle_terminal_read(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _TerminalSessionParams.model_validate(params)
        output = await self._pty_manager.read_buffer(parsed.session_id)
        return {"output": output}

    async def _handle_terminal_close(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _TerminalSessionParams.model_validate(params)
        closed = await self._pty_manager.close(parsed.session_id)
        if closed:
            owner_id = self._terminal_owners.pop(parsed.session_id, None)
            if owner_id is not None:
                session = self._clients.get(owner_id)
                if session is not None:
                    session.owned_terminals.discard(parsed.session_id)
        return {"closed": closed}

    async def _handle_terminal_list(self, _params: dict[str, Any]) -> dict[str, Any]:
        return {"sessions": self._pty_manager.list_sessions()}

    async def _handle_automations_create(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _AutomationCreateParams.model_validate(params)
        task = self.automations.create_task(
            name=parsed.name,
            prompt=parsed.prompt,
            cwd=parsed.cwd,
            schedule_rrule=parsed.schedule_rrule,
            use_worktree=parsed.use_worktree,
            model=parsed.model,
            provider=parsed.provider,
            enabled=parsed.enabled,
        )
        return {"task": task.model_dump(mode="json")}

    async def _handle_automations_list(self, _params: dict[str, Any]) -> dict[str, Any]:
        tasks = self.automations.list_tasks()
        return {"tasks": [task.model_dump(mode="json") for task in tasks]}

    async def _handle_automations_delete(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _AutomationTaskIdParams.model_validate(params)
        deleted = self.automations.delete_task(parsed.task_id)
        return {"deleted": deleted}

    async def _handle_automations_run(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _AutomationTaskIdParams.model_validate(params)
        triage = await self.automations.run_task_now(parsed.task_id)
        return {"triage": triage.model_dump(mode="json")}

    async def _handle_automations_triage_list(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _AutomationTriageListParams.model_validate(params)
        items = self.automations.list_triage(unacknowledged_only=parsed.unacknowledged_only)
        return {"items": [item.model_dump(mode="json") for item in items]}

    async def _handle_automations_triage_ack(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = _AutomationTriageAckParams.model_validate(params)
        item = self.automations.acknowledge_triage(parsed.item_id)
        return {"item": item.model_dump(mode="json")}
