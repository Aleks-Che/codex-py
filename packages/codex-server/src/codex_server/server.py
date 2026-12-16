"""Headless JSON-RPC 2.0 app-server for codex-py."""

from __future__ import annotations

import asyncio
import contextlib
from collections import deque
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field, ValidationError

from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    InitializeParams,
    InitializeResult,
    ProtocolEvent,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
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
    ThreadResumeParams,
    ThreadResumeResult,
    ThreadRevertParams,
    ThreadRevertResult,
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

RpcHandler = Callable[[dict[str, Any]], Awaitable[Any]]
NotificationSink = Callable[[RpcNotification], Awaitable[None]]
RequestSink = Callable[[RpcRequest], Awaitable[RpcResponse]]
ApprovalKind = Literal["commandExecution", "fileChange", "permissions", "mcpToolCall"]
WireMessage = RpcNotification | RpcRequest | RpcResponse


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
    """Bounded outgoing message queue with backpressure and ItemDeltaEvent coalescing.

    When queue occupancy reaches ``coalesce_threshold``, consecutive ``ItemDeltaEvent``
    notifications matching the same ``(thread_id, turn_id, item_id, field)`` are merged
    in place instead of growing memory unboundedly. Non-delta lifecycle events and RPC
    responses are never dropped; producers asynchronously wait when at ``max_size``.
    """

    def __init__(
        self,
        max_size: int = 1024,
        *,
        coalesce_threshold: int | None = None,
    ) -> None:
        if max_size < 1:
            raise ValueError("max_size must be >= 1")
        self._max_size = max_size
        self._coalesce_threshold = (
            coalesce_threshold
            if coalesce_threshold is not None
            else max(1, (max_size * 3) // 4)
        )
        self._items: deque[WireMessage] = deque()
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
    def coalesced_count(self) -> int:
        return self._coalesced_count

    @property
    def qsize(self) -> int:
        return len(self._items)

    def _try_coalesce_tail(
        self,
        item: WireMessage,
        delta_key: tuple[str, str, str, str] | None,
    ) -> bool:
        if delta_key is None or not self._items:
            return False
        tail = self._items[-1]
        if _extract_delta_key(tail) != delta_key:
            return False
        if not isinstance(tail, RpcNotification) or not isinstance(item, RpcNotification):
            return False
        self._items[-1] = _merge_delta_notifications(tail, item)
        self._coalesced_count += 1
        return True

    async def put(self, item: WireMessage) -> bool:
        """Enqueue a message, coalescing consecutive deltas when near capacity."""
        cond = self._get_cond()
        delta_key = _extract_delta_key(item)
        async with cond:
            if self._closed:
                return False

            if len(self._items) >= self._coalesce_threshold and self._try_coalesce_tail(
                item, delta_key
            ):
                cond.notify()
                return True

            while len(self._items) >= self._max_size and not self._closed:
                if self._try_coalesce_tail(item, delta_key):
                    cond.notify()
                    return True
                await cond.wait()

            if self._closed:
                return False

            if len(self._items) >= self._coalesce_threshold and self._try_coalesce_tail(
                item, delta_key
            ):
                cond.notify()
                return True

            self._items.append(item)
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
            item = self._items.popleft()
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
        self._pending: dict[str, asyncio.Future[ApprovalDecision]] = {}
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
                    decision=ApprovalDecision.DECLINE,
                ),
            )
            return ApprovalDecision.DECLINE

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

        sink = self._server._request_sink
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
        self._pending[req_id] = fut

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

    def cancel_all_pending(self) -> None:
        """Fail-closed: resolve all unfinished pending approval futures with CANCEL."""
        for fut in list(self._pending.values()):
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
        if self._engine is not None:
            self._engine.set_global_event_listener(self._emit_event)
        self._config: CodexConfig | None = config
        self._notification_sink: NotificationSink | None = notification_sink
        self._request_sink: RequestSink | None = request_sink
        self._approval_gate = _ServerApprovalGate(self)
        self._pty_manager = PtyManager()
        self._automations: AutomationScheduler | None = automations
        self._initialized = False
        self._turn_tasks: set[asyncio.Task[Turn]] = set()
        self._known_threads: set[str] = set()
        self._unsubscribed_threads: set[str] = set()
        self._sink_delivered_seq: dict[str, int] = {}
        self._thread_delivery_locks: dict[str, asyncio.Lock] = {}
        self._handlers: dict[str, RpcHandler] = {
            "initialize": self._handle_initialize,
            "config/read": self._handle_config_read,
            "config/update": self._handle_config_update,
            "thread/start": self._handle_thread_start,
            "thread/resume": self._handle_thread_resume,
            "thread/fork": self._handle_thread_fork,
            "thread/revert": self._handle_thread_revert,
            "thread/list": self._handle_thread_list,
            "thread/archive": self._handle_thread_archive,
            "thread/delete": self._handle_thread_delete,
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

    def set_notification_sink(self, sink: NotificationSink | None) -> None:
        """Attach or detach the async sink for server-to-client notifications."""
        self._notification_sink = sink
        self._sink_delivered_seq.clear()
        if sink is not None:
            self._unsubscribed_threads = set(self._known_threads)
        else:
            self._unsubscribed_threads.clear()

    def set_request_sink(self, sink: RequestSink | None) -> None:
        """Attach or detach the async sink for server-to-client requests."""
        self._request_sink = sink

    def cancel_pending_approvals(self) -> None:
        """Fail-closed: resolve all pending approval requests with CANCEL."""
        self._approval_gate.cancel_all_pending()

    def _mark_thread_subscribed(self, thread_id: str) -> None:
        self._known_threads.add(thread_id)
        self._unsubscribed_threads.discard(thread_id)

    async def handle_request(self, request: RpcRequest) -> RpcResponse:
        handler = self._handlers.get(request.method)
        if handler is None:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32601, message=f"Method not found: {request.method}"),
            )

        try:
            result = await handler(request.params)
            return RpcResponse(id=request.id, result=result)
        except ValidationError as exc:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32602, message=f"Invalid params: {exc}"),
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

    async def handle_notification(self, notification: RpcNotification) -> None:
        if notification.method == "initialized":
            self._initialized = True

    async def shutdown(self) -> None:
        """Cancel pending approvals, active turn tasks, and PTY sessions (fail-closed)."""
        self._approval_gate.cancel_all_pending()
        self._request_sink = None
        self._notification_sink = None
        tasks = list(self._turn_tasks)
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._turn_tasks.clear()
        await self._pty_manager.close_all()

    async def _emit_event(self, event: ProtocolEvent) -> None:
        thread_id: str | None = getattr(event, "thread_id", None)
        if thread_id is None and hasattr(event, "thread"):
            thread_obj = getattr(event, "thread", None)
            if thread_obj is not None and hasattr(thread_obj, "id"):
                thread_id = str(thread_obj.id)

        if thread_id is None:
            sink = self._notification_sink
            if sink is None:
                return
            await sink(RpcNotification(method="event", params=event.model_dump(mode="json")))
            return

        lock = self._thread_delivery_locks.setdefault(thread_id, asyncio.Lock())
        async with lock:
            self._known_threads.add(thread_id)
            sink = self._notification_sink
            if sink is None:
                return
            if thread_id in self._unsubscribed_threads:
                return
            if event.seq > 0:
                last_delivered = self._sink_delivered_seq.get(thread_id, 0)
                if event.seq <= last_delivered:
                    return
                self._sink_delivered_seq[thread_id] = event.seq
            await sink(RpcNotification(method="event", params=event.model_dump(mode="json")))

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

    async def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        InitializeParams.model_validate(params)
        result = InitializeResult(
            capabilities=ServerCapabilities(
                supports_pty=True,
                supports_worktrees=True,
                supports_subagents=True,
                supports_workflow=True,
            )
        )
        return result.model_dump(mode="json")

    async def _handle_config_read(self, _params: dict[str, Any]) -> dict[str, Any]:
        return {"config": self.engine.config.model_dump(mode="json")}

    async def _handle_config_update(self, params: dict[str, Any]) -> dict[str, Any]:
        new_cfg = CodexConfig.model_validate(params.get("config", params))
        self.engine.update_config(new_cfg)
        self._config = new_cfg
        if params.get("persist", False) is True:
            from codex_core import save_user_config

            save_user_config(new_cfg)
        return {"config": new_cfg.model_dump(mode="json")}

    async def _handle_thread_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadStartParams.model_validate(params)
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
        self._mark_thread_subscribed(thread.id)
        return ThreadStartResult(thread=thread).model_dump(mode="json")

    async def _handle_thread_resume(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadResumeParams.model_validate(params)
        self._mark_thread_subscribed(parsed.thread_id)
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
        self._mark_thread_subscribed(thread.id)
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
            self._known_threads.discard(parsed.thread_id)
            self._unsubscribed_threads.discard(parsed.thread_id)
            self._sink_delivered_seq.pop(parsed.thread_id, None)
        return ThreadDeleteResult(deleted=deleted).model_dump(mode="json")

    async def _handle_thread_compact_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadCompactParams.model_validate(params)
        self._mark_thread_subscribed(parsed.thread_id)
        item = await self.engine.compact_thread(
            parsed.thread_id,
            on_event=self._emit_event,
        )
        return ThreadCompactResult(item=item).model_dump(mode="json")

    async def _handle_thread_subscribe(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadSubscribeParams.model_validate(params)
        lock = self._thread_delivery_locks.setdefault(parsed.thread_id, asyncio.Lock())
        async with lock:
            self._known_threads.add(parsed.thread_id)
            events = await self.engine.read_events(
                parsed.thread_id,
                after_seq=parsed.after_seq,
            )
            replayed = 0
            last_seq = parsed.after_seq
            sink = self._notification_sink
            for ev in events:
                if ev.seq > parsed.after_seq:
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
            self._sink_delivered_seq[parsed.thread_id] = max(
                self._sink_delivered_seq.get(parsed.thread_id, 0),
                last_seq,
            )
            self._unsubscribed_threads.discard(parsed.thread_id)
        return {"replayed": replayed, "last_seq": last_seq}

    async def _handle_turn_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = TurnStartParams.model_validate(params)
        self._mark_thread_subscribed(parsed.thread_id)
        turn, task = await self.engine.start_turn_task(
            thread_id=parsed.thread_id,
            inputs=parsed.input,
            mode=parsed.mode,
            provider=parsed.provider,
            model=parsed.model,
            reasoning_effort=parsed.reasoning_effort,
            idempotency_key=parsed.idempotency_key,
            output_schema=parsed.output_schema,
            goal_verify_command=parsed.goal_verify_command,
            max_goal_rounds=parsed.max_goal_rounds,
            workflow_config=parsed.workflow_config,
            on_event=self._emit_event,
        )
        self._turn_tasks.add(task)
        task.add_done_callback(self._on_turn_task_done)
        return TurnStartResult(turn=turn).model_dump(mode="json")

    async def _handle_workflow_status(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowStatusParams.model_validate(params)
        state = self.engine.workflow_runner.get_state(parsed.thread_id)
        return WorkflowStatusResult(state=state).model_dump(mode="json")

    async def _handle_workflow_approve_plan(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = WorkflowApprovePlanParams.model_validate(params)
        self._mark_thread_subscribed(parsed.thread_id)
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
        self._mark_thread_subscribed(parsed.thread_id)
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
        self._mark_thread_subscribed(parsed.thread_id)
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
        self._mark_thread_subscribed(parsed.thread_id)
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

    async def _emit_terminal_output(self, session_id: str, data: str) -> None:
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
        session_id = await self._pty_manager.start(
            cwd=parsed.cwd,
            command=parsed.command,
            cols=parsed.cols,
            rows=parsed.rows,
            on_output=self._emit_terminal_output,
        )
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
