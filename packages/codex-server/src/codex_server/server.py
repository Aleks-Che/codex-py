"""Headless JSON-RPC 2.0 app-server for codex-py."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Literal

from pydantic import ValidationError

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
    ServerRequestResolvedEvent,
    ThreadStartParams,
    ThreadStartResult,
    ThreadSubscribeParams,
    Turn,
    TurnInterruptParams,
    TurnInterruptResult,
    TurnStartParams,
    TurnStartResult,
    make_server_request_id,
)

if TYPE_CHECKING:
    from codex_core import CodexEngine

RpcHandler = Callable[[dict[str, Any]], Awaitable[Any]]
NotificationSink = Callable[[RpcNotification], Awaitable[None]]
RequestSink = Callable[[RpcRequest], Awaitable[RpcResponse]]
ApprovalKind = Literal["commandExecution", "fileChange", "permissions", "mcpToolCall"]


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


class CodexAppServer:
    """Routes bidirectional JSON-RPC requests to codex-core subsystems."""

    def __init__(
        self,
        engine: CodexEngine | None = None,
        notification_sink: NotificationSink | None = None,
        request_sink: RequestSink | None = None,
        config: CodexConfig | None = None,
    ) -> None:
        self._engine: CodexEngine | None = engine
        self._config: CodexConfig | None = config
        self._notification_sink: NotificationSink | None = notification_sink
        self._request_sink: RequestSink | None = request_sink
        self._approval_gate = _ServerApprovalGate(self)
        self._initialized = False
        self._turn_tasks: set[asyncio.Task[Turn]] = set()
        self._handlers: dict[str, RpcHandler] = {
            "initialize": self._handle_initialize,
            "thread/start": self._handle_thread_start,
            "turn/start": self._handle_turn_start,
            "turn/interrupt": self._handle_turn_interrupt,
            "thread/read_events": self._handle_thread_read_events,
        }

    @property
    def initialized(self) -> bool:
        return self._initialized

    @property
    def engine(self) -> CodexEngine:
        if self._engine is None:
            from codex_core import CodexEngine

            self._engine = CodexEngine(
                config=self._config,
                approval_gate=self._approval_gate,
            )
        return self._engine

    def set_notification_sink(self, sink: NotificationSink | None) -> None:
        """Attach or detach the async sink for server-to-client notifications."""
        self._notification_sink = sink

    def set_request_sink(self, sink: RequestSink | None) -> None:
        """Attach or detach the async sink for server-to-client requests."""
        self._request_sink = sink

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
        except Exception as exc:  # pragma: no cover - safety net
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32603, message=str(exc)),
            )

    async def handle_notification(self, notification: RpcNotification) -> None:
        if notification.method == "initialized":
            self._initialized = True

    async def shutdown(self) -> None:
        """Cancel pending approvals and active turn tasks (fail-closed)."""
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

    async def _emit_event(self, event: ProtocolEvent) -> None:
        sink = self._notification_sink
        if sink is None:
            return
        notification = RpcNotification(
            method="event",
            params=event.model_dump(mode="json"),
        )
        await sink(notification)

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
        result = InitializeResult()
        return result.model_dump(mode="json")

    async def _handle_thread_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadStartParams.model_validate(params)
        thread = await self.engine.start_thread(
            cwd=parsed.cwd,
            model=parsed.model,
            provider=parsed.provider,
            title=parsed.title,
            ephemeral=parsed.ephemeral,
            approval_policy=parsed.approval_policy,
            on_event=self._emit_event,
        )
        return ThreadStartResult(thread=thread).model_dump(mode="json")

    async def _handle_turn_start(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = TurnStartParams.model_validate(params)
        turn, task = await self.engine.start_turn_task(
            thread_id=parsed.thread_id,
            inputs=parsed.input,
            mode=parsed.mode,
            idempotency_key=parsed.idempotency_key,
            on_event=self._emit_event,
        )
        self._turn_tasks.add(task)
        task.add_done_callback(self._on_turn_task_done)
        return TurnStartResult(turn=turn).model_dump(mode="json")

    async def _handle_turn_interrupt(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = TurnInterruptParams.model_validate(params)
        interrupted = await self.engine.interrupt_turn(parsed.thread_id, parsed.turn_id)
        return TurnInterruptResult(interrupted=interrupted).model_dump(mode="json")

    async def _handle_thread_read_events(self, params: dict[str, Any]) -> dict[str, Any]:
        parsed = ThreadSubscribeParams.model_validate(params)
        events = await self.engine.read_events(parsed.thread_id, after_seq=parsed.after_seq)
        return {"events": [ev.model_dump(mode="json") for ev in events]}
