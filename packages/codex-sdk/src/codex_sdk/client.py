"""Async and sync client facades for codex-sdk."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from types import TracebackType
from typing import Any

from pydantic import TypeAdapter, ValidationError

from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    ClientCapabilities,
    ClientInfo,
    InitializeParams,
    InitializeResult,
    InputItem,
    ProtocolEvent,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    TextInput,
    Thread,
    ThreadStartParams,
    ThreadStartResult,
    ThreadSubscribeParams,
    Turn,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnInterruptParams,
    TurnInterruptResult,
    TurnStartParams,
    TurnStartResult,
    WorkMode,
    make_client_request_id,
)
from codex_sdk.transport import Transport

EventCallback = Callable[[ProtocolEvent], Awaitable[None]]
ApprovalHandler = Callable[[ApprovalRequestedEvent], Awaitable[ApprovalDecision]]

_PROTOCOL_EVENT_ADAPTER: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)
_TURN_QUEUE_MAXSIZE = 1024


class RpcCallError(RuntimeError):
    """Raised when codex-server returns a JSON-RPC error response."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message
        self.data = data


class TurnHandle:
    """Streaming handle for an in-flight or completed turn."""

    def __init__(
        self,
        client: AsyncCodex,
        turn: Turn,
        *,
        initial_events: list[ProtocolEvent] | None = None,
    ) -> None:
        self._client = client
        self._turn = turn
        initial = initial_events or []
        maxsize = max(_TURN_QUEUE_MAXSIZE, len(initial) + 2)
        self._queue: asyncio.Queue[ProtocolEvent | None] = asyncio.Queue(maxsize=maxsize)
        self._closed = False
        self._stream_exhausted = False
        self._terminal_event: TurnCompletedEvent | TurnFailedEvent | None = None

        for event in initial:
            self._enqueue_nowait(event)

    @property
    def thread_id(self) -> str:
        return self._turn.thread_id

    @property
    def turn_id(self) -> str:
        return self._turn.id

    @property
    def turn(self) -> Turn:
        return self._turn

    @property
    def _is_closed(self) -> bool:
        return self._closed

    def _enqueue_nowait(self, event: ProtocolEvent) -> None:
        if self._closed:
            return
        self._queue.put_nowait(event)
        if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
            self._terminal_event = event
            self._closed = True
            self._queue.put_nowait(None)

    async def _push(self, event: ProtocolEvent) -> None:
        if self._closed:
            return
        await self._queue.put(event)
        if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
            self._terminal_event = event
            self._closed = True
            await self._queue.put(None)

    def _close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._queue.put_nowait(None)
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                self._queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                self._queue.put_nowait(None)

    async def stream(self) -> AsyncIterator[ProtocolEvent]:
        """Yield protocol events for this turn until a terminal event arrives."""
        if self._stream_exhausted:
            return
        while True:
            item = await self._queue.get()
            if item is None:
                self._stream_exhausted = True
                break
            yield item

    async def wait(self) -> TurnCompletedEvent:
        """Drain remaining turn events and return TurnCompletedEvent (raises on failure)."""
        terminal: TurnCompletedEvent | TurnFailedEvent | None = None
        async for event in self.stream():
            if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
                terminal = event

        if terminal is None:
            terminal = self._terminal_event

        if isinstance(terminal, TurnFailedEvent):
            raise RuntimeError(terminal.error)
        if isinstance(terminal, TurnCompletedEvent):
            return terminal
        raise RuntimeError(f"Turn {self.turn_id} stream closed before completion")

    async def interrupt(self) -> bool:
        """Request interruption of this turn."""
        return await self._client.turn_interrupt(self.thread_id, self.turn_id)


class AsyncCodex:
    """Asynchronous Python SDK client for codex-py."""

    def __init__(
        self,
        transport: Transport,
        *,
        client_name: str = "codex-py-sdk",
        client_version: str = "0.1.0",
        on_event: EventCallback | None = None,
        approval_handler: ApprovalHandler | None = None,
    ) -> None:
        self._transport = transport
        self._client_info = ClientInfo(name=client_name, version=client_version)
        self._on_event = on_event
        self._approval_handler: ApprovalHandler | None = approval_handler
        self._next_id = 0
        self._server_info: InitializeResult | None = None
        self._turn_handles: dict[str, TurnHandle] = {}
        self._pending_turn_starts: dict[str, int] = {}
        self._early_events: dict[str, list[ProtocolEvent]] = {}
        self._early_event_threads: dict[str, str] = {}

    def set_approval_handler(self, handler: ApprovalHandler | None) -> None:
        """Attach or detach the async handler for server-initiated approval requests."""
        self._approval_handler = handler

    @property
    def server_info(self) -> InitializeResult | None:
        return self._server_info

    async def __aenter__(self) -> AsyncCodex:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def connect(self) -> InitializeResult:
        self._transport.set_notification_handler(self._handle_notification)
        self._transport.set_request_handler(self._handle_server_request)
        await self._transport.connect()
        params = InitializeParams(
            client_info=self._client_info,
            capabilities=ClientCapabilities(),
        )
        raw = await self.request("initialize", params.model_dump(mode="json"))
        self._server_info = InitializeResult.model_validate(raw)
        await self._transport.send_notification(RpcNotification(method="initialized"))
        return self._server_info

    async def close(self) -> None:
        for handle in list(self._turn_handles.values()):
            handle._close()
        self._turn_handles.clear()
        self._pending_turn_starts.clear()
        self._early_events.clear()
        self._early_event_threads.clear()
        self._transport.set_request_handler(None)
        self._transport.set_notification_handler(None)
        await self._transport.close()

    async def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._next_id += 1
        req = RpcRequest(
            id=make_client_request_id(self._next_id),
            method=method,
            params=params or {},
        )
        resp = await self._transport.send_request(req)
        if resp.error is not None:
            raise RpcCallError(resp.error.code, resp.error.message, resp.error.data)
        return resp.result

    async def thread_start(
        self,
        *,
        cwd: str,
        model: str | None = None,
        provider: str | None = None,
        title: str = "New thread",
        ephemeral: bool = False,
        approval_policy: ApprovalPolicy | None = None,
    ) -> Thread:
        params = ThreadStartParams(
            cwd=cwd,
            model=model,
            provider=provider,
            title=title,
            ephemeral=ephemeral,
            approval_policy=approval_policy,
        )
        raw = await self.request("thread/start", params.model_dump(mode="json"))
        return ThreadStartResult.model_validate(raw).thread

    async def turn_start(
        self,
        thread_id: str,
        inputs: list[InputItem] | str,
        *,
        mode: WorkMode = WorkMode.DEFAULT,
        idempotency_key: str | None = None,
    ) -> TurnHandle:
        normalized_inputs: list[InputItem] = (
            [TextInput(text=inputs)] if isinstance(inputs, str) else list(inputs)
        )
        params = TurnStartParams(
            thread_id=thread_id,
            input=normalized_inputs,
            mode=mode,
            idempotency_key=idempotency_key,
        )

        self._pending_turn_starts[thread_id] = self._pending_turn_starts.get(thread_id, 0) + 1
        succeeded = False
        try:
            raw = await self.request("turn/start", params.model_dump(mode="json"))
            turn = TurnStartResult.model_validate(raw).turn
            early = self._early_events.pop(turn.id, [])
            self._early_event_threads.pop(turn.id, None)
            handle = TurnHandle(self, turn, initial_events=early)
            if not handle._is_closed:
                self._turn_handles[turn.id] = handle
            succeeded = True
            return handle
        finally:
            remaining = self._pending_turn_starts.get(thread_id, 1) - 1
            if remaining <= 0:
                self._pending_turn_starts.pop(thread_id, None)
                if not succeeded:
                    stale_turn_ids = [
                        tid
                        for tid, thr in self._early_event_threads.items()
                        if thr == thread_id
                    ]
                    for tid in stale_turn_ids:
                        self._early_events.pop(tid, None)
                        self._early_event_threads.pop(tid, None)
            else:
                self._pending_turn_starts[thread_id] = remaining

    async def turn_interrupt(self, thread_id: str, turn_id: str) -> bool:
        params = TurnInterruptParams(thread_id=thread_id, turn_id=turn_id)
        raw = await self.request("turn/interrupt", params.model_dump(mode="json"))
        return TurnInterruptResult.model_validate(raw).interrupted

    async def thread_read_events(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> list[ProtocolEvent]:
        params = ThreadSubscribeParams(thread_id=thread_id, after_seq=after_seq)
        raw = await self.request("thread/read_events", params.model_dump(mode="json"))
        raw_events = raw.get("events", []) if isinstance(raw, dict) else []
        return [_PROTOCOL_EVENT_ADAPTER.validate_python(ev) for ev in raw_events]

    async def _handle_server_request(self, request: RpcRequest) -> RpcResponse:
        if request.method == "item/approval/request":
            try:
                event = ApprovalRequestedEvent.model_validate(request.params)
            except ValidationError as exc:
                return RpcResponse(
                    id=request.id,
                    error=RpcError(code=-32602, message=f"Invalid approval request params: {exc}"),
                )
            if self._approval_handler is not None:
                decision = await self._approval_handler(event)
            else:
                decision = ApprovalDecision.DECLINE
            return RpcResponse(id=request.id, result={"decision": decision.value})
        return RpcResponse(
            id=request.id,
            error=RpcError(
                code=-32601,
                message=f"Unsupported server request: {request.method}",
            ),
        )

    async def _handle_notification(self, notification: RpcNotification) -> None:
        if notification.method != "event":
            return

        event = _PROTOCOL_EVENT_ADAPTER.validate_python(notification.params)
        if self._on_event is not None:
            await self._on_event(event)

        turn_id = getattr(event, "turn_id", None)
        thread_id = getattr(event, "thread_id", None)
        if not isinstance(turn_id, str):
            return

        handle = self._turn_handles.get(turn_id)
        if handle is not None:
            await handle._push(event)
            if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
                self._turn_handles.pop(turn_id, None)
        elif isinstance(thread_id, str) and self._pending_turn_starts.get(thread_id, 0) > 0:
            self._early_events.setdefault(turn_id, []).append(event)
            self._early_event_threads[turn_id] = thread_id
