"""Headless JSON-RPC 2.0 app-server for codex-py."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from codex_protocol import (
    InitializeParams,
    InitializeResult,
    ProtocolEvent,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    ThreadStartParams,
    ThreadStartResult,
    ThreadSubscribeParams,
    Turn,
    TurnInterruptParams,
    TurnInterruptResult,
    TurnStartParams,
    TurnStartResult,
)

if TYPE_CHECKING:
    from codex_core import CodexEngine

RpcHandler = Callable[[dict[str, Any]], Awaitable[Any]]
NotificationSink = Callable[[RpcNotification], Awaitable[None]]


class CodexAppServer:
    """Routes bidirectional JSON-RPC requests to codex-core subsystems."""

    def __init__(
        self,
        engine: CodexEngine | None = None,
        notification_sink: NotificationSink | None = None,
    ) -> None:
        self._engine: CodexEngine | None = engine
        self._notification_sink: NotificationSink | None = notification_sink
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

            self._engine = CodexEngine()
        return self._engine

    def set_notification_sink(self, sink: NotificationSink | None) -> None:
        """Attach or detach the async sink for server-to-client notifications."""
        self._notification_sink = sink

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
        """Cancel and await all running background turn tasks (fail-closed)."""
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
