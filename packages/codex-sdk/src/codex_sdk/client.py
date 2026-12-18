"""Async client facade for codex-sdk."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from types import TracebackType
from typing import Any, Literal

from pydantic import TypeAdapter, ValidationError

from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    ClientCapabilities,
    ClientInfo,
    CodexConfig,
    ContextCompactionItem,
    InitializeParams,
    InitializeResult,
    InputItem,
    PermissionPathAccess,
    PermissionPathGrantParams,
    PermissionPathGrantResult,
    PermissionPathListParams,
    PermissionPathListResult,
    PermissionPathRevokeParams,
    PermissionPathRevokeResult,
    ProtocolEvent,
    ReasoningEffort,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    TextInput,
    Thread,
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
    TurnStatus,
    TurnSteerParams,
    TurnSteerResult,
    WorkflowApprovePlanParams,
    WorkflowApprovePlanResult,
    WorkflowAttachReferenceParams,
    WorkflowAttachReferenceResult,
    WorkflowConfig,
    WorkflowControlParams,
    WorkflowControlResult,
    WorkflowMilestone,
    WorkflowRollbackParams,
    WorkflowRollbackResult,
    WorkflowState,
    WorkflowStateChangedEvent,
    WorkflowStatusParams,
    WorkflowStatusResult,
    WorkMode,
    make_client_request_id,
)
from codex_sdk.transport import Transport

logger = logging.getLogger(__name__)

EventCallback = Callable[[ProtocolEvent], Awaitable[None]]
ApprovalHandler = Callable[[ApprovalRequestedEvent], Awaitable[ApprovalDecision]]

_PROTOCOL_EVENT_ADAPTER: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)
_TURN_QUEUE_MAXSIZE = 1024
_TERMINAL_EVENT_CACHE_MAXSIZE = 256
_EVENT_DISPATCH_DRAIN_TIMEOUT = 2.0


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
        self._failure: BaseException | None = None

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

    def _put_nonblocking(self, item: ProtocolEvent | None) -> None:
        """Enqueue ``item`` without ever blocking the transport/notification loop.

        When callers consume events via ``AsyncCodex(on_event=...)`` instead of iterating
        ``handle.stream()``, a blocking ``await queue.put(...)`` deadlocks the entire turn at
        ``maxsize`` events (e.g. 1024 tokens). Evicting the oldest buffered item guarantees
        bounded memory and zero deadlocks while keeping ``handle.wait()`` reliable.
        """
        try:
            self._queue.put_nowait(item)
            return
        except asyncio.QueueFull:
            pass
        with contextlib.suppress(asyncio.QueueEmpty):
            self._queue.get_nowait()
        with contextlib.suppress(asyncio.QueueFull):
            self._queue.put_nowait(item)

    def _enqueue_nowait(self, event: ProtocolEvent) -> None:
        if self._closed:
            return
        self._put_nonblocking(event)
        if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
            self._terminal_event = event
            self._closed = True
            self._put_nonblocking(None)

    async def _push(self, event: ProtocolEvent) -> None:
        self._enqueue_nowait(event)

    def detach(self) -> None:
        """Stop buffering events in this handle when events are consumed via ``on_event``."""
        self._client._detach_turn_handle(self.turn_id, self)
        self._close()
        while True:
            try:
                self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        with contextlib.suppress(asyncio.QueueFull):
            self._queue.put_nowait(None)

    def _close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._put_nonblocking(None)

    def _fail(self, exc: BaseException) -> None:
        if self._closed:
            return
        self._failure = exc
        self._closed = True
        self._put_nonblocking(None)

    async def stream(self) -> AsyncIterator[ProtocolEvent]:
        """Yield protocol events for this turn until a terminal event arrives."""
        if self._stream_exhausted:
            if self._failure is not None:
                raise self._failure
            return
        while True:
            item = await self._queue.get()
            if item is None:
                self._stream_exhausted = True
                if self._failure is not None:
                    raise self._failure
                break
            yield item

    async def wait(self) -> TurnCompletedEvent:
        """Drain remaining turn events and return TurnCompletedEvent (raises on failure)."""
        terminal: TurnCompletedEvent | TurnFailedEvent | None = None
        async for event in self.stream():
            if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
                terminal = event

        if self._failure is not None:
            raise self._failure

        if terminal is None:
            terminal = self._terminal_event

        await self._client._flush_event_callbacks()

        if isinstance(terminal, TurnFailedEvent):
            raise RuntimeError(terminal.error)
        if isinstance(terminal, TurnCompletedEvent):
            return terminal
        raise RuntimeError(f"Turn {self.turn_id} stream closed before completion")

    async def steer(self, inputs: list[InputItem] | str) -> bool:
        """Inject steering input into this active turn at the next iteration boundary."""
        return await self._client.turn_steer(self.thread_id, self.turn_id, inputs)

    async def interrupt(self) -> bool:
        """Request interruption of this turn."""
        return await self._client.turn_interrupt(self.thread_id, self.turn_id)


def _synthesize_terminal_event(turn: Turn) -> TurnCompletedEvent | TurnFailedEvent:
    """Synthesize a terminal protocol event from an already-terminal Turn snapshot."""
    if turn.status == TurnStatus.FAILED:
        return TurnFailedEvent(
            thread_id=turn.thread_id,
            turn_id=turn.id,
            error=turn.error or "Turn failed",
        )

    final_response = ""
    raw_final = getattr(turn, "final_response", None)
    if isinstance(raw_final, str) and raw_final:
        final_response = raw_final
    else:
        for item in reversed(turn.items):
            if isinstance(item, AgentMessageItem) and item.phase == "final_answer" and item.text:
                final_response = item.text
                break
        if not final_response:
            for item in reversed(turn.items):
                if isinstance(item, AgentMessageItem) and item.text:
                    final_response = item.text
                    break

    return TurnCompletedEvent(
        thread_id=turn.thread_id,
        turn_id=turn.id,
        status=turn.status,
        final_response=final_response,
        usage=turn.usage,
        duration_seconds=turn.duration_seconds,
        tokens_per_second=turn.tokens_per_second,
    )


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
        self._turn_handles: dict[str, list[TurnHandle]] = {}
        self._pending_turn_starts: dict[str, int] = {}
        self._early_events: dict[str, list[ProtocolEvent]] = {}
        self._early_event_threads: dict[str, str] = {}
        self._early_thread_events: dict[str, list[ProtocolEvent]] = {}
        self._terminal_events: dict[str, TurnCompletedEvent | TurnFailedEvent] = {}
        self._event_dispatch_queue: asyncio.Queue[ProtocolEvent | asyncio.Event | None] | None = (
            None
        )
        self._event_dispatch_task: asyncio.Task[None] | None = None

    def set_approval_handler(self, handler: ApprovalHandler | None) -> None:
        """Attach or detach the async handler for server-initiated approval requests."""
        self._approval_handler = handler

    def _detach_turn_handle(self, turn_id: str, handle: TurnHandle) -> None:
        handles = self._turn_handles.get(turn_id)
        if handles is not None:
            with contextlib.suppress(ValueError):
                handles.remove(handle)
            if not handles:
                self._turn_handles.pop(turn_id, None)

    def _record_terminal_event(
        self,
        turn_id: str,
        event: TurnCompletedEvent | TurnFailedEvent,
    ) -> None:
        self._terminal_events[turn_id] = event
        while len(self._terminal_events) > _TERMINAL_EVENT_CACHE_MAXSIZE:
            oldest_key = next(iter(self._terminal_events))
            self._terminal_events.pop(oldest_key, None)

    def _ensure_event_dispatcher(self) -> None:
        if self._event_dispatch_task is not None and not self._event_dispatch_task.done():
            return
        self._event_dispatch_queue = asyncio.Queue()
        self._event_dispatch_task = asyncio.create_task(self._event_dispatch_loop())

    async def _event_dispatch_loop(self) -> None:
        queue = self._event_dispatch_queue
        if queue is None:
            return
        try:
            while True:
                event = await queue.get()
                if event is None:
                    queue.task_done()
                    break
                if isinstance(event, asyncio.Event):
                    event.set()
                    queue.task_done()
                    continue
                callback = self._on_event
                if callback is not None:
                    try:
                        await callback(event)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.exception(
                            "User on_event callback failed for event type=%s",
                            getattr(event, "type", type(event).__name__),
                        )
                queue.task_done()
        except asyncio.CancelledError:
            raise
        finally:
            while True:
                try:
                    pending = queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
                if isinstance(pending, asyncio.Event):
                    pending.set()
                queue.task_done()

    async def _flush_event_callbacks(self) -> None:
        """Wait for previously queued ``on_event`` callbacks to complete (no-op inside callback)."""
        queue = self._event_dispatch_queue
        task = self._event_dispatch_task
        if queue is None or task is None or task.done():
            return
        if task is asyncio.current_task():
            return
        barrier = asyncio.Event()
        queue.put_nowait(barrier)
        barrier_waiter = asyncio.create_task(barrier.wait())
        try:
            done, _ = await asyncio.wait(
                {barrier_waiter, task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if barrier_waiter not in done:
                barrier_waiter.cancel()
        finally:
            if not barrier_waiter.done():
                barrier_waiter.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await barrier_waiter

    async def _stop_event_dispatcher(self) -> None:
        queue = self._event_dispatch_queue
        task = self._event_dispatch_task
        self._event_dispatch_queue = None
        self._event_dispatch_task = None
        if task is None:
            return
        if task is asyncio.current_task():
            return
        if not task.done():
            if queue is not None:
                queue.put_nowait(None)
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=_EVENT_DISPATCH_DRAIN_TIMEOUT)
            except TimeoutError:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            except (asyncio.CancelledError, Exception):
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        else:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task

    def _handle_disconnect(self, exc: BaseException | None) -> None:
        if isinstance(exc, ConnectionError):
            err = exc
        elif exc is not None:
            err = ConnectionError(f"Transport disconnected while turn was active: {exc}")
        else:
            err = ConnectionError("Transport disconnected while turn was active")

        active_handles = [
            handle
            for handles in list(self._turn_handles.values())
            for handle in handles
        ]
        self._turn_handles.clear()
        for handle in active_handles:
            handle._fail(err)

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
        if hasattr(self._transport, "set_disconnect_handler"):
            self._transport.set_disconnect_handler(self._handle_disconnect)
        try:
            await self._transport.connect()
            if self._on_event is not None:
                self._ensure_event_dispatcher()
            params = InitializeParams(
                client_info=self._client_info,
                capabilities=ClientCapabilities(),
            )
            raw = await self.request("initialize", params.model_dump(mode="json"))
            self._server_info = InitializeResult.model_validate(raw)
            await self._transport.send_notification(RpcNotification(method="initialized"))
            return self._server_info
        except BaseException:
            with contextlib.suppress(Exception):
                await self.close()
            raise

    async def close(self) -> None:
        self._transport.set_notification_handler(None)
        if hasattr(self._transport, "set_disconnect_handler"):
            self._transport.set_disconnect_handler(None)
        await self._stop_event_dispatcher()

        for handles in list(self._turn_handles.values()):
            for handle in handles:
                handle._close()
        self._turn_handles.clear()
        self._pending_turn_starts.clear()
        self._early_events.clear()
        self._early_event_threads.clear()
        self._early_thread_events.clear()
        self._terminal_events.clear()
        self._server_info = None
        self._transport.set_request_handler(None)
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

    async def config_read(self) -> CodexConfig:
        raw = await self.request("config/read")
        payload = raw.get("config", raw) if isinstance(raw, dict) else raw
        return CodexConfig.model_validate(payload)

    async def config_update(
        self,
        config: CodexConfig,
        *,
        persist: bool = False,
    ) -> CodexConfig:
        dumped = config.model_dump(mode="json")
        if (
            config.default_permissions is not None
            and config.default_permissions.strip()
            and "sandbox_mode" not in config.model_fields_set
        ):
            dumped.pop("sandbox_mode", None)
        raw = await self.request(
            "config/update",
            {
                "config": dumped,
                "persist": persist,
            },
        )
        payload = raw.get("config", raw) if isinstance(raw, dict) else raw
        return CodexConfig.model_validate(payload)

    async def permissions_grant_path(
        self,
        path: str,
        *,
        access: PermissionPathAccess = "ro",
        profile: str | None = None,
    ) -> PermissionPathGrantResult:
        params = PermissionPathGrantParams(path=path, access=access, profile=profile)
        raw = await self.request("permissions/grantPath", params.model_dump(mode="json"))
        return PermissionPathGrantResult.model_validate(raw)

    async def permissions_revoke_path(
        self,
        path: str,
        *,
        access: Literal["ro", "rw", "all"] = "all",
        profile: str | None = None,
    ) -> PermissionPathRevokeResult:
        params = PermissionPathRevokeParams(path=path, access=access, profile=profile)
        raw = await self.request("permissions/revokePath", params.model_dump(mode="json"))
        return PermissionPathRevokeResult.model_validate(raw)

    async def permissions_list_paths(
        self,
        *,
        profile: str | None = None,
    ) -> PermissionPathListResult:
        params = PermissionPathListParams(profile=profile)
        raw = await self.request("permissions/listPaths", params.model_dump(mode="json"))
        return PermissionPathListResult.model_validate(raw)

    async def thread_start(
        self,
        *,
        cwd: str,
        model: str | None = None,
        provider: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        title: str = "New thread",
        worktree_path: str | None = None,
        ephemeral: bool = False,
        approval_policy: ApprovalPolicy | None = None,
    ) -> Thread:
        params = ThreadStartParams(
            cwd=cwd,
            model=model,
            provider=provider,
            reasoning_effort=reasoning_effort,
            title=title,
            worktree_path=worktree_path,
            ephemeral=ephemeral,
            approval_policy=approval_policy,
        )
        raw = await self.request("thread/start", params.model_dump(mode="json"))
        return ThreadStartResult.model_validate(raw).thread

    async def thread_resume(
        self,
        thread_id: str,
        *,
        include_events: bool = False,
    ) -> ThreadResumeResult:
        params = ThreadResumeParams(thread_id=thread_id, include_events=include_events)
        raw = await self.request("thread/resume", params.model_dump(mode="json"))
        return ThreadResumeResult.model_validate(raw)

    async def thread_fork(
        self,
        thread_id: str,
        *,
        up_to_seq: int | None = None,
        before_item_id: str | None = None,
        title: str | None = None,
        cwd: str | None = None,
        worktree_path: str | None = None,
        model: str | None = None,
        provider: str | None = None,
    ) -> Thread:
        params = ThreadForkParams(
            thread_id=thread_id,
            up_to_seq=up_to_seq,
            before_item_id=before_item_id,
            title=title,
            cwd=cwd,
            worktree_path=worktree_path,
            model=model,
            provider=provider,
        )
        raw = await self.request("thread/fork", params.model_dump(mode="json"))
        return ThreadForkResult.model_validate(raw).thread

    async def thread_revert(
        self,
        thread_id: str,
        *,
        to_seq: int,
    ) -> ThreadRevertResult:
        params = ThreadRevertParams(thread_id=thread_id, to_seq=to_seq)
        raw = await self.request("thread/revert", params.model_dump(mode="json"))
        return ThreadRevertResult.model_validate(raw)

    async def thread_list(
        self,
        *,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 50,
    ) -> list[Thread]:
        params = ThreadListParams(
            include_archived=include_archived,
            query=query,
            limit=limit,
        )
        raw = await self.request("thread/list", params.model_dump(mode="json"))
        return ThreadListResult.model_validate(raw).threads

    async def thread_archive(
        self,
        thread_id: str,
        *,
        archived: bool = True,
    ) -> Thread:
        params = ThreadArchiveParams(thread_id=thread_id, archived=archived)
        raw = await self.request("thread/archive", params.model_dump(mode="json"))
        return ThreadArchiveResult.model_validate(raw).thread

    async def thread_delete(self, thread_id: str) -> bool:
        params = ThreadDeleteParams(thread_id=thread_id)
        raw = await self.request("thread/delete", params.model_dump(mode="json"))
        return ThreadDeleteResult.model_validate(raw).deleted

    async def thread_prune(
        self,
        *,
        retention_days: int | None = None,
        max_sessions: int | None = None,
        archived_only: bool | None = None,
        dry_run: bool = False,
    ) -> ThreadPruneResult:
        params = ThreadPruneParams(
            retention_days=retention_days,
            max_sessions=max_sessions,
            archived_only=archived_only,
            dry_run=dry_run,
        )
        raw = await self.request("thread/prune", params.model_dump(mode="json"))
        return ThreadPruneResult.model_validate(raw)

    async def thread_compact(self, thread_id: str) -> ContextCompactionItem:
        params = ThreadCompactParams(thread_id=thread_id)
        raw = await self.request("thread/compact/start", params.model_dump(mode="json"))
        return ThreadCompactResult.model_validate(raw).item

    async def thread_subscribe(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> dict[str, Any]:
        params = ThreadSubscribeParams(thread_id=thread_id, after_seq=after_seq)
        raw = await self.request("thread/subscribe", params.model_dump(mode="json"))
        return dict(raw) if isinstance(raw, dict) else {"replayed": 0, "last_seq": after_seq}

    async def turn_start(
        self,
        thread_id: str,
        inputs: list[InputItem] | str,
        *,
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        approval_policy: ApprovalPolicy | None = None,
        idempotency_key: str | None = None,
        output_schema: dict[str, Any] | None = None,
        goal_verify_command: str | None = None,
        max_goal_rounds: int = 3,
        workflow_config: WorkflowConfig | None = None,
    ) -> TurnHandle:
        normalized_inputs: list[InputItem] = (
            [TextInput(text=inputs)] if isinstance(inputs, str) else list(inputs)
        )
        params = TurnStartParams(
            thread_id=thread_id,
            input=normalized_inputs,
            mode=mode,
            provider=provider,
            model=model,
            reasoning_effort=reasoning_effort,
            approval_policy=approval_policy,
            idempotency_key=idempotency_key,
            output_schema=output_schema,
            goal_verify_command=goal_verify_command,
            max_goal_rounds=max_goal_rounds,
            workflow_config=workflow_config,
        )

        self._pending_turn_starts[thread_id] = self._pending_turn_starts.get(thread_id, 0) + 1
        try:
            raw = await self.request("turn/start", params.model_dump(mode="json"))
            turn = TurnStartResult.model_validate(raw).turn
            early = list(self._early_events.get(turn.id, ()))
            early_thread = list(self._early_thread_events.get(thread_id, ()))
            if early_thread:
                early = sorted([*early, *early_thread], key=lambda ev: ev.seq)

            has_terminal = any(
                isinstance(ev, (TurnCompletedEvent, TurnFailedEvent)) for ev in early
            )
            if not has_terminal:
                cached_terminal = self._terminal_events.get(turn.id)
                if cached_terminal is not None:
                    early.append(cached_terminal)
                elif turn.status.is_terminal:
                    synthesized = _synthesize_terminal_event(turn)
                    self._record_terminal_event(turn.id, synthesized)
                    early.append(synthesized)

            handle = TurnHandle(self, turn, initial_events=early)
            if not handle._is_closed:
                self._turn_handles.setdefault(turn.id, []).append(handle)
            return handle
        finally:
            remaining = self._pending_turn_starts.get(thread_id, 1) - 1
            if remaining <= 0:
                self._pending_turn_starts.pop(thread_id, None)
                stale_turn_ids = [
                    tid
                    for tid, thr in self._early_event_threads.items()
                    if thr == thread_id
                ]
                for tid in stale_turn_ids:
                    self._early_events.pop(tid, None)
                    self._early_event_threads.pop(tid, None)
                self._early_thread_events.pop(thread_id, None)
            else:
                self._pending_turn_starts[thread_id] = remaining

    async def run_turn(
        self,
        thread_id: str,
        inputs: list[InputItem] | str,
        *,
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        approval_policy: ApprovalPolicy | None = None,
        idempotency_key: str | None = None,
        output_schema: dict[str, Any] | None = None,
        goal_verify_command: str | None = None,
        max_goal_rounds: int = 3,
        workflow_config: WorkflowConfig | None = None,
    ) -> TurnCompletedEvent:
        handle = await self.turn_start(
            thread_id,
            inputs,
            mode=mode,
            provider=provider,
            model=model,
            reasoning_effort=reasoning_effort,
            approval_policy=approval_policy,
            idempotency_key=idempotency_key,
            output_schema=output_schema,
            goal_verify_command=goal_verify_command,
            max_goal_rounds=max_goal_rounds,
            workflow_config=workflow_config,
        )
        return await handle.wait()

    async def workflow_status(self, thread_id: str) -> WorkflowState | None:
        params = WorkflowStatusParams(thread_id=thread_id)
        raw = await self.request("workflow/status", params.model_dump(mode="json"))
        return WorkflowStatusResult.model_validate(raw).state

    async def workflow_approve_plan(
        self,
        thread_id: str,
        *,
        approved: bool = True,
        feedback: str = "",
        updated_spec: str | None = None,
        updated_milestones: list[WorkflowMilestone] | None = None,
    ) -> WorkflowState | None:
        params = WorkflowApprovePlanParams(
            thread_id=thread_id,
            approved=approved,
            feedback=feedback,
            updated_spec=updated_spec,
            updated_milestones=updated_milestones,
        )
        raw = await self.request("workflow/approve_plan", params.model_dump(mode="json"))
        return WorkflowApprovePlanResult.model_validate(raw).state

    async def workflow_pause(self, thread_id: str) -> WorkflowState | None:
        params = WorkflowControlParams(thread_id=thread_id, action="pause")
        raw = await self.request("workflow/control", params.model_dump(mode="json"))
        return WorkflowControlResult.model_validate(raw).state

    async def workflow_resume(self, thread_id: str) -> WorkflowState | None:
        params = WorkflowControlParams(thread_id=thread_id, action="resume")
        raw = await self.request("workflow/control", params.model_dump(mode="json"))
        return WorkflowControlResult.model_validate(raw).state

    async def workflow_cancel(self, thread_id: str) -> WorkflowState | None:
        params = WorkflowControlParams(thread_id=thread_id, action="cancel")
        raw = await self.request("workflow/control", params.model_dump(mode="json"))
        return WorkflowControlResult.model_validate(raw).state

    async def workflow_rollback(
        self,
        thread_id: str,
        checkpoint_id: str,
    ) -> tuple[bool, WorkflowState | None]:
        params = WorkflowRollbackParams(thread_id=thread_id, checkpoint_id=checkpoint_id)
        raw = await self.request("workflow/rollback", params.model_dump(mode="json"))
        result = WorkflowRollbackResult.model_validate(raw)
        return result.restored, result.state

    async def workflow_attach_reference(
        self,
        thread_id: str,
        path: str,
    ) -> tuple[str, WorkflowState | None]:
        params = WorkflowAttachReferenceParams(thread_id=thread_id, path=path)
        raw = await self.request("workflow/attach_reference", params.model_dump(mode="json"))
        result = WorkflowAttachReferenceResult.model_validate(raw)
        return result.attached_path, result.state

    async def turn_steer(
        self,
        thread_id: str,
        expected_turn_id: str,
        inputs: list[InputItem] | str,
    ) -> bool:
        normalized_inputs: list[InputItem] = (
            [TextInput(text=inputs)] if isinstance(inputs, str) else list(inputs)
        )
        params = TurnSteerParams(
            thread_id=thread_id,
            expected_turn_id=expected_turn_id,
            input=normalized_inputs,
        )
        raw = await self.request("turn/steer", params.model_dump(mode="json"))
        return TurnSteerResult.model_validate(raw).accepted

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

        try:
            event = _PROTOCOL_EVENT_ADAPTER.validate_python(notification.params)
        except ValidationError as exc:
            logger.warning("Ignoring invalid protocol event payload: %s", exc)
            return

        # 1. Route to internal TurnHandles and early-event buffers FIRST,
        # completely independent of user on_event callbacks.
        turn_id = getattr(event, "turn_id", None)
        thread_id = getattr(event, "thread_id", None)
        if not isinstance(turn_id, str):
            if isinstance(event, WorkflowStateChangedEvent):
                for handles in list(self._turn_handles.values()):
                    for active_handle in list(handles):
                        if active_handle.thread_id == event.thread_id:
                            await active_handle._push(event)
                if self._pending_turn_starts.get(event.thread_id, 0) > 0:
                    self._early_thread_events.setdefault(event.thread_id, []).append(event)
        else:
            handles = list(self._turn_handles.get(turn_id, ()))
            for handle in handles:
                await handle._push(event)
            if isinstance(thread_id, str) and self._pending_turn_starts.get(thread_id, 0) > 0:
                self._early_events.setdefault(turn_id, []).append(event)
                self._early_event_threads[turn_id] = thread_id
            if isinstance(event, (TurnCompletedEvent, TurnFailedEvent)):
                self._record_terminal_event(turn_id, event)
                self._turn_handles.pop(turn_id, None)

        # 2. Enqueue for ordered background user callback dispatch without blocking reader.
        if self._on_event is not None:
            self._ensure_event_dispatcher()
            if self._event_dispatch_queue is not None:
                self._event_dispatch_queue.put_nowait(event)
