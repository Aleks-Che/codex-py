"""Synchronous Python SDK facade wrapping AsyncCodex on a background event-loop thread."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import threading
from collections.abc import AsyncIterator, Callable, Coroutine, Iterator
from types import TracebackType
from typing import Any, Literal, TypeVar

from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    ContextCompactionItem,
    InitializeResult,
    InputItem,
    PermissionPathAccess,
    PermissionPathGrantResult,
    PermissionPathListResult,
    PermissionPathRevokeResult,
    ProtocolEvent,
    ReasoningEffort,
    Thread,
    ThreadPruneResult,
    ThreadResumeResult,
    ThreadRevertResult,
    Turn,
    TurnCompletedEvent,
    WorkflowConfig,
    WorkflowMilestone,
    WorkflowState,
    WorkMode,
)
from codex_sdk.client import ApprovalHandler, AsyncCodex, EventCallback, TurnHandle
from codex_sdk.transport import Transport

SyncEventCallback = Callable[[ProtocolEvent], None]
SyncApprovalHandler = Callable[[ApprovalRequestedEvent], ApprovalDecision]

_T = TypeVar("_T")


async def _pull_next(
    aiter: AsyncIterator[ProtocolEvent],
) -> tuple[bool, ProtocolEvent | None]:
    try:
        item = await aiter.__anext__()
    except StopAsyncIteration:
        return False, None
    return True, item


class SyncTurnHandle:
    """Synchronous streaming handle wrapping ``TurnHandle``."""

    def __init__(self, client: Codex, handle: TurnHandle) -> None:
        self._client = client
        self._handle = handle

    @property
    def thread_id(self) -> str:
        return self._handle.thread_id

    @property
    def turn_id(self) -> str:
        return self._handle.turn_id

    @property
    def turn(self) -> Turn:
        return self._handle.turn

    def stream(self) -> Iterator[ProtocolEvent]:
        """Yield protocol events synchronously until the turn completes."""
        aiter = self._handle.stream().__aiter__()
        while True:
            has_next, event = self._client._run(_pull_next(aiter))
            if not has_next or event is None:
                break
            yield event

    def wait(self) -> TurnCompletedEvent:
        """Drain remaining turn events and return ``TurnCompletedEvent``."""
        return self._client._run(self._handle.wait())

    def steer(self, inputs: list[InputItem] | str) -> bool:
        """Inject steering input into this active turn at the next iteration boundary."""
        return self._client._run(self._handle.steer(inputs))

    def interrupt(self) -> bool:
        """Request interruption of this turn."""
        return self._client._run(self._handle.interrupt())


class Codex:
    """Synchronous Python SDK client backed by a dedicated asyncio event-loop thread."""

    def __init__(
        self,
        transport: Transport,
        *,
        client_name: str = "codex-py-sdk",
        client_version: str = "0.1.0",
        on_event: SyncEventCallback | None = None,
        approval_handler: SyncApprovalHandler | None = None,
    ) -> None:
        self._transport = transport
        self._client_name = client_name
        self._client_version = client_version
        self._on_event = on_event
        self._approval_handler = approval_handler

        self._callback_executor: concurrent.futures.ThreadPoolExecutor | None = None
        self._callback_thread_ident: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._connected = False
        self._closed = False

        async_on_event = self._wrap_event_callback(on_event)
        async_approval = self._wrap_approval_handler(approval_handler)
        self._async_client = AsyncCodex(
            transport,
            client_name=client_name,
            client_version=client_version,
            on_event=async_on_event,
            approval_handler=async_approval,
        )

    def _ensure_callback_executor(self) -> concurrent.futures.ThreadPoolExecutor:
        if self._callback_executor is None:
            self._callback_executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=1,
                thread_name_prefix="codex-sdk-sync-cb",
            )
        return self._callback_executor

    def _wrap_event_callback(self, callback: SyncEventCallback | None) -> EventCallback | None:
        if callback is None:
            return None

        def _invoke_in_worker(event: ProtocolEvent) -> None:
            self._callback_thread_ident = threading.get_ident()
            callback(event)

        async def _async_cb(event: ProtocolEvent) -> None:
            loop = asyncio.get_running_loop()
            executor = self._ensure_callback_executor()
            await loop.run_in_executor(executor, _invoke_in_worker, event)

        return _async_cb

    @staticmethod
    def _wrap_approval_handler(
        handler: SyncApprovalHandler | None,
    ) -> ApprovalHandler | None:
        if handler is None:
            return None

        async def _async_handler(event: ApprovalRequestedEvent) -> ApprovalDecision:
            return await asyncio.to_thread(handler, event)

        return _async_handler

    def _start_loop_thread(self) -> None:
        if self._loop is not None and not self._loop.is_closed():
            return
        ready = threading.Event()
        loop_holder: list[asyncio.AbstractEventLoop] = []

        def _loop_main() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop_holder.append(loop)
            ready.set()
            try:
                loop.run_forever()
            finally:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    with contextlib.suppress(Exception):
                        loop.run_until_complete(
                            asyncio.gather(*pending, return_exceptions=True)
                        )
                with contextlib.suppress(Exception):
                    loop.run_until_complete(loop.shutdown_asyncgens())
                loop.close()

        thread = threading.Thread(
            target=_loop_main,
            name="codex-sdk-sync-loop",
            daemon=True,
        )
        thread.start()
        ready.wait()
        self._loop = loop_holder[0]
        self._thread = thread

    def _run(self, coro: Coroutine[Any, Any, _T]) -> _T:
        loop = self._loop
        if loop is None or loop.is_closed():
            coro.close()
            raise RuntimeError("Codex client is not connected")
        future: concurrent.futures.Future[_T] = asyncio.run_coroutine_threadsafe(coro, loop)
        return future.result()

    @property
    def server_info(self) -> InitializeResult | None:
        return self._async_client.server_info

    def set_approval_handler(self, handler: SyncApprovalHandler | None) -> None:
        """Attach or detach a synchronous approval handler."""
        self._approval_handler = handler
        self._async_client.set_approval_handler(self._wrap_approval_handler(handler))

    def __enter__(self) -> Codex:
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def connect(self) -> InitializeResult:
        """Start the background event loop and complete the JSON-RPC handshake."""
        if self._connected and self._async_client.server_info is not None:
            return self._async_client.server_info
        self._closed = False
        self._start_loop_thread()
        try:
            result = self._run(self._async_client.connect())
        except BaseException:
            self.close()
            raise
        self._connected = True
        return result

    def close(self) -> None:
        """Close the client, transport, callback worker, and background asyncio loop thread."""
        if self._closed:
            return
        self._closed = True
        self._connected = False

        loop = self._loop
        thread = self._thread

        if loop is not None and not loop.is_closed():
            with contextlib.suppress(Exception):
                future = asyncio.run_coroutine_threadsafe(self._async_client.close(), loop)
                future.result(timeout=10.0)
            self._loop = None
            self._thread = None
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(loop.stop)
        else:
            self._loop = None
            self._thread = None

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5.0)

        executor = self._callback_executor
        self._callback_executor = None
        if executor is not None:
            wait = threading.get_ident() != self._callback_thread_ident
            executor.shutdown(wait=wait, cancel_futures=True)
        self._callback_thread_ident = None

    def config_read(self) -> CodexConfig:
        return self._run(self._async_client.config_read())

    def config_update(
        self,
        config: CodexConfig,
        *,
        persist: bool = False,
    ) -> CodexConfig:
        return self._run(self._async_client.config_update(config, persist=persist))

    def permissions_grant_path(
        self,
        path: str,
        *,
        access: PermissionPathAccess = "ro",
        profile: str | None = None,
    ) -> PermissionPathGrantResult:
        return self._run(
            self._async_client.permissions_grant_path(
                path,
                access=access,
                profile=profile,
            )
        )

    def permissions_revoke_path(
        self,
        path: str,
        *,
        access: Literal["ro", "rw", "all"] = "all",
        profile: str | None = None,
    ) -> PermissionPathRevokeResult:
        return self._run(
            self._async_client.permissions_revoke_path(
                path,
                access=access,
                profile=profile,
            )
        )

    def permissions_list_paths(
        self,
        *,
        profile: str | None = None,
    ) -> PermissionPathListResult:
        return self._run(self._async_client.permissions_list_paths(profile=profile))

    def thread_start(
        self,
        *,
        cwd: str,
        model: str | None = None,
        provider: str | None = None,
        title: str = "New thread",
        ephemeral: bool = False,
        approval_policy: ApprovalPolicy | None = None,
    ) -> Thread:
        return self._run(
            self._async_client.thread_start(
                cwd=cwd,
                model=model,
                provider=provider,
                title=title,
                ephemeral=ephemeral,
                approval_policy=approval_policy,
            )
        )

    def thread_resume(
        self,
        thread_id: str,
        *,
        include_events: bool = False,
    ) -> ThreadResumeResult:
        return self._run(
            self._async_client.thread_resume(
                thread_id,
                include_events=include_events,
            )
        )

    def thread_fork(
        self,
        thread_id: str,
        *,
        up_to_seq: int | None = None,
        title: str | None = None,
    ) -> Thread:
        return self._run(
            self._async_client.thread_fork(
                thread_id,
                up_to_seq=up_to_seq,
                title=title,
            )
        )

    def thread_revert(
        self,
        thread_id: str,
        *,
        to_seq: int,
    ) -> ThreadRevertResult:
        return self._run(
            self._async_client.thread_revert(
                thread_id,
                to_seq=to_seq,
            )
        )

    def thread_list(
        self,
        *,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 50,
    ) -> list[Thread]:
        return self._run(
            self._async_client.thread_list(
                include_archived=include_archived,
                query=query,
                limit=limit,
            )
        )

    def thread_archive(
        self,
        thread_id: str,
        *,
        archived: bool = True,
    ) -> Thread:
        return self._run(
            self._async_client.thread_archive(
                thread_id,
                archived=archived,
            )
        )

    def thread_delete(self, thread_id: str) -> bool:
        return self._run(self._async_client.thread_delete(thread_id))

    def thread_prune(
        self,
        *,
        retention_days: int | None = None,
        max_sessions: int | None = None,
        archived_only: bool | None = None,
        dry_run: bool = False,
    ) -> ThreadPruneResult:
        return self._run(
            self._async_client.thread_prune(
                retention_days=retention_days,
                max_sessions=max_sessions,
                archived_only=archived_only,
                dry_run=dry_run,
            )
        )

    def thread_compact(self, thread_id: str) -> ContextCompactionItem:
        return self._run(self._async_client.thread_compact(thread_id))

    def thread_subscribe(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> dict[str, Any]:
        return self._run(
            self._async_client.thread_subscribe(
                thread_id,
                after_seq=after_seq,
            )
        )

    def turn_start(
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
    ) -> SyncTurnHandle:
        handle = self._run(
            self._async_client.turn_start(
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
        )
        return SyncTurnHandle(self, handle)

    def run_turn(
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
        return self._run(
            self._async_client.run_turn(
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
        )

    def workflow_status(self, thread_id: str) -> WorkflowState | None:
        return self._run(self._async_client.workflow_status(thread_id))

    def workflow_approve_plan(
        self,
        thread_id: str,
        *,
        approved: bool = True,
        feedback: str = "",
        updated_spec: str | None = None,
        updated_milestones: list[WorkflowMilestone] | None = None,
    ) -> WorkflowState | None:
        return self._run(
            self._async_client.workflow_approve_plan(
                thread_id,
                approved=approved,
                feedback=feedback,
                updated_spec=updated_spec,
                updated_milestones=updated_milestones,
            )
        )

    def workflow_pause(self, thread_id: str) -> WorkflowState | None:
        return self._run(self._async_client.workflow_pause(thread_id))

    def workflow_resume(self, thread_id: str) -> WorkflowState | None:
        return self._run(self._async_client.workflow_resume(thread_id))

    def workflow_cancel(self, thread_id: str) -> WorkflowState | None:
        return self._run(self._async_client.workflow_cancel(thread_id))

    def workflow_rollback(
        self,
        thread_id: str,
        checkpoint_id: str,
    ) -> tuple[bool, WorkflowState | None]:
        return self._run(self._async_client.workflow_rollback(thread_id, checkpoint_id))

    def workflow_attach_reference(
        self,
        thread_id: str,
        path: str,
    ) -> tuple[str, WorkflowState | None]:
        return self._run(self._async_client.workflow_attach_reference(thread_id, path))

    def turn_steer(
        self,
        thread_id: str,
        expected_turn_id: str,
        inputs: list[InputItem] | str,
    ) -> bool:
        return self._run(
            self._async_client.turn_steer(
                thread_id,
                expected_turn_id,
                inputs,
            )
        )

    def turn_interrupt(self, thread_id: str, turn_id: str) -> bool:
        return self._run(self._async_client.turn_interrupt(thread_id, turn_id))

    def thread_read_events(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> list[ProtocolEvent]:
        return self._run(
            self._async_client.thread_read_events(
                thread_id,
                after_seq=after_seq,
            )
        )
