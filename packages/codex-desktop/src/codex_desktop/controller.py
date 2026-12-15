"""Async desktop backend controller bridging PySide6 UI with codex-server & codex-sdk."""

from __future__ import annotations

import asyncio
import contextlib
import os
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING
from uuid import uuid4

from codex_core import load_config, save_user_config
from codex_desktop.state import (
    DeltaKey,
    PendingApprovalState,
    ProjectWorkspace,
    RenderThrottler,
    ThreadUiModel,
)
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    CommandExecutionItem,
    ErrorEvent,
    FileChangeItem,
    FunctionCallOutputItem,
    InputItem,
    ItemCompletedEvent,
    ItemDeltaEvent,
    ItemStartedEvent,
    ItemStatusChangedEvent,
    McpToolCallItem,
    ProtocolEvent,
    ReasoningItem,
    ServerRequestResolvedEvent,
    TextInput,
    Thread,
    ThreadItem,
    ThreadStartedEvent,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    WorkMode,
)
from codex_sdk import (
    AsyncCodex,
    InProcessTransport,
    Transport,
    TurnHandle,
    WebSocketTransport,
)
from codex_server import CodexAppServer, WebSocketAppServer

if TYPE_CHECKING:
    from codex_core import CodexEngine

StateChangedCallback = Callable[[str], None]
DeltaFlushCallback = Callable[[dict[tuple[str, str, str], str]], None]
ApprovalRequestedCallback = Callable[[ApprovalRequestedEvent], None]
ApprovalResolvedCallback = Callable[[str, str], None]

_DEFAULT_CONTEXT_WINDOW = 128_000


def _describe_item_activity(item: ThreadItem) -> str | None:
    if isinstance(item, ReasoningItem):
        return "Reasoning..."
    if isinstance(item, AgentMessageItem):
        return "Streaming response..."
    if isinstance(item, CommandExecutionItem):
        cmd_preview = item.command.strip()
        if len(cmd_preview) > 64:
            cmd_preview = f"{cmd_preview[:61]}..."
        return f"Running command: {cmd_preview}"
    if isinstance(item, FileChangeItem):
        paths = ", ".join(c.path for c in item.changes[:2])
        return f"Editing files: {paths}" if paths else "Applying file changes..."
    if isinstance(item, FunctionCallOutputItem):
        return f"Running tool: {item.tool_name}..."
    if isinstance(item, McpToolCallItem):
        return f"Calling MCP: {item.server}/{item.tool}..."
    return None


def _normalize_folder_path(folder: str | Path) -> str:
    """Resolve a workspace folder path into a canonical cross-platform string."""
    return str(Path(folder).expanduser().resolve())


def _folder_key(path_str: str) -> str:
    """Return an OS-normalized comparison key for folder deduplication."""
    return os.path.normcase(path_str)


class DesktopBackendController:
    """Owns the local app-server, AsyncCodex client, UI state store, and RenderThrottler."""

    def __init__(
        self,
        engine: CodexEngine | None = None,
        use_websocket: bool = False,
        on_state_changed: Callable[[str], None] | None = None,
        on_delta_flush: Callable[[dict[tuple[str, str, str], str]], None] | None = None,
        on_approval_requested: Callable[[ApprovalRequestedEvent], None] | None = None,
        on_approval_resolved: Callable[[str, str], None] | None = None,
        *,
        config: CodexConfig | None = None,
    ) -> None:
        self._engine: CodexEngine | None = engine
        self._use_websocket: bool = use_websocket
        self._on_state_changed: StateChangedCallback | None = on_state_changed
        self._on_delta_flush: DeltaFlushCallback | None = on_delta_flush
        self._on_approval_requested: ApprovalRequestedCallback | None = on_approval_requested
        self._on_approval_resolved: ApprovalResolvedCallback | None = on_approval_resolved

        if config is not None:
            self._config: CodexConfig = config.model_copy(deep=True)
            self._config_dirty: bool = True
        elif engine is not None:
            self._config = engine.config.model_copy(deep=True)
            self._config_dirty = False
        else:
            self._config = load_config().config
            self._config_dirty = False

        self._throttler = RenderThrottler(on_flush=self._handle_throttler_flush, interval_ms=33)

        self._server: CodexAppServer | None = None
        self._ws_server: WebSocketAppServer | None = None
        self._client: AsyncCodex | None = None
        self._started: bool = False

        self._projects: dict[str, ProjectWorkspace] = {}
        self._project_by_primary: dict[str, str] = {}
        self._threads: dict[str, ThreadUiModel] = {}
        self._active_turns: dict[str, TurnHandle] = {}
        self._completed_turn_ids: set[str] = set()
        self._orphan_approvals: dict[tuple[str, str], PendingApprovalState] = {}
        self._resolved_approval_ids: set[str] = set()

    @property
    def config(self) -> CodexConfig:
        """Return the active runtime ``CodexConfig`` for this desktop controller."""
        return self._config

    @property
    def throttler(self) -> RenderThrottler:
        """Return the 30-60 FPS coalescing RenderThrottler used for streaming deltas."""
        return self._throttler

    @property
    def is_started(self) -> bool:
        """Return ``True`` when the local server and SDK client are connected."""
        return self._started

    @property
    def client(self) -> AsyncCodex | None:
        """Return the active AsyncCodex SDK client once started."""
        return self._client

    @property
    def ws_server(self) -> WebSocketAppServer | None:
        """Return the local WebSocketAppServer when ``use_websocket=True``."""
        return self._ws_server

    async def __aenter__(self) -> DesktopBackendController:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def start(self) -> None:
        """Start the local CodexAppServer (and optional WebSocket server) and connect AsyncCodex."""
        if self._started:
            return

        try:
            self._server = CodexAppServer(engine=self._engine)
            if self._engine is not None and self._engine.approval_gate is None:
                self._engine._approval_gate = self._server.approval_gate

            transport: Transport
            if self._use_websocket:
                self._ws_server = WebSocketAppServer(
                    self._server,
                    host="127.0.0.1",
                    port=0,
                )
                await self._ws_server.start()
                transport = WebSocketTransport(
                    self._ws_server.url,
                    token=self._ws_server.token,
                )
            else:
                transport = InProcessTransport(self._server)

            self._client = AsyncCodex(
                transport,
                client_name="codex-py-desktop",
                client_version="0.1.0",
                on_event=self._handle_event,
                approval_handler=self._handle_approval_request,
            )
            await self._client.connect()
            if self._config_dirty:
                updated = await self._client.config_update(self._config, persist=False)
                self._config = updated.model_copy(deep=True)
                self._config_dirty = False
            else:
                server_cfg = await self._client.config_read()
                self._config = server_cfg.model_copy(deep=True)
            self._started = True
        except BaseException:
            await self.close()
            raise

    async def update_config(
        self,
        config: CodexConfig,
        *,
        persist: bool = True,
    ) -> CodexConfig:
        """Apply a new ``CodexConfig`` live (and optionally persist to ``config.toml``)."""
        if self._started and self._client is not None:
            updated = await self._client.config_update(config, persist=persist)
            self._config = updated.model_copy(deep=True)
            self._config_dirty = False
        else:
            updated = config.model_copy(deep=True)
            if persist:
                save_user_config(updated)
            self._config = updated
            if self._engine is not None:
                self._engine.update_config(updated)
            self._config_dirty = True

        for model in self._threads.values():
            model.context_window = self._config.model_context_window
        return self._config

    async def close(self) -> None:
        """Cancel pending approvals/timers, disconnect AsyncCodex, and shut down the server."""
        self._started = False
        self._throttler.cancel()
        self._cancel_all_pending_approvals()
        self._active_turns.clear()

        client = self._client
        ws_server = self._ws_server
        server = self._server
        self._client = None
        self._ws_server = None
        self._server = None

        if client is not None:
            with contextlib.suppress(Exception):
                await client.close()
        if ws_server is not None:
            with contextlib.suppress(Exception):
                await ws_server.close()
        elif server is not None:
            with contextlib.suppress(Exception):
                await server.shutdown()

    def add_project(
        self,
        folder: str | Path,
        *,
        extra_folders: list[str | Path] | None = None,
    ) -> ProjectWorkspace:
        """Register a single- or multi-folder project workspace in the desktop state store."""
        primary = _normalize_folder_path(folder)
        primary_key = _folder_key(primary)

        ordered_folders: list[str] = [primary]
        seen_keys: set[str] = {primary_key}
        if extra_folders is not None:
            for extra in extra_folders:
                normalized = _normalize_folder_path(extra)
                norm_key = _folder_key(normalized)
                if norm_key not in seen_keys:
                    seen_keys.add(norm_key)
                    ordered_folders.append(normalized)

        existing_id = self._project_by_primary.get(primary_key)
        if existing_id is not None and existing_id in self._projects:
            workspace = self._projects[existing_id]
            existing_keys = {_folder_key(path) for path in workspace.folders}
            for candidate in ordered_folders:
                candidate_key = _folder_key(candidate)
                if candidate_key not in existing_keys:
                    workspace.folders.append(candidate)
                    existing_keys.add(candidate_key)
            return workspace

        workspace_id = f"proj_{uuid4().hex[:10]}"
        name = Path(primary).name or primary
        workspace = ProjectWorkspace(
            id=workspace_id,
            name=name,
            folders=ordered_folders,
        )
        self._projects[workspace_id] = workspace
        self._project_by_primary[primary_key] = workspace_id
        return workspace

    def list_projects(self) -> list[ProjectWorkspace]:
        """Return all registered project workspaces in insertion order."""
        return list(self._projects.values())

    async def create_thread(
        self,
        *,
        cwd: str,
        provider: str | None = None,
        model: str | None = None,
        title: str = "New thread",
        approval_policy: ApprovalPolicy | None = None,
    ) -> ThreadUiModel:
        """Create a new persistent thread via AsyncCodex and register its UI model."""
        client = self._require_client()
        resolved_provider = provider if provider is not None else self._config.model_provider
        resolved_model = model if model is not None else self._config.model
        resolved_policy = (
            approval_policy if approval_policy is not None else self._config.approval_policy
        )
        thread = await client.thread_start(
            cwd=cwd,
            provider=resolved_provider,
            model=resolved_model,
            title=title,
            approval_policy=resolved_policy,
        )
        model_obj = self._ensure_thread_model(thread)
        self._notify_state_changed(thread.id)
        return model_obj

    async def refresh_threads(self, *, query: str | None = None) -> list[Thread]:
        """Fetch threads from the backend (with optional FTS5 query) and sync UI models."""
        client = self._require_client()
        threads = await client.thread_list(query=query)
        for thread in threads:
            self._ensure_thread_model(thread)
        return threads

    async def send_prompt(
        self,
        thread_id: str,
        text: str,
        *,
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        attachments: list[InputItem] | None = None,
    ) -> TurnHandle:
        """Start a turn on ``thread_id`` concurrently without blocking other threads."""
        client = self._require_client()
        inputs: list[InputItem] = []
        if text or not attachments:
            inputs.append(TextInput(text=text))
        if attachments:
            inputs.extend(attachments)

        ui_model = self._threads.get(thread_id)
        if ui_model is not None:
            if provider is not None:
                ui_model.thread.provider = provider
            if model is not None:
                ui_model.thread.model = model
            ui_model.run_state = "running"
            ui_model.last_error = None
            ui_model.activity_text = (
                f"Thinking ({ui_model.thread.provider} / {ui_model.thread.model})..."
            )
            self._notify_state_changed(thread_id)

        try:
            handle = await client.turn_start(
                thread_id,
                inputs,
                mode=mode,
                provider=provider,
                model=model,
            )
        except BaseException as exc:
            if ui_model is not None:
                ui_model.run_state = "error"
                ui_model.last_error = str(exc)
                ui_model.activity_text = ""
                self._notify_state_changed(thread_id)
            raise

        if handle.turn_id not in self._completed_turn_ids:
            self._active_turns[thread_id] = handle
        return handle

    async def interrupt_thread(self, thread_id: str) -> bool:
        """Interrupt the currently running turn on ``thread_id``, if any."""
        client = self._require_client()
        handle = self._active_turns.get(thread_id)
        if handle is None:
            return False

        interrupted = await client.turn_interrupt(thread_id, handle.turn_id)
        if interrupted:
            self._cancel_thread_pending_approvals(thread_id)
        return interrupted

    def resolve_approval(
        self,
        thread_id: str,
        request_id: str,
        decision: ApprovalDecision,
    ) -> bool:
        """Resolve a pending approval request Future for ``(thread_id, request_id)``."""
        model = self._threads.get(thread_id)
        pending: PendingApprovalState | None = None
        if model is not None:
            pending = model.pending_approvals.pop(request_id, None)
        if pending is None:
            pending = self._orphan_approvals.pop((thread_id, request_id), None)
        if pending is None or pending.future.done():
            return False

        pending.future.set_result(decision)
        self._resolved_approval_ids.add(request_id)

        if model is not None:
            self._recompute_run_state(model)

        self._notify_approval_resolved(thread_id, request_id)
        self._notify_state_changed(thread_id)
        return True

    def get_thread_model(self, thread_id: str) -> ThreadUiModel | None:
        """Return the ``ThreadUiModel`` for ``thread_id``, or ``None`` if unknown."""
        return self._threads.get(thread_id)

    def _require_client(self) -> AsyncCodex:
        if not self._started or self._client is None:
            raise RuntimeError("DesktopBackendController is not started. Call await start() first.")
        return self._client

    def _default_context_window(self) -> int:
        if self._config.model_context_window > 0:
            return self._config.model_context_window
        if self._engine is not None:
            return self._engine.config.model_context_window
        if self._server is not None and self._server._engine is not None:
            return self._server._engine.config.model_context_window
        return _DEFAULT_CONTEXT_WINDOW

    def _ensure_thread_model(self, thread: Thread) -> ThreadUiModel:
        existing = self._threads.get(thread.id)
        if existing is not None:
            existing.thread = thread
            return existing
        model = ThreadUiModel(
            thread=thread,
            context_window=self._default_context_window(),
        )
        # Attach any approvals that arrived before the thread model was registered.
        for key in list(self._orphan_approvals):
            if key[0] == thread.id:
                pending = self._orphan_approvals.pop(key)
                model.pending_approvals[key[1]] = pending
                model.run_state = "needs_approval"
        self._threads[thread.id] = model
        return model

    def _recompute_run_state(self, model: ThreadUiModel) -> None:
        if model.pending_approvals:
            model.run_state = "needs_approval"
        elif model.thread.id in self._active_turns:
            model.run_state = "running"
        elif model.run_state != "error":
            model.run_state = "idle"

    def _notify_state_changed(self, thread_id: str) -> None:
        callback = self._on_state_changed
        if callback is not None:
            callback(thread_id)

    def _notify_approval_requested(self, event: ApprovalRequestedEvent) -> None:
        callback = self._on_approval_requested
        if callback is not None:
            callback(event)

    def _notify_approval_resolved(self, thread_id: str, request_id: str) -> None:
        callback = self._on_approval_resolved
        if callback is not None:
            callback(thread_id, request_id)

    def _handle_throttler_flush(self, batch: dict[DeltaKey, str]) -> None:
        for (thread_id, item_id, field_name), delta in batch.items():
            model = self._threads.get(thread_id)
            if model is not None:
                model.apply_delta(item_id, field_name, delta)
        callback = self._on_delta_flush
        if callback is not None:
            callback(batch)

    async def _handle_approval_request(
        self,
        event: ApprovalRequestedEvent,
    ) -> ApprovalDecision:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[ApprovalDecision] = loop.create_future()
        pending = PendingApprovalState(event=event, future=future)

        model = self._threads.get(event.thread_id)
        if model is not None:
            model.pending_approvals[event.request_id] = pending
            model.run_state = "needs_approval"
            model.activity_text = f"Waiting for approval: {event.summary}"
        else:
            self._orphan_approvals[(event.thread_id, event.request_id)] = pending

        self._notify_state_changed(event.thread_id)
        self._notify_approval_requested(event)

        try:
            return await future
        except asyncio.CancelledError:
            if not future.done():
                future.set_result(ApprovalDecision.CANCEL)
            return ApprovalDecision.CANCEL
        finally:
            if model is not None:
                model.pending_approvals.pop(event.request_id, None)
                self._recompute_run_state(model)
            self._orphan_approvals.pop((event.thread_id, event.request_id), None)

    async def _handle_event(self, event: ProtocolEvent) -> None:
        if isinstance(event, ItemDeltaEvent):
            self._throttler.push(event.thread_id, event.item_id, event.field, event.delta)
            return

        if isinstance(event, ThreadStartedEvent):
            self._ensure_thread_model(event.thread.model_copy(deep=True))
            self._notify_state_changed(event.thread.id)
            return

        if isinstance(event, TurnStartedEvent):
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.run_state = "running"
                model.last_error = None
                model.activity_text = (
                    f"Thinking ({model.thread.provider} / {model.thread.model})..."
                )
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, ItemStartedEvent):
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.upsert_item(event.item.model_copy(deep=True))
                activity = _describe_item_activity(event.item)
                if activity:
                    model.activity_text = activity
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, ItemStatusChangedEvent):
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.update_item_execution_status(event.item_id, event.execution_status)
                if event.execution_status == ToolExecutionStatus.AWAITING_APPROVAL:
                    model.activity_text = "Waiting for your approval..."
                elif event.execution_status == ToolExecutionStatus.RUNNING:
                    model.activity_text = "Executing tool..."
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, ItemCompletedEvent):
            if self._throttler.has_pending_for(event.thread_id, event.item.id):
                self._throttler.flush_now()
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.upsert_item(event.item.model_copy(deep=True))
                if model.run_state == "running":
                    model.activity_text = (
                        f"Thinking ({model.thread.provider} / {model.thread.model})..."
                    )
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, TurnCompletedEvent):
            if self._throttler.has_pending:
                self._throttler.flush_now()
            self._completed_turn_ids.add(event.turn_id)
            active = self._active_turns.get(event.thread_id)
            if active is not None and active.turn_id == event.turn_id:
                self._active_turns.pop(event.thread_id, None)

            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                if event.usage.input_tokens > 0:
                    model.usage.input_tokens = event.usage.input_tokens
                if event.usage.cached_input_tokens > 0:
                    model.usage.cached_input_tokens = event.usage.cached_input_tokens
                model.usage.output_tokens += event.usage.output_tokens
                model.usage.reasoning_tokens += event.usage.reasoning_tokens

                if event.status == TurnStatus.FAILED:
                    model.run_state = "error"
                    model.activity_text = ""
                elif model.pending_approvals:
                    model.run_state = "needs_approval"
                else:
                    model.run_state = "idle"
                    model.activity_text = ""
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, TurnFailedEvent):
            if self._throttler.has_pending:
                self._throttler.flush_now()
            self._completed_turn_ids.add(event.turn_id)
            active = self._active_turns.get(event.thread_id)
            if active is not None and active.turn_id == event.turn_id:
                self._active_turns.pop(event.thread_id, None)

            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.run_state = "error"
                model.last_error = event.error
                model.activity_text = ""
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, ApprovalRequestedEvent):
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
            return

        if isinstance(event, ServerRequestResolvedEvent):
            model = self._threads.get(event.thread_id)
            pending: PendingApprovalState | None = None
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                pending = model.pending_approvals.pop(event.request_id, None)
            if pending is None:
                pending = self._orphan_approvals.pop((event.thread_id, event.request_id), None)
            if pending is not None and not pending.future.done():
                pending.future.set_result(event.decision or ApprovalDecision.CANCEL)

            if event.request_id not in self._resolved_approval_ids:
                self._resolved_approval_ids.add(event.request_id)
                self._notify_approval_resolved(event.thread_id, event.request_id)

            if model is not None:
                self._recompute_run_state(model)
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, ErrorEvent) and event.thread_id is not None:
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.run_state = "error"
                self._notify_state_changed(event.thread_id)

    def _cancel_thread_pending_approvals(self, thread_id: str) -> None:
        model = self._threads.get(thread_id)
        if model is not None:
            for req_id in list(model.pending_approvals):
                self.resolve_approval(thread_id, req_id, ApprovalDecision.CANCEL)
        for key in list(self._orphan_approvals):
            if key[0] == thread_id:
                self.resolve_approval(thread_id, key[1], ApprovalDecision.CANCEL)

    def _cancel_all_pending_approvals(self) -> None:
        for thread_id, model in self._threads.items():
            for req_id, pending in list(model.pending_approvals.items()):
                model.pending_approvals.pop(req_id, None)
                if not pending.future.done():
                    pending.future.set_result(ApprovalDecision.CANCEL)
                if req_id not in self._resolved_approval_ids:
                    self._resolved_approval_ids.add(req_id)
                    self._notify_approval_resolved(thread_id, req_id)
        for (thread_id, req_id), pending in list(self._orphan_approvals.items()):
            self._orphan_approvals.pop((thread_id, req_id), None)
            if not pending.future.done():
                pending.future.set_result(ApprovalDecision.CANCEL)
            if req_id not in self._resolved_approval_ids:
                self._resolved_approval_ids.add(req_id)
                self._notify_approval_resolved(thread_id, req_id)
