"""Async desktop backend controller bridging PySide6 UI with codex-server & codex-sdk."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from codex_core import (
    HandoffResult,
    WorktreeInfo,
    WorktreeManager,
    get_codex_home,
    load_config,
    resolve_chat_storage_root,
    save_user_config,
)
from codex_desktop.state import (
    DeltaKey,
    PendingApprovalState,
    ProjectWorkspace,
    RenderThrottler,
    ThreadUiModel,
    TurnCompletionStats,
)
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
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
    ReasoningEffort,
    ReasoningItem,
    ServerRequestResolvedEvent,
    TextInput,
    Thread,
    ThreadItem,
    ThreadPruneResult,
    ThreadStartedEvent,
    TokenUsage,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    UserMessageItem,
    WebSearchItem,
    WorkflowConfig,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkflowStateChangedEvent,
    WorkflowUpdateItem,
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

_WORKFLOW_ACTIVE_PHASES: frozenset[WorkflowPhase] = frozenset(
    {
        WorkflowPhase.PLANNING,
        WorkflowPhase.EXECUTING,
        WorkflowPhase.VERIFYING,
        WorkflowPhase.EVALUATING,
    }
)
_WORKFLOW_IDLE_PHASES: frozenset[WorkflowPhase] = frozenset(
    {
        WorkflowPhase.AWAITING_APPROVAL,
        WorkflowPhase.PAUSED,
        WorkflowPhase.COMPLETED,
        WorkflowPhase.IDLE,
    }
)


def _format_workflow_activity(state: WorkflowState) -> str:
    """Format a concise status-bar activity summary for a workflow state snapshot."""
    phase_label = state.phase.value.replace("_", " ").capitalize()
    parts: list[str] = [f"Workflow: {phase_label}"]
    if state.iteration > 0:
        parts.append(f"iter {state.iteration}")

    role_model_bits: list[str] = []
    if state.active_role:
        role_model_bits.append(state.active_role)
    if state.active_provider and state.active_model:
        role_model_bits.append(f"{state.active_provider}/{state.active_model}")
    elif state.active_model:
        role_model_bits.append(state.active_model)
    elif state.active_provider:
        role_model_bits.append(state.active_provider)
    if role_model_bits:
        parts.append(" · ".join(role_model_bits))

    summary = " | ".join(parts)
    if state.failover_notices:
        latest_notice = state.failover_notices[-1].strip()
        if latest_notice:
            if len(latest_notice) > 80:
                latest_notice = f"{latest_notice[:77]}..."
            summary = f"{summary} ({latest_notice})"
    return summary


def _is_stale_workflow_snapshot(
    current: WorkflowState | None,
    candidate: WorkflowState,
) -> bool:
    """Return True if ``current`` already reflects a newer state than ``candidate``."""
    if current is None or current.workflow_id != candidate.workflow_id:
        return False
    if current.updated_at > candidate.updated_at:
        return True
    if current.iteration > candidate.iteration:
        return True
    if current.phase == WorkflowPhase.COMPLETED and candidate.phase in _WORKFLOW_ACTIVE_PHASES:
        return True
    return (
        current.updated_at == candidate.updated_at
        and current.iteration == candidate.iteration
        and candidate.phase == WorkflowPhase.EXECUTING
        and current.phase in {WorkflowPhase.VERIFYING, WorkflowPhase.EVALUATING}
    )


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
    if isinstance(item, WebSearchItem):
        detail = item.query or item.url or ""
        return f"Searching web: {detail}" if detail else "Searching web..."
    if isinstance(item, CollabToolCallItem):
        return f"Subagent: {item.agent_role}..."
    if isinstance(item, WorkflowUpdateItem):
        return f"[{item.phase.value}] {item.summary}" if item.summary else f"[{item.phase.value}]"
    return None


def _summarize_prompt_title(text: str, max_len: int = 48) -> str:
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if not first_line:
        return "New chat"
    if len(first_line) <= max_len:
        return first_line
    return f"{first_line[: max_len - 1].rstrip()}…"


def _estimate_item_tokens(item: ThreadItem) -> int:
    """Roughly estimate prompt tokens added by a completed item (matching 10k tool cap)."""
    text = ""
    is_tool = False
    if isinstance(item, UserMessageItem):
        text = " ".join(
            entry.text for entry in item.content if entry.type == "text"
        )
    elif isinstance(item, AgentMessageItem):
        text = item.text
    elif isinstance(item, FunctionCallOutputItem):
        text = item.output
        is_tool = True
    elif isinstance(item, CommandExecutionItem):
        text = f"{item.command}\n{item.stdout}\n{item.stderr}"
        is_tool = True
    elif isinstance(item, FileChangeItem):
        text = "\n".join(c.diff or c.path for c in item.changes)
        is_tool = True
    elif isinstance(item, McpToolCallItem):
        text = item.result
        is_tool = True
    if not text:
        return 0
    est = max(1, len(text.encode("utf-8")) // 4)
    return min(est, 10_000) if is_tool else est


def _extract_first_user_title(item: UserMessageItem) -> str | None:
    for entry in item.content:
        if entry.type == "text" and entry.text.strip():
            return _summarize_prompt_title(entry.text)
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
        state_file: Path | None = None,
        persist_state: bool | None = None,
        worktree_manager: WorktreeManager | None = None,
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

        self._persist_state: bool = (
            persist_state if persist_state is not None else (engine is None)
        )
        self._state_file: Path = state_file or (get_codex_home() / "desktop_state.json")
        self._worktree_manager: WorktreeManager = worktree_manager or WorktreeManager()

        self._throttler = RenderThrottler(on_flush=self._handle_throttler_flush, interval_ms=33)

        self._server: CodexAppServer | None = None
        self._ws_server: WebSocketAppServer | None = None
        self._client: AsyncCodex | None = None
        self._started: bool = False

        self._projects: dict[str, ProjectWorkspace] = {}
        self._project_by_primary: dict[str, str] = {}
        self._selected_project_cwd: str | None = None
        self._saved_active_thread_id: str | None = None
        self._auto_approve: bool = False
        self._thread_pins: dict[str, dict[str, str | None]] = {}
        self._threads: dict[str, ThreadUiModel] = {}
        self._hydrated_threads: set[str] = set()
        self._active_turns: dict[str, TurnHandle] = {}
        self._completed_turn_ids: set[str] = set()
        self._orphan_approvals: dict[tuple[str, str], PendingApprovalState] = {}
        self._resolved_approval_ids: set[str] = set()

        if self._persist_state:
            self._load_desktop_state()

    @property
    def selected_project_cwd(self) -> str | None:
        return self._selected_project_cwd

    @property
    def saved_active_thread_id(self) -> str | None:
        return self._saved_active_thread_id

    @property
    def auto_approve(self) -> bool:
        """Whether YOLO / auto-approve mode is enabled for desktop approvals."""
        return self._auto_approve

    def set_auto_approve(self, enabled: bool) -> None:
        """Enable or disable YOLO auto-approve and immediately unblock pending approvals."""
        self._auto_approve = enabled
        self._save_desktop_state()
        if enabled:
            for tid, model in list(self._threads.items()):
                for req_id in list(model.pending_approvals):
                    self.resolve_approval(tid, req_id, ApprovalDecision.ACCEPT_FOR_SESSION)
            for (tid, req_id) in list(self._orphan_approvals):
                self.resolve_approval(tid, req_id, ApprovalDecision.ACCEPT_FOR_SESSION)

    def _load_desktop_state(self) -> None:
        if not self._state_file.exists():
            return
        try:
            raw = json.loads(self._state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, dict):
            return

        projects_data = raw.get("projects")
        if isinstance(projects_data, list):
            for entry in projects_data:
                if not isinstance(entry, dict):
                    continue
                folders = entry.get("folders")
                if not isinstance(folders, list) or not folders:
                    continue
                valid_folders = [str(f) for f in folders if isinstance(f, str) and f.strip()]
                if not valid_folders:
                    continue
                primary = _normalize_folder_path(valid_folders[0])
                primary_key = _folder_key(primary)
                if primary_key in self._project_by_primary:
                    continue
                ws_id = str(entry.get("id") or f"proj_{uuid4().hex[:10]}")
                ws_name = str(entry.get("name") or Path(primary).name or primary)
                norm_folders = [_normalize_folder_path(f) for f in valid_folders]
                self._projects[ws_id] = ProjectWorkspace(
                    id=ws_id,
                    name=ws_name,
                    folders=norm_folders,
                )
                self._project_by_primary[primary_key] = ws_id

        sel_proj = raw.get("selected_project_cwd")
        if isinstance(sel_proj, str) and sel_proj.strip():
            self._selected_project_cwd = _normalize_folder_path(sel_proj)

        sel_thr = raw.get("active_thread_id")
        if isinstance(sel_thr, str) and sel_thr.strip():
            self._saved_active_thread_id = sel_thr

        auto_app = raw.get("auto_approve")
        if isinstance(auto_app, bool):
            self._auto_approve = auto_app

        raw_pins = raw.get("thread_pins")
        if isinstance(raw_pins, dict):
            for tid, pin in raw_pins.items():
                if not isinstance(tid, str) or not isinstance(pin, dict):
                    continue
                prov = pin.get("provider")
                mod = pin.get("model")
                eff = pin.get("reasoning_effort")
                if isinstance(prov, str) and isinstance(mod, str):
                    self._thread_pins[tid] = {
                        "provider": prov,
                        "model": mod,
                        "reasoning_effort": str(eff) if isinstance(eff, str) and eff else None,
                    }

    def _save_desktop_state(self) -> None:
        if not self._persist_state:
            return
        payload: dict[str, Any] = {
            "projects": [
                {"id": p.id, "name": p.name, "folders": list(p.folders)}
                for p in self._projects.values()
            ],
            "selected_project_cwd": self._selected_project_cwd,
            "active_thread_id": self._saved_active_thread_id,
            "auto_approve": self._auto_approve,
            "thread_pins": dict(self._thread_pins),
        }
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                prefix=".desktop_state_",
                suffix=".tmp",
                dir=str(self._state_file.parent),
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(payload, fh, indent=2, ensure_ascii=False)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, self._state_file)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
                raise
        except OSError:
            pass

    def set_selected_project(self, cwd: str | None) -> None:
        self._selected_project_cwd = _normalize_folder_path(cwd) if cwd else None
        self._save_desktop_state()

    def set_active_thread_id(self, thread_id: str | None) -> None:
        self._saved_active_thread_id = thread_id
        self._save_desktop_state()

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
        prev_storage_root = resolve_chat_storage_root(self._config)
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

        new_storage_root = resolve_chat_storage_root(self._config)
        if new_storage_root != prev_storage_root:
            self._threads.clear()
            self._hydrated_threads.clear()
            if self._started and self._client is not None:
                await self.refresh_threads()

        for model in self._threads.values():
            model.context_window = self._config.effective_context_window(model.thread.provider)
        return self._config

    async def close(self) -> None:
        """Cancel pending approvals/timers, interrupt active turns, and shut down the server."""
        self._started = False
        self._throttler.cancel()
        self._cancel_all_pending_approvals()

        client = self._client
        ws_server = self._ws_server
        server = self._server
        active_snapshot = list(self._active_turns.items())
        self._active_turns.clear()

        if client is not None:
            for tid, handle in active_snapshot:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        client.turn_interrupt(tid, handle.turn_id),
                        timeout=2.0,
                    )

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
        name: str | None = None,
        extra_folders: Sequence[str | Path] | None = None,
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
            changed = False
            if name is not None and name.strip() and name.strip() != workspace.name:
                workspace.name = name.strip()
                changed = True
            existing_keys = {_folder_key(path) for path in workspace.folders}
            for candidate in ordered_folders:
                candidate_key = _folder_key(candidate)
                if candidate_key not in existing_keys:
                    workspace.folders.append(candidate)
                    existing_keys.add(candidate_key)
                    changed = True
            if changed:
                self._save_desktop_state()
            return workspace

        workspace_id = f"proj_{uuid4().hex[:10]}"
        resolved_name = name.strip() if name and name.strip() else (Path(primary).name or primary)
        workspace = ProjectWorkspace(
            id=workspace_id,
            name=resolved_name,
            folders=ordered_folders,
        )
        self._projects[workspace_id] = workspace
        self._project_by_primary[primary_key] = workspace_id
        self._selected_project_cwd = primary
        self._save_desktop_state()
        return workspace

    def get_project(self, project_id_or_cwd: str | Path) -> ProjectWorkspace | None:
        """Look up a project workspace by ID, primary folder, or any attached folder."""
        raw = str(project_id_or_cwd)
        if raw in self._projects:
            return self._projects[raw]
        key = _folder_key(_normalize_folder_path(raw))
        ws_id = self._project_by_primary.get(key)
        if ws_id is not None and ws_id in self._projects:
            return self._projects[ws_id]
        for workspace in self._projects.values():
            if any(_folder_key(f) == key for f in workspace.folders):
                return workspace
        return None

    def rename_project(
        self,
        project_id_or_cwd: str | Path,
        new_name: str,
    ) -> ProjectWorkspace | None:
        """Rename an existing project workspace and persist state."""
        cleaned = new_name.strip()
        if not cleaned:
            return None
        workspace = self.get_project(project_id_or_cwd)
        if workspace is None:
            return None
        workspace.name = cleaned
        self._save_desktop_state()
        return workspace

    def add_project_folder(
        self,
        project_id_or_cwd: str | Path,
        extra_folder: str | Path,
    ) -> ProjectWorkspace | None:
        """Attach an additional folder to an existing project workspace and persist state."""
        workspace = self.get_project(project_id_or_cwd)
        if workspace is None:
            return None
        normalized = _normalize_folder_path(extra_folder)
        target_key = _folder_key(normalized)
        if not any(_folder_key(f) == target_key for f in workspace.folders):
            workspace.folders.append(normalized)
            self._save_desktop_state()
        return workspace

    def remove_project_folder(
        self,
        project_id_or_cwd: str | Path,
        folder: str | Path,
    ) -> ProjectWorkspace | None:
        """Remove a folder from a multi-folder project (keeps at least 1 folder)."""
        workspace = self.get_project(project_id_or_cwd)
        if workspace is None or len(workspace.folders) <= 1:
            return None
        target_key = _folder_key(_normalize_folder_path(folder))
        remaining = [f for f in workspace.folders if _folder_key(f) != target_key]
        if len(remaining) == len(workspace.folders) or not remaining:
            return None
        return self.update_project(workspace.id, name=workspace.name, folders=remaining)

    def update_project(
        self,
        project_id_or_cwd: str | Path,
        *,
        name: str,
        folders: Sequence[str | Path],
    ) -> ProjectWorkspace | None:
        """Update a project's display name and folder list atomically and persist state."""
        workspace = self.get_project(project_id_or_cwd)
        if workspace is None:
            return None

        deduped: list[str] = []
        seen: set[str] = set()
        for folder in folders:
            norm = _normalize_folder_path(folder)
            key = _folder_key(norm)
            if key not in seen:
                seen.add(key)
                deduped.append(norm)
        if not deduped:
            return None

        old_primary = workspace.primary_folder
        old_primary_key = _folder_key(old_primary) if old_primary else None
        new_primary = deduped[0]
        new_primary_key = _folder_key(new_primary)

        if old_primary_key and self._project_by_primary.get(old_primary_key) == workspace.id:
            self._project_by_primary.pop(old_primary_key, None)
        self._project_by_primary[new_primary_key] = workspace.id

        workspace.name = name.strip() or Path(new_primary).name or new_primary
        workspace.folders = deduped

        if (
            self._selected_project_cwd is not None
            and old_primary_key is not None
            and _folder_key(self._selected_project_cwd) == old_primary_key
        ):
            self._selected_project_cwd = new_primary

        self._save_desktop_state()
        return workspace

    def remove_project(self, project_id_or_cwd: str | Path) -> bool:
        """Remove a project workspace by ID or folder path and persist state."""
        workspace = self.get_project(project_id_or_cwd)
        if workspace is None:
            return False
        primary_key = _folder_key(workspace.primary_folder) if workspace.primary_folder else None
        if primary_key is not None and self._project_by_primary.get(primary_key) == workspace.id:
            self._project_by_primary.pop(primary_key, None)
        self._projects.pop(workspace.id, None)
        if (
            self._selected_project_cwd is not None
            and primary_key is not None
            and _folder_key(self._selected_project_cwd) == primary_key
        ):
            remaining = list(self._projects.values())
            self._selected_project_cwd = remaining[0].primary_folder if remaining else None
        self._save_desktop_state()
        return True

    def list_projects(self) -> list[ProjectWorkspace]:
        """Return all registered project workspaces in insertion order."""
        return list(self._projects.values())

    async def create_thread(
        self,
        *,
        cwd: str,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        title: str = "New thread",
        worktree_path: str | None = None,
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
            reasoning_effort=reasoning_effort,
            title=title,
            worktree_path=worktree_path,
            approval_policy=resolved_policy,
        )
        self._thread_pins[thread.id] = {
            "provider": resolved_provider,
            "model": resolved_model,
            "reasoning_effort": reasoning_effort.value if reasoning_effort is not None else None,
        }
        self._save_desktop_state()
        model_obj = self._ensure_thread_model(thread)
        self._hydrated_threads.add(thread.id)
        self._notify_state_changed(thread.id)
        return model_obj

    def pin_thread_model(
        self,
        thread_id: str,
        *,
        provider: str,
        model: str,
        reasoning_effort: ReasoningEffort | None = None,
    ) -> ThreadUiModel | None:
        """Pin a specific ``(provider, model, reasoning_effort)`` to ``thread_id``."""
        self._thread_pins[thread_id] = {
            "provider": provider,
            "model": model,
            "reasoning_effort": reasoning_effort.value if reasoning_effort is not None else None,
        }
        self._save_desktop_state()
        ui_model = self._threads.get(thread_id)
        if ui_model is None:
            return None
        ui_model.thread.provider = provider
        ui_model.thread.model = model
        ui_model.thread.reasoning_effort = reasoning_effort
        ui_model.context_window = self._default_context_window(provider, model)
        self._notify_state_changed(thread_id)
        return ui_model

    async def is_git_repo(self, cwd: str | Path) -> bool:
        """Return True if ``cwd`` belongs to a Git repository."""
        return await self._worktree_manager.is_git_repo(Path(cwd))

    def resolve_thread_project_root(self, thread: Thread) -> str:
        """Resolve a thread's owning project root (mapping managed worktrees back to repo root)."""
        if thread.worktree_path:
            repo_root = self._worktree_manager.get_repo_root_for_worktree(thread.worktree_path)
            if repo_root is not None:
                return str(repo_root)
        return thread.cwd

    async def create_worktree_thread(
        self,
        *,
        repo_cwd: str,
        base_ref: str = "HEAD",
        name: str | None = None,
        title: str | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> tuple[ThreadUiModel, WorktreeInfo]:
        """Create an isolated detached Git worktree and start a new thread bound to it."""
        wt = await self._worktree_manager.create_worktree(
            Path(repo_cwd),
            name=name,
            base_ref=base_ref,
        )
        resolved_title = title.strip() if title and title.strip() else f"Worktree: {wt.id}"
        try:
            model_obj = await self.create_thread(
                cwd=str(wt.path),
                worktree_path=str(wt.path),
                provider=provider,
                model=model,
                title=resolved_title,
            )
        except Exception:
            with contextlib.suppress(Exception):
                await self._worktree_manager.remove_worktree(wt.repo_root, wt.path, force=True)
            raise
        self._worktree_manager.bind_thread(wt.path, model_obj.thread.id)
        wt.owner_thread_id = model_obj.thread.id
        return model_obj, wt

    async def fork_thread(
        self,
        thread_id: str,
        *,
        title: str | None = None,
        up_to_seq: int | None = None,
        before_item_id: str | None = None,
        after_item_id: str | None = None,
        in_new_worktree: bool = False,
        worktree_base_ref: str = "HEAD",
        worktree_name: str | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> tuple[ThreadUiModel, WorktreeInfo | None]:
        """Fork an existing session (at latest state, before, or up to & including an item)."""
        client = self._require_client()
        source_model = self._threads.get(thread_id)
        created_wt: WorktreeInfo | None = None
        target_cwd: str | None = None
        target_wt_path: str | None = None

        resolved_up_to_seq = up_to_seq
        if resolved_up_to_seq is None and after_item_id is not None:
            events = await client.thread_read_events(thread_id, after_seq=0)
            target_idx: int | None = None
            target_turn_id: str | None = None
            for idx, ev in enumerate(events):
                if isinstance(ev, ItemCompletedEvent) and ev.item.id == after_item_id:
                    target_idx = idx
                    target_turn_id = ev.turn_id
                    resolved_up_to_seq = ev.seq
                    break
                if (
                    isinstance(ev, ItemStartedEvent)
                    and ev.item.id == after_item_id
                    and resolved_up_to_seq is None
                ):
                    target_idx = idx
                    target_turn_id = ev.turn_id
                    resolved_up_to_seq = ev.seq
            if target_idx is not None and target_turn_id is not None:
                for follow in events[target_idx + 1 :]:
                    if isinstance(follow, TurnStartedEvent):
                        break
                    if (
                        isinstance(follow, TurnCompletedEvent)
                        and follow.turn_id == target_turn_id
                    ):
                        resolved_up_to_seq = follow.seq
                        break

        if in_new_worktree:
            if source_model is None:
                raise KeyError(f"Unknown thread: {thread_id}")
            repo_source = self.resolve_thread_project_root(source_model.thread)
            created_wt = await self._worktree_manager.create_worktree(
                Path(repo_source),
                name=worktree_name,
                base_ref=worktree_base_ref,
            )
            target_cwd = str(created_wt.path)
            target_wt_path = str(created_wt.path)

        try:
            forked = await client.thread_fork(
                thread_id,
                up_to_seq=resolved_up_to_seq,
                before_item_id=before_item_id if resolved_up_to_seq is None else None,
                title=title,
                cwd=target_cwd,
                worktree_path=target_wt_path,
                model=model,
                provider=provider,
            )
        except Exception:
            if created_wt is not None:
                with contextlib.suppress(Exception):
                    await self._worktree_manager.remove_worktree(
                        created_wt.repo_root,
                        created_wt.path,
                        force=True,
                    )
            raise

        if created_wt is not None:
            self._worktree_manager.bind_thread(created_wt.path, forked.id)
            created_wt.owner_thread_id = forked.id

        model_obj = self._ensure_thread_model(forked)
        await self.load_thread_history(forked.id, force=True)
        return model_obj, created_wt

    async def list_worktrees(self, repo_cwd: str) -> list[WorktreeInfo]:
        """List all managed Git worktrees belonging to ``repo_cwd``."""
        return await self._worktree_manager.list_worktrees(Path(repo_cwd))

    async def handoff_worktree_to_main(
        self,
        worktree_path: str,
        target_repo: str | None = None,
    ) -> HandoffResult:
        """Apply uncommitted changes from an isolated worktree cleanly back to the main repo."""
        wt_path = Path(worktree_path)
        repo_root = (
            Path(target_repo)
            if target_repo
            else self._worktree_manager.get_repo_root_for_worktree(wt_path)
        )
        if repo_root is None:
            raise RuntimeError(f"Could not determine main repository for worktree: {worktree_path}")
        return await self._worktree_manager.handoff_to_main(wt_path, repo_root)

    async def remove_worktree(
        self,
        repo_cwd: str,
        worktree_path: str,
        *,
        force: bool = False,
    ) -> bool:
        """Remove an isolated Git worktree while preserving chat history."""
        return await self._worktree_manager.remove_worktree(
            Path(repo_cwd),
            Path(worktree_path),
            force=force,
        )

    async def refresh_threads(self, *, query: str | None = None) -> list[Thread]:
        """Fetch threads from the backend (with optional FTS5 query) and sync UI models."""
        client = self._require_client()
        threads = await client.thread_list(query=query)
        for thread in threads:
            self._ensure_thread_model(thread)
            project_root = self.resolve_thread_project_root(thread)
            if project_root and Path(project_root).exists():
                primary_key = _folder_key(_normalize_folder_path(project_root))
                if primary_key not in self._project_by_primary:
                    self.add_project(project_root)
        return threads

    async def prune_threads(
        self,
        *,
        retention_days: int | None = None,
        max_sessions: int | None = None,
        archived_only: bool | None = None,
        dry_run: bool = False,
    ) -> ThreadPruneResult:
        """Prune old persisted sessions via the connected backend and refresh UI state."""
        if not self._started or self._client is None:
            return ThreadPruneResult(dry_run=dry_run)

        result = await self._client.thread_prune(
            retention_days=retention_days,
            max_sessions=max_sessions,
            archived_only=archived_only,
            dry_run=dry_run,
        )
        if not dry_run and result.pruned_thread_ids:
            for tid in result.pruned_thread_ids:
                self._threads.pop(tid, None)
                self._hydrated_threads.discard(tid)
                self._thread_pins.pop(tid, None)
                if self._saved_active_thread_id == tid:
                    self._saved_active_thread_id = None
            self._save_desktop_state()
            await self.refresh_threads()
        return result

    async def load_thread_history(
        self,
        thread_id: str,
        *,
        force: bool = False,
    ) -> ThreadUiModel | None:
        """Hydrate persisted JSONL events for a saved thread into its ``ThreadUiModel``."""
        client = self._require_client()
        model = self._threads.get(thread_id)
        if model is None:
            return None
        if not force and thread_id in self._hydrated_threads and model.items:
            return model

        events = await client.thread_read_events(thread_id, after_seq=0)
        if events or force:
            model.items.clear()
            model.item_order.clear()
            model.item_turn_ids.clear()
            model.turn_task_ids.clear()
            model.continuation_turn_ids.clear()
            model.failed_turn_ids.clear()
            model.completed_turn_metrics.clear()
            model.changed_files.clear()
            model.usage = TokenUsage()
            model.context_tokens = 0
            model.last_error = None
            model.workflow_state = None
            estimated_ctx = 0
            turn_start_times: dict[str, float] = {}
            for ev in events:
                if ev.seq > model.thread.last_seq:
                    model.thread.last_seq = ev.seq
                if isinstance(ev, TurnStartedEvent):
                    turn_start_times[ev.turn_id] = ev.timestamp.timestamp()
                    if ev.task_id:
                        model.turn_task_ids[ev.turn_id] = ev.task_id
                    if ev.is_continuation:
                        model.continuation_turn_ids.add(ev.turn_id)
                elif isinstance(ev, (ItemStartedEvent, ItemCompletedEvent)):
                    item_copy = ev.item.model_copy(deep=True)
                    model.upsert_item(item_copy, turn_id=ev.turn_id)
                    if isinstance(ev, ItemCompletedEvent):
                        if isinstance(item_copy, ContextCompactionItem):
                            estimated_ctx = item_copy.tokens_after
                        else:
                            estimated_ctx += _estimate_item_tokens(item_copy)
                    if (
                        isinstance(item_copy, UserMessageItem)
                        and model.thread.title in {"", "New thread", "New chat"}
                    ):
                        derived = _extract_first_user_title(item_copy)
                        if derived:
                            model.thread.title = derived
                elif isinstance(ev, ItemDeltaEvent):
                    model.apply_delta(ev.item_id, ev.field, ev.delta)
                elif isinstance(ev, ItemStatusChangedEvent):
                    model.update_item_execution_status(ev.item_id, ev.execution_status)
                elif isinstance(ev, TurnCompletedEvent):
                    model.usage.input_tokens += ev.usage.input_tokens
                    model.usage.cached_input_tokens += ev.usage.cached_input_tokens
                    model.usage.output_tokens += ev.usage.output_tokens
                    model.usage.reasoning_tokens += ev.usage.reasoning_tokens
                    if ev.usage.context_tokens > 0:
                        estimated_ctx = ev.usage.context_tokens
                    model.last_error = None
                    dur = ev.duration_seconds
                    if dur is None and ev.turn_id in turn_start_times:
                        dur = round(
                            max(0.0, ev.timestamp.timestamp() - turn_start_times[ev.turn_id]),
                            2,
                        )
                    tps = ev.tokens_per_second
                    if tps is None and dur is not None and dur >= 0.05 and ev.usage.output_tokens:
                        tps = round(ev.usage.output_tokens / dur, 1)
                    model.completed_turn_metrics[ev.turn_id] = TurnCompletionStats(
                        turn_id=ev.turn_id,
                        duration_seconds=dur,
                        tokens_per_second=tps,
                        output_tokens=ev.usage.output_tokens,
                        interrupted=(ev.status == TurnStatus.INTERRUPTED),
                    )
                elif isinstance(ev, TurnFailedEvent):
                    model.failed_turn_ids.add(ev.turn_id)
                    model.last_error = ev.error
                elif isinstance(ev, WorkflowStateChangedEvent):
                    model.workflow_state = ev.state.model_copy(deep=True)
            model.context_tokens = estimated_ctx
        if model.workflow_state is None:
            with contextlib.suppress(Exception):
                wf = await client.workflow_status(thread_id)
                if wf is not None:
                    model.workflow_state = wf.model_copy(deep=True)
        self._hydrated_threads.add(thread_id)
        self._notify_state_changed(thread_id)
        return model

    async def compact_thread(self, thread_id: str) -> ContextCompactionItem:
        """Compact the active conversation through the app-server."""
        return await self._require_client().thread_compact(thread_id)

    async def send_prompt(
        self,
        thread_id: str,
        text: str,
        *,
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        attachments: list[InputItem] | None = None,
        goal_verify_command: str | None = None,
        max_goal_rounds: int = 3,
        workflow_config: WorkflowConfig | None = None,
    ) -> TurnHandle:
        """Start a turn on ``thread_id`` concurrently without blocking other threads."""
        client = self._require_client()
        inputs: list[InputItem] = []
        if text.strip():
            inputs.append(TextInput(text=text))
        if attachments:
            inputs.extend(attachments)

        ui_model = self._threads.get(thread_id)
        if ui_model is not None:
            if provider is not None:
                ui_model.thread.provider = provider
            if model is not None:
                ui_model.thread.model = model
            ui_model.thread.reasoning_effort = reasoning_effort
            self._thread_pins[thread_id] = {
                "provider": ui_model.thread.provider,
                "model": ui_model.thread.model,
                "reasoning_effort": (
                    reasoning_effort.value if reasoning_effort is not None else None
                ),
            }
            self._save_desktop_state()
            ui_model.context_window = self._default_context_window(
                ui_model.thread.provider,
                ui_model.thread.model,
            )
            if ui_model.thread.title in {"", "New thread", "New chat"} and text.strip():
                ui_model.thread.title = _summarize_prompt_title(text)
            ui_model.run_state = "running"
            ui_model.last_error = None
            now = time.monotonic()
            if ui_model.turn_started_at is None:
                ui_model.turn_started_at = now
            ui_model.last_activity_at = now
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
                reasoning_effort=reasoning_effort,
                goal_verify_command=goal_verify_command,
                max_goal_rounds=max_goal_rounds,
                workflow_config=workflow_config,
            )
        except BaseException as exc:
            if ui_model is not None:
                ui_model.run_state = "error"
                ui_model.last_error = str(exc)
                ui_model.activity_text = ""
                ui_model.active_turn_id = None
                ui_model.turn_started_at = None
                ui_model.last_activity_at = None
                self._notify_state_changed(thread_id)
            raise

        if handle.turn_id not in self._completed_turn_ids:
            self._active_turns[thread_id] = handle
            if ui_model is not None:
                ui_model.active_turn_id = handle.turn_id
        return handle

    async def steer_active_turn(self, thread_id: str, text: str) -> bool:
        """Inject mid-turn steering text into the currently running turn on ``thread_id``."""
        client = self._require_client()
        if not text.strip():
            return False
        handle = self._active_turns.get(thread_id)
        model = self._threads.get(thread_id)
        active_turn_id = (
            handle.turn_id
            if handle is not None
            else (model.active_turn_id if model is not None else None)
        )
        if not active_turn_id:
            return False
        accepted = await client.turn_steer(thread_id, active_turn_id, [TextInput(text=text)])
        if accepted and model is not None:
            model.activity_text = f"Steering: {text[:60]}"
            model.last_activity_at = time.monotonic()
            self._notify_state_changed(thread_id)
        return accepted

    async def refresh_workflow_state(self, thread_id: str) -> WorkflowState | None:
        """Fetch the latest ``WorkflowState`` from the backend and sync the UI model."""
        client = self._require_client()
        state = await client.workflow_status(thread_id)
        model = self._threads.get(thread_id)
        if model is not None:
            model.workflow_state = state.model_copy(deep=True) if state is not None else None
            self._notify_state_changed(thread_id)
        return state

    async def approve_workflow_plan(
        self,
        thread_id: str,
        *,
        approved: bool = True,
        feedback: str = "",
        updated_spec: str | None = None,
        updated_milestones: list[WorkflowMilestone] | None = None,
    ) -> WorkflowState | None:
        """Approve or request revision of a workflow plan awaiting user approval."""
        client = self._require_client()
        state = await client.workflow_approve_plan(
            thread_id,
            approved=approved,
            feedback=feedback,
            updated_spec=updated_spec,
            updated_milestones=updated_milestones,
        )
        model = self._threads.get(thread_id)
        if model is not None:
            if state is not None and not _is_stale_workflow_snapshot(model.workflow_state, state):
                self._sync_workflow_state(model, state)
            elif state is None:
                model.workflow_state = None
                self._recompute_run_state(model)
            self._notify_state_changed(thread_id)
        return state

    async def pause_workflow(self, thread_id: str) -> WorkflowState | None:
        """Pause an active workflow and mark the thread idle in the UI store."""
        client = self._require_client()
        state = await client.workflow_pause(thread_id)
        model = self._threads.get(thread_id)
        if model is not None:
            if state is not None:
                model.workflow_state = state.model_copy(deep=True)
                model.activity_text = _format_workflow_activity(state)
            model.run_state = "idle"
            model.turn_started_at = None
            model.last_activity_at = None
            self._notify_state_changed(thread_id)
        return state

    async def resume_workflow(self, thread_id: str) -> WorkflowState | None:
        """Resume a paused or persisted workflow and mark the thread running."""
        client = self._require_client()
        state = await client.workflow_resume(thread_id)
        model = self._threads.get(thread_id)
        if model is not None:
            if state is not None and not _is_stale_workflow_snapshot(model.workflow_state, state):
                model.workflow_state = state.model_copy(deep=True)
                model.activity_text = _format_workflow_activity(state)
                if state.phase in _WORKFLOW_ACTIVE_PHASES:
                    model.run_state = "running"
                    now = time.monotonic()
                    if model.turn_started_at is None:
                        model.turn_started_at = now
                    model.last_activity_at = now
                else:
                    self._sync_workflow_state(model, state)
            elif state is None:
                model.run_state = "running"
                now = time.monotonic()
                if model.turn_started_at is None:
                    model.turn_started_at = now
                model.last_activity_at = now
            self._notify_state_changed(thread_id)
        return state

    async def cancel_workflow(self, thread_id: str) -> WorkflowState | None:
        """Cancel an active workflow and reset the thread UI run state to idle."""
        client = self._require_client()
        state = await client.workflow_cancel(thread_id)
        model = self._threads.get(thread_id)
        if model is not None:
            if state is not None:
                model.workflow_state = state.model_copy(deep=True)
                model.activity_text = _format_workflow_activity(state)
            model.run_state = "idle"
            model.turn_started_at = None
            model.last_activity_at = None
            self._notify_state_changed(thread_id)
        return state

    async def rollback_workflow(
        self,
        thread_id: str,
        checkpoint_id: str,
    ) -> tuple[bool, WorkflowState | None]:
        """Roll back workspace files to ``checkpoint_id`` and sync workflow state."""
        client = self._require_client()
        restored, state = await client.workflow_rollback(thread_id, checkpoint_id)
        model = self._threads.get(thread_id)
        if model is not None:
            if state is not None:
                model.workflow_state = state.model_copy(deep=True)
            self._notify_state_changed(thread_id)
        return restored, state

    async def attach_workflow_reference(
        self,
        thread_id: str,
        path: str,
    ) -> tuple[str, WorkflowState | None]:
        """Attach a reference file to the workflow and sync workflow state."""
        client = self._require_client()
        attached_path, state = await client.workflow_attach_reference(thread_id, path)
        model = self._threads.get(thread_id)
        if model is not None:
            if state is not None:
                model.workflow_state = state.model_copy(deep=True)
            self._notify_state_changed(thread_id)
        return attached_path, state

    async def regenerate_from_item(
        self,
        thread_id: str,
        user_item_id: str,
        text: str,
        *,
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
    ) -> TurnHandle:
        """Revert thread history before ``user_item_id``'s turn and re-run without duplicating."""
        client = self._require_client()
        events = await client.thread_read_events(thread_id, after_seq=0)

        target_turn_id: str | None = None
        target_item_seq: int | None = None
        for ev in events:
            if isinstance(ev, (ItemStartedEvent, ItemCompletedEvent)) and (
                ev.item.id == user_item_id
            ):
                target_turn_id = ev.turn_id
                target_item_seq = ev.seq
                break

        revert_to_seq: int | None = None
        if target_turn_id is not None:
            for ev in events:
                if isinstance(ev, TurnStartedEvent) and ev.turn_id == target_turn_id:
                    revert_to_seq = max(1, ev.seq - 1)
                    break
        if revert_to_seq is None and target_item_seq is not None:
            revert_to_seq = max(1, target_item_seq - 1)

        if revert_to_seq is not None:
            await client.thread_revert(thread_id, to_seq=revert_to_seq)
            await self.load_thread_history(thread_id, force=True)
        else:
            # Fallback for ephemeral threads: trim in-memory UI items from user_item_id onwards
            ui_model = self._threads.get(thread_id)
            if ui_model is not None and user_item_id in ui_model.item_order:
                cut_idx = ui_model.item_order.index(user_item_id)
                for stale_id in ui_model.item_order[cut_idx:]:
                    ui_model.items.pop(stale_id, None)
                ui_model.item_order = ui_model.item_order[:cut_idx]
                ui_model.last_error = None
                self._notify_state_changed(thread_id)

        return await self.send_prompt(
            thread_id,
            text,
            mode=mode,
            provider=provider,
            model=model,
            reasoning_effort=reasoning_effort,
        )

    async def interrupt_thread(self, thread_id: str) -> bool:
        """Interrupt the currently running turn on ``thread_id``, if any."""
        client = self._require_client()
        handle = self._active_turns.get(thread_id)
        target_turn_id = handle.turn_id if handle is not None else ""

        self._cancel_thread_pending_approvals(thread_id)
        interrupted = await client.turn_interrupt(thread_id, target_turn_id)
        self._active_turns.pop(thread_id, None)
        if interrupted:
            model = self._threads.get(thread_id)
            if model is not None and model.run_state in {"running", "needs_approval"}:
                model.run_state = "idle"
                model.activity_text = ""
                model.active_turn_id = None
                model.turn_started_at = None
                model.last_activity_at = None
                self._notify_state_changed(thread_id)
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

    def _referenced_subagent_parents(self) -> dict[str, str]:
        """Map ``child_thread_id -> parent_thread_id`` from threads and collab items."""
        mapping: dict[str, str] = {}
        for tid, model in self._threads.items():
            if model.thread.subagent_role and model.thread.parent_thread_id:
                mapping[tid] = model.thread.parent_thread_id
            for item in model.items.values():
                if isinstance(item, CollabToolCallItem) and item.child_thread_id:
                    mapping.setdefault(item.child_thread_id, tid)
        return mapping

    def is_subagent_thread(self, thread_id: str) -> bool:
        """Return ``True`` if ``thread_id`` is a subagent child thread (not a normal/fork chat)."""
        model = self._threads.get(thread_id)
        if model is not None and model.thread.subagent_role is not None:
            return True
        return thread_id in self._referenced_subagent_parents()

    def parent_for_subagent(self, child_thread_id: str) -> str | None:
        """Return the direct parent thread ID for a subagent child thread, if known."""
        return self._referenced_subagent_parents().get(child_thread_id)

    def root_parent_for_subagent(self, child_thread_id: str) -> str | None:
        """Walk ancestor links to find the top-level non-subagent parent thread ID."""
        mapping = self._referenced_subagent_parents()
        current = mapping.get(child_thread_id)
        visited: set[str] = {child_thread_id}
        while current is not None and current not in visited:
            visited.add(current)
            nxt = mapping.get(current)
            if nxt is None:
                return current
            current = nxt
        return current

    def get_subagents_for_thread(
        self,
        parent_thread_id: str,
    ) -> list[tuple[str, ThreadUiModel | None, list[CollabToolCallItem]]]:
        """Return ordered ``(child_thread_id, child_model, collab_items)`` for a parent thread.

        Combines both direct/nested child ``ThreadUiModel`` records (``subagent_role != None``)
        and ``CollabToolCallItem`` entries persisted on ``parent_thread_id`` so both live and
        historical subagents are always discovered.
        """
        collab_by_child: dict[str, list[CollabToolCallItem]] = {}
        ordered_ids: list[str] = []

        def _register_id(cid: str) -> None:
            if cid and cid not in ordered_ids:
                ordered_ids.append(cid)

        parent_model = self._threads.get(parent_thread_id)
        if parent_model is not None:
            for item in parent_model.ordered_items():
                if isinstance(item, CollabToolCallItem) and item.child_thread_id:
                    _register_id(item.child_thread_id)
                    collab_by_child.setdefault(item.child_thread_id, []).append(item)

        # Include direct and nested subagent child threads spawned under parent_thread_id.
        descendant_candidates: list[ThreadUiModel] = []
        mapping = self._referenced_subagent_parents()
        for tid, model in self._threads.items():
            if tid == parent_thread_id:
                continue
            # Walk up parent links to see if this subagent descends from parent_thread_id.
            cur = mapping.get(tid)
            seen: set[str] = {tid}
            is_descendant = False
            while cur is not None and cur not in seen:
                if cur == parent_thread_id:
                    is_descendant = True
                    break
                seen.add(cur)
                cur = mapping.get(cur)
            if is_descendant:
                descendant_candidates.append(model)

        descendant_candidates.sort(key=lambda m: m.thread.created_at)
        for child_model in descendant_candidates:
            _register_id(child_model.thread.id)

        result: list[tuple[str, ThreadUiModel | None, list[CollabToolCallItem]]] = []
        for cid in ordered_ids:
            result.append((cid, self._threads.get(cid), collab_by_child.get(cid, [])))
        return result

    def _require_client(self) -> AsyncCodex:
        if not self._started or self._client is None:
            raise RuntimeError("DesktopBackendController is not started. Call await start() first.")
        return self._client

    def _default_context_window(
        self,
        provider_id: str | None = None,
        model_id: str | None = None,
    ) -> int:
        if self._config.model_context_window > 0:
            return self._config.effective_context_window(provider_id, model_id)
        if self._engine is not None:
            return self._engine.config.effective_context_window(provider_id, model_id)
        if self._server is not None and self._server._engine is not None:
            return self._server._engine.config.effective_context_window(provider_id, model_id)
        return _DEFAULT_CONTEXT_WINDOW

    def _apply_thread_pin(self, thread: Thread) -> None:
        pin = self._thread_pins.get(thread.id)
        if pin is None:
            return
        prov = pin.get("provider")
        mod = pin.get("model")
        if isinstance(prov, str) and prov.strip():
            thread.provider = prov
        if isinstance(mod, str) and mod.strip():
            thread.model = mod
        raw_eff = pin.get("reasoning_effort")
        if isinstance(raw_eff, str) and raw_eff:
            with contextlib.suppress(ValueError):
                thread.reasoning_effort = ReasoningEffort(raw_eff)
        else:
            thread.reasoning_effort = None

    def _ensure_thread_model(self, thread: Thread) -> ThreadUiModel:
        self._apply_thread_pin(thread)
        existing = self._threads.get(thread.id)
        if existing is not None:
            existing.thread = thread
            existing.context_window = self._default_context_window(
                thread.provider,
                thread.model,
            )
            return existing
        model = ThreadUiModel(
            thread=thread,
            context_window=self._default_context_window(thread.provider, thread.model),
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
        workflow_active = (
            model.workflow_state is not None
            and model.workflow_state.phase in _WORKFLOW_ACTIVE_PHASES
        )
        if model.pending_approvals:
            model.run_state = "needs_approval"
        elif (
            model.thread.id in self._active_turns
            or model.active_turn_id is not None
            or model.turn_started_at is not None
            or workflow_active
        ):
            model.run_state = "running"
        elif model.run_state != "error":
            model.run_state = "idle"

    def _sync_workflow_state(self, model: ThreadUiModel, state: WorkflowState) -> None:
        """Apply a ``WorkflowState`` snapshot onto ``model`` and sync run state / timers."""
        model.workflow_state = state.model_copy(deep=True)
        phase = state.phase
        now = time.monotonic()

        if phase in _WORKFLOW_ACTIVE_PHASES:
            model.run_state = "needs_approval" if model.pending_approvals else "running"
            if model.turn_started_at is None:
                model.turn_started_at = now
            model.last_activity_at = now
        elif phase in _WORKFLOW_IDLE_PHASES:
            model.run_state = "needs_approval" if model.pending_approvals else "idle"
            has_active_turn = (
                model.thread.id in self._active_turns or model.active_turn_id is not None
            )
            if not has_active_turn:
                model.turn_started_at = None
                model.last_activity_at = None
        elif phase == WorkflowPhase.FAILED:
            model.run_state = "error"
            has_active_turn = (
                model.thread.id in self._active_turns or model.active_turn_id is not None
            )
            if not has_active_turn:
                model.turn_started_at = None
                model.last_activity_at = None

        model.activity_text = _format_workflow_activity(state)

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
        now = time.monotonic()
        for (thread_id, item_id, field_name), delta in batch.items():
            model = self._threads.get(thread_id)
            if model is not None:
                model.apply_delta(item_id, field_name, delta)
                model.last_activity_at = now
        callback = self._on_delta_flush
        if callback is not None:
            callback(batch)

    async def _handle_approval_request(
        self,
        event: ApprovalRequestedEvent,
    ) -> ApprovalDecision:
        if self._auto_approve:
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.activity_text = f"Auto-approved: {event.summary}"
                self._notify_state_changed(event.thread_id)
            return ApprovalDecision.ACCEPT_FOR_SESSION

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
                if event.task_id:
                    model.turn_task_ids[event.turn_id] = event.task_id
                if event.is_continuation:
                    model.continuation_turn_ids.add(event.turn_id)
                model.active_turn_id = event.turn_id
                model.run_state = "running"
                model.last_error = None
                now = time.monotonic()
                if model.turn_started_at is None:
                    model.turn_started_at = now
                model.last_activity_at = now
                model.activity_text = (
                    f"Thinking ({model.thread.provider} / {model.thread.model})..."
                )
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, ItemStartedEvent):
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                model.upsert_item(event.item.model_copy(deep=True), turn_id=event.turn_id)
                model.last_activity_at = time.monotonic()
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
                model.last_activity_at = time.monotonic()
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
                completed_copy = event.item.model_copy(deep=True)
                model.upsert_item(completed_copy, turn_id=event.turn_id)
                model.last_activity_at = time.monotonic()
                if isinstance(completed_copy, ContextCompactionItem):
                    model.context_tokens = completed_copy.tokens_after
                else:
                    model.context_tokens += _estimate_item_tokens(completed_copy)
                if isinstance(completed_copy, WorkflowUpdateItem):
                    activity = _describe_item_activity(completed_copy)
                    if activity:
                        model.activity_text = activity
                elif model.run_state == "running":
                    model.activity_text = (
                        f"Thinking ({model.thread.provider} / {model.thread.model})..."
                    )
                self._notify_state_changed(event.thread_id)
            return

        if isinstance(event, WorkflowStateChangedEvent):
            model = self._threads.get(event.thread_id)
            if model is not None:
                model.thread.last_seq = max(model.thread.last_seq, event.seq)
                self._sync_workflow_state(model, event.state)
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
                model.usage.input_tokens += event.usage.input_tokens
                model.usage.cached_input_tokens += event.usage.cached_input_tokens
                model.usage.output_tokens += event.usage.output_tokens
                model.usage.reasoning_tokens += event.usage.reasoning_tokens
                if event.usage.context_tokens > 0:
                    model.usage.context_tokens = event.usage.context_tokens
                    model.context_tokens = event.usage.context_tokens

                dur = event.duration_seconds
                if dur is None and model.turn_started_at is not None:
                    dur = round(max(0.0, time.monotonic() - model.turn_started_at), 2)
                tps = event.tokens_per_second
                if tps is None and dur is not None and dur >= 0.05 and event.usage.output_tokens:
                    tps = round(event.usage.output_tokens / dur, 1)
                model.completed_turn_metrics[event.turn_id] = TurnCompletionStats(
                    turn_id=event.turn_id,
                    duration_seconds=dur,
                    tokens_per_second=tps,
                    output_tokens=event.usage.output_tokens,
                    interrupted=(event.status == TurnStatus.INTERRUPTED),
                )

                workflow_active = (
                    model.workflow_state is not None
                    and model.workflow_state.phase in _WORKFLOW_ACTIVE_PHASES
                )
                if model.active_turn_id in {None, event.turn_id}:
                    model.active_turn_id = None
                    if not workflow_active:
                        model.turn_started_at = None
                        model.last_activity_at = None
                if event.status == TurnStatus.FAILED:
                    model.run_state = "error"
                    model.activity_text = ""
                elif model.pending_approvals:
                    model.run_state = "needs_approval"
                elif workflow_active:
                    model.run_state = "running"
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
                model.failed_turn_ids.add(event.turn_id)
                model.run_state = "error"
                model.last_error = event.error
                model.activity_text = ""
                if model.active_turn_id in {None, event.turn_id}:
                    model.active_turn_id = None
                    model.turn_started_at = None
                    model.last_activity_at = None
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
                if event.recoverable:
                    model.activity_text = event.message
                    model.last_activity_at = time.monotonic()
                else:
                    model.run_state = "error"
                    model.last_error = event.message
                    model.activity_text = ""
                    model.active_turn_id = None
                    model.turn_started_at = None
                    model.last_activity_at = None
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
