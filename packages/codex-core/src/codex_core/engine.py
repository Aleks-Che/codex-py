"""Async agent execution engine for codex-core."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from codex_core.config_loader import load_config
from codex_core.instructions import load_agents_instructions
from codex_core.interfaces import ApprovalGate, ModelProvider, ToolResult
from codex_core.providers import create_provider
from codex_core.rollout import JsonlRolloutStore
from codex_core.tools import ToolRegistry
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    CodexConfig,
    CommandExecutionItem,
    ExternalMessage,
    FileChangeEntry,
    FileChangeItem,
    FunctionCallOutputItem,
    ImageInput,
    InputItem,
    ItemCompletedEvent,
    ItemDeltaEvent,
    ItemStartedEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    LocalImageInput,
    MentionInput,
    ProtocolEvent,
    ReasoningItem,
    SkillInput,
    TextInput,
    Thread,
    ThreadStartedEvent,
    TokenUsage,
    ToolExecutionStatus,
    Turn,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    UserMessageItem,
    WorkMode,
)

EventCallback = Callable[[ProtocolEvent], Awaitable[None]]
ProviderFactory = Callable[[str, CodexConfig], ModelProvider]
ToolThreadItem = CommandExecutionItem | FileChangeItem | FunctionCallOutputItem

_MAX_TURN_ITERATIONS = 8
_DECLINED_TOOL_OUTPUT = "Tool execution declined by approval policy."


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _normalize_workspace_key(cwd: str | Path) -> str:
    """Return an OS-normalized canonical key for per-workspace locking."""
    return os.path.normcase(os.path.realpath(cwd))


def _build_system_prompt(cwd: str, instructions: str) -> str:
    """Assemble the initial system prompt with workspace context and AGENTS.md instructions."""
    base = f"You are Codex, a software engineering agent.\nWorkspace: {cwd}"
    stripped = instructions.strip()
    if stripped:
        return f"{base}\n\n{stripped}"
    return base


def _normalize_file_change_kind(
    raw_kind: Any,
) -> Literal["create", "modify", "delete", "rename"]:
    if raw_kind == "create":
        return "create"
    if raw_kind == "delete":
        return "delete"
    if raw_kind == "rename":
        return "rename"
    return "modify"


def _render_inputs(inputs: list[InputItem]) -> str:
    parts: list[str] = []
    for item in inputs:
        if isinstance(item, TextInput):
            parts.append(item.text)
        elif isinstance(item, MentionInput):
            parts.append(f"@{item.kind}:{item.target}")
        elif isinstance(item, SkillInput):
            suffix = f" {item.arguments}" if item.arguments else ""
            parts.append(f"${item.name}{suffix}")
        elif isinstance(item, ExternalMessage):
            parts.append(f"[{item.tool_name}] {item.content}")
        elif isinstance(item, LocalImageInput):
            parts.append(f"[localImage:{item.path}]")
        elif isinstance(item, ImageInput):
            parts.append(f"[image:{item.url}]")
    return "\n".join(parts)


def _parse_tool_arguments(raw_arguments: Any) -> tuple[dict[str, Any], str | None]:
    if isinstance(raw_arguments, dict):
        return raw_arguments, None
    if isinstance(raw_arguments, str):
        if not raw_arguments.strip():
            return {}, None
        try:
            parsed = json.loads(raw_arguments)
        except json.JSONDecodeError as exc:
            return {}, f"Invalid JSON tool arguments: {exc}"
        if not isinstance(parsed, dict):
            return {}, "Invalid tool arguments: expected a JSON object."
        return parsed, None
    return {}, "Invalid tool arguments: expected an object or JSON string."


def _extract_tool_call_fields(
    tool_call: dict[str, Any],
) -> tuple[str, str, dict[str, Any], str | None]:
    tool_call_id = str(tool_call.get("id") or f"call_{uuid4().hex[:12]}")
    tool_name = str(tool_call.get("name", ""))
    fn_obj = tool_call.get("function")
    if not tool_name and isinstance(fn_obj, dict):
        tool_name = str(fn_obj.get("name", ""))
        raw_args: Any = fn_obj.get("arguments", {})
    else:
        raw_args = tool_call.get("arguments", {})
    arguments, parse_error = _parse_tool_arguments(raw_args)
    return tool_call_id, tool_name, arguments, parse_error


def _build_tool_item(
    *,
    tool_call_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    cwd: str,
) -> tuple[ToolThreadItem, str, str]:
    """Create the typed ``ThreadItem``, approval kind, and human summary for a tool call."""
    if tool_name == "run_command":
        command_val = arguments.get("command", "")
        command_str = command_val if isinstance(command_val, str) else str(command_val)
        raw_cmd_cwd = arguments.get("cwd")
        if isinstance(raw_cmd_cwd, str) and raw_cmd_cwd.strip():
            cmd_path = Path(raw_cmd_cwd)
            effective_cwd = str(cmd_path) if cmd_path.is_absolute() else str(Path(cwd) / cmd_path)
        else:
            effective_cwd = cwd
        item: ToolThreadItem = CommandExecutionItem(
            tool_call_id=tool_call_id,
            command=command_str,
            cwd=effective_cwd,
            status=ItemStatus.IN_PROGRESS,
            execution_status=ToolExecutionStatus.PLANNED,
        )
        summary = f"Run command: {command_str}" if command_str else "Run command"
        return item, "commandExecution", summary

    if tool_name in {"write_file", "apply_patch"}:
        raw_path = arguments.get("path")
        path_str = raw_path if isinstance(raw_path, str) and raw_path.strip() else ""
        initial_changes = [FileChangeEntry(path=path_str, kind="modify")] if path_str else []
        item = FileChangeItem(
            tool_call_id=tool_call_id,
            changes=initial_changes,
            status=ItemStatus.IN_PROGRESS,
            execution_status=ToolExecutionStatus.PLANNED,
        )
        action = "Write file" if tool_name == "write_file" else "Apply patch"
        summary = f"{action}: {path_str}" if path_str else action
        return item, "fileChange", summary

    item = FunctionCallOutputItem(
        tool_call_id=tool_call_id,
        tool_name=tool_name,
        output="",
        status=ItemStatus.IN_PROGRESS,
    )
    return item, "mcpToolCall", f"Execute tool: {tool_name}"


def _set_execution_status(item: ToolThreadItem, status: ToolExecutionStatus) -> None:
    if isinstance(item, CommandExecutionItem | FileChangeItem):
        item.execution_status = status


def _populate_completed_tool_item(
    item: ToolThreadItem,
    result: ToolResult,
    arguments: dict[str, Any],
    *,
    item_status: ItemStatus,
    exec_status: ToolExecutionStatus,
) -> None:
    item.status = item_status
    _set_execution_status(item, exec_status)

    if isinstance(item, CommandExecutionItem):
        meta = result.metadata
        item.stdout = str(meta.get("stdout", ""))
        if "stderr" in meta:
            item.stderr = str(meta["stderr"])
        elif result.is_error:
            item.stderr = result.output
        raw_exit = meta.get("exit_code")
        if isinstance(raw_exit, int) and not isinstance(raw_exit, bool):
            item.exit_code = raw_exit
        else:
            item.exit_code = None
        item.stdout_truncated = bool(meta.get("stdout_truncated", False))
        item.stderr_truncated = bool(meta.get("stderr_truncated", False))
    elif isinstance(item, FileChangeItem):
        meta = result.metadata
        meta_path = meta.get("path")
        fallback_path = arguments.get("path")
        resolved_path = (
            meta_path
            if isinstance(meta_path, str) and meta_path
            else (fallback_path if isinstance(fallback_path, str) and fallback_path else "")
        )
        if resolved_path:
            item.changes = [
                FileChangeEntry(
                    path=resolved_path,
                    kind=_normalize_file_change_kind(meta.get("kind")),
                    diff=str(meta.get("diff", "")),
                )
            ]
    else:
        item.output = result.output


def _format_replayed_command_output(item: CommandExecutionItem) -> str:
    lines = [f"exit_code: {item.exit_code}"]
    if item.stdout:
        lines.append(f"stdout:\n{item.stdout}")
    if item.stderr:
        lines.append(f"stderr:\n{item.stderr}")
    return "\n".join(lines)


def _format_replayed_file_change_output(item: FileChangeItem) -> str:
    if not item.changes:
        return "File change completed."
    return "\n".join(f"{entry.kind}: {entry.path}" for entry in item.changes)


async def _return_existing_turn(turn: Turn) -> Turn:
    return turn


class CodexEngine:
    """Core async turn execution loop with durable JSONL event emission."""

    def __init__(
        self,
        provider: ModelProvider | None = None,
        store: JsonlRolloutStore | None = None,
        tools: ToolRegistry | None = None,
        config: CodexConfig | None = None,
        approval_gate: ApprovalGate | None = None,
        provider_factory: Callable[[str, CodexConfig], ModelProvider] | None = None,
    ) -> None:
        self._explicit_provider: ModelProvider | None = provider
        self._provider_factory: ProviderFactory = provider_factory or create_provider
        self._store: JsonlRolloutStore = store if store is not None else JsonlRolloutStore()
        self._explicit_config: CodexConfig | None = config
        self._config: CodexConfig = config if config is not None else CodexConfig()
        self._tools: ToolRegistry = (
            tools if tools is not None else ToolRegistry.default(config=self._config)
        )
        self._approval_gate: ApprovalGate | None = approval_gate

        self._seq: dict[str, int] = {}
        self._active_turns: dict[tuple[str, str], asyncio.Task[Turn]] = {}
        self._active_turn_meta: dict[
            tuple[str, str], tuple[Thread, Turn, EventCallback | None]
        ] = {}
        self._idempotency: dict[tuple[str, str], Turn] = {}
        self._thread_messages: dict[str, list[dict[str, Any]]] = {}

        self._thread_configs: dict[str, CodexConfig] = {}
        self._thread_instructions: dict[str, str] = {}
        self._thread_providers: dict[str, ModelProvider] = {}
        self._thread_approval_policies: dict[str, ApprovalPolicy] = {}
        self._workspace_locks: dict[str, asyncio.Lock] = {}
        self._thread_emit_locks: dict[str, asyncio.Lock] = {}

    @property
    def provider(self) -> ModelProvider | None:
        return self._explicit_provider

    @property
    def store(self) -> JsonlRolloutStore:
        return self._store

    @property
    def tools(self) -> ToolRegistry:
        return self._tools

    @property
    def config(self) -> CodexConfig:
        return self._config

    @property
    def approval_gate(self) -> ApprovalGate | None:
        return self._approval_gate

    def _next_seq(self, thread_id: str) -> int:
        current = self._seq.get(thread_id, 0) + 1
        self._seq[thread_id] = current
        return current

    def _get_workspace_lock(self, cwd: str) -> asyncio.Lock:
        norm_cwd = _normalize_workspace_key(cwd)
        lock = self._workspace_locks.get(norm_cwd)
        if lock is None:
            lock = asyncio.Lock()
            self._workspace_locks[norm_cwd] = lock
        return lock

    def _load_thread_config_for_cwd(self, cwd: str) -> CodexConfig:
        if self._explicit_config is not None:
            return self._explicit_config.model_copy(deep=True)
        return load_config(cwd=Path(cwd)).config

    def _load_instructions_for_cwd(self, cwd: str, cfg: CodexConfig) -> str:
        if cfg.project_root_markers != [".git"]:
            loaded = load_agents_instructions(
                cwd=Path(cwd),
                root_markers=cfg.project_root_markers,
                max_bytes=cfg.project_doc_max_bytes,
            )
        else:
            loaded = load_agents_instructions(
                cwd=Path(cwd),
                max_bytes=cfg.project_doc_max_bytes,
            )
        return loaded.text

    def _resolve_thread_config(self, thread: Thread) -> CodexConfig:
        cfg = self._thread_configs.get(thread.id)
        if cfg is None:
            cfg = self._load_thread_config_for_cwd(thread.cwd)
            self._thread_configs[thread.id] = cfg
        return cfg

    def _resolve_thread_instructions(self, thread: Thread, cfg: CodexConfig) -> str:
        instructions = self._thread_instructions.get(thread.id)
        if instructions is None:
            instructions = self._load_instructions_for_cwd(thread.cwd, cfg)
            self._thread_instructions[thread.id] = instructions
        return instructions

    def _resolve_thread_approval_policy(self, thread: Thread, cfg: CodexConfig) -> ApprovalPolicy:
        policy = self._thread_approval_policies.get(thread.id)
        if policy is None:
            policy = cfg.approval_policy
            self._thread_approval_policies[thread.id] = policy
        return policy

    def _resolve_thread_provider(self, thread: Thread, cfg: CodexConfig) -> ModelProvider:
        if self._explicit_provider is not None:
            return self._explicit_provider
        provider = self._thread_providers.get(thread.id)
        if provider is None:
            provider = self._provider_factory(thread.provider, cfg)
            self._thread_providers[thread.id] = provider
        return provider

    async def _emit(
        self,
        thread: Thread,
        event: ProtocolEvent,
        *,
        fsync: bool = False,
        on_event: EventCallback | None = None,
    ) -> ProtocolEvent:
        emit_lock = self._thread_emit_locks.setdefault(thread.id, asyncio.Lock())
        async with emit_lock:
            seq = self._next_seq(thread.id)
            stamped = event.model_copy(update={"seq": seq})
            thread.last_seq = seq
            thread.updated_at = stamped.timestamp
            if not thread.ephemeral:
                await self._store.append_event(thread.id, stamped, fsync=fsync)
            await self._store.save_thread(thread)
            if on_event is not None:
                await on_event(stamped)
            return stamped

    async def emit_thread_event(
        self,
        thread_id: str,
        event: ProtocolEvent,
        *,
        fsync: bool = True,
        on_event: EventCallback | None = None,
    ) -> ProtocolEvent:
        """Assign monotonic ``seq``, persist to rollout, and emit an external thread event."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            if on_event is not None:
                await on_event(event)
            return event
        return await self._emit(thread, event, fsync=fsync, on_event=on_event)

    async def start_thread(
        self,
        *,
        cwd: str,
        model: str | None = None,
        provider: str | None = None,
        title: str = "New thread",
        ephemeral: bool = False,
        approval_policy: ApprovalPolicy | None = None,
        on_event: EventCallback | None = None,
    ) -> Thread:
        """Create a new thread, persist ``ThreadStartedEvent(seq=1)``, and return it."""
        cfg = self._load_thread_config_for_cwd(cwd)
        instructions = self._load_instructions_for_cwd(cwd, cfg)

        resolved_provider = provider or (
            self._explicit_provider.name
            if self._explicit_provider is not None
            else cfg.model_provider
        )
        resolved_model = model or cfg.model
        resolved_approval_policy = (
            approval_policy if approval_policy is not None else cfg.approval_policy
        )

        thread = Thread(
            cwd=cwd,
            model=resolved_model,
            provider=resolved_provider,
            title=title,
            ephemeral=ephemeral,
            last_seq=1,
        )
        self._seq[thread.id] = 1
        self._thread_configs[thread.id] = cfg
        self._thread_instructions[thread.id] = instructions
        self._thread_approval_policies[thread.id] = resolved_approval_policy
        if self._explicit_provider is not None:
            self._thread_providers[thread.id] = self._explicit_provider
        self._thread_messages[thread.id] = [
            {"role": "system", "content": _build_system_prompt(cwd, instructions)}
        ]

        event = ThreadStartedEvent(seq=1, thread=thread.model_copy(deep=True))
        if not ephemeral:
            await self._store.append_event(thread.id, event, fsync=True)
        await self._store.save_thread(thread)
        if on_event is not None:
            await on_event(event)
        return thread

    async def get_thread(self, thread_id: str) -> Thread | None:
        """Fetch thread metadata from the backing rollout store."""
        return await self._store.get_thread(thread_id)

    async def list_threads(self, *, include_archived: bool = False) -> list[Thread]:
        """List all threads from the backing rollout store."""
        return await self._store.list_threads(include_archived=include_archived)

    async def read_events(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> list[ProtocolEvent]:
        """Read persisted events for ``thread_id`` strictly after ``after_seq``."""
        return await self._store.read_events(thread_id, after_seq=after_seq)

    async def _ensure_thread_state(
        self, thread: Thread
    ) -> tuple[list[dict[str, Any]], CodexConfig, ApprovalPolicy]:
        cfg = self._resolve_thread_config(thread)
        instructions = self._resolve_thread_instructions(thread, cfg)
        approval_policy = self._resolve_thread_approval_policy(thread, cfg)

        if thread.id not in self._seq:
            self._seq[thread.id] = thread.last_seq

        messages = self._thread_messages.get(thread.id)
        if messages is None:
            messages = [
                {"role": "system", "content": _build_system_prompt(thread.cwd, instructions)}
            ]
            prior_events = await self._store.read_events(thread.id, after_seq=0)
            for ev in prior_events:
                if ev.seq > self._seq[thread.id]:
                    self._seq[thread.id] = ev.seq
                if isinstance(ev, ItemCompletedEvent):
                    item = ev.item
                    if isinstance(item, UserMessageItem):
                        messages.append({"role": "user", "content": _render_inputs(item.content)})
                    elif isinstance(item, AgentMessageItem):
                        messages.append({"role": "assistant", "content": item.text})
                    elif isinstance(item, FunctionCallOutputItem):
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": item.tool_call_id,
                                "name": item.tool_name,
                                "content": item.output,
                            }
                        )
                    elif isinstance(item, CommandExecutionItem):
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": item.tool_call_id,
                                "name": "run_command",
                                "content": _format_replayed_command_output(item),
                            }
                        )
                    elif isinstance(item, FileChangeItem):
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": item.tool_call_id,
                                "name": "write_file",
                                "content": _format_replayed_file_change_output(item),
                            }
                        )
            self._thread_messages[thread.id] = messages
        elif not messages or messages[0].get("role") != "system":
            messages.insert(
                0,
                {"role": "system", "content": _build_system_prompt(thread.cwd, instructions)},
            )
        return messages, cfg, approval_policy

    def _has_active_turn_for_thread(self, thread_id: str) -> bool:
        for (tid, _turn_id), task in self._active_turns.items():
            if tid == thread_id and not task.done():
                return True
        return False

    async def start_turn_task(
        self,
        *,
        thread_id: str,
        inputs: list[InputItem],
        mode: WorkMode = WorkMode.DEFAULT,
        idempotency_key: str | None = None,
        on_event: EventCallback | None = None,
    ) -> tuple[Turn, asyncio.Task[Turn]]:
        """Start a turn in a background ``asyncio.Task`` and immediately return ``(turn, task)``."""
        if idempotency_key is not None:
            existing = self._idempotency.get((thread_id, idempotency_key))
            if existing is not None:
                active_task = self._active_turns.get((thread_id, existing.id))
                if active_task is not None and not active_task.done():
                    return existing, active_task
                return existing, asyncio.create_task(
                    _return_existing_turn(existing),
                    name=f"codex-turn-idempotent-{existing.id}",
                )

        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        if self._has_active_turn_for_thread(thread_id):
            raise RuntimeError(f"Thread '{thread_id}' already has an active turn")

        turn = Turn(
            thread_id=thread_id,
            idempotency_key=idempotency_key,
            mode=mode,
            status=TurnStatus.RUNNING,
        )
        if idempotency_key is not None:
            self._idempotency[(thread_id, idempotency_key)] = turn

        await self._store.save_turn(turn)
        key = (thread_id, turn.id)
        self._active_turn_meta[key] = (thread, turn, on_event)
        task = asyncio.create_task(
            self._execute_turn(
                thread=thread,
                turn=turn,
                inputs=list(inputs),
                on_event=on_event,
            ),
            name=f"codex-turn-{turn.id}",
        )
        self._active_turns[key] = task
        return turn, task

    async def run_turn(
        self,
        *,
        thread_id: str,
        inputs: list[InputItem],
        mode: WorkMode = WorkMode.DEFAULT,
        idempotency_key: str | None = None,
        on_event: EventCallback | None = None,
    ) -> Turn:
        """Run a full turn to completion and return the resulting ``Turn``."""
        _turn, task = await self.start_turn_task(
            thread_id=thread_id,
            inputs=inputs,
            mode=mode,
            idempotency_key=idempotency_key,
            on_event=on_event,
        )
        return await task

    async def interrupt_turn(self, thread_id: str, turn_id: str) -> bool:
        """Cancel an active turn task and wait for its ``INTERRUPTED`` completion event."""
        key = (thread_id, turn_id)
        task = self._active_turns.get(key)
        if task is None or task.done():
            return False

        meta = self._active_turn_meta.get(key)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            # Handle the edge case where the task was cancelled before entering `_execute_turn`.
            if meta is not None:
                thread, turn, on_event = meta
                if not turn.status.is_terminal:
                    turn.status = TurnStatus.INTERRUPTED
                    turn.completed_at = _utcnow()
                    await self._store.save_turn(turn)
                    await self._emit(
                        thread,
                        TurnCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            status=TurnStatus.INTERRUPTED,
                            final_response="",
                            usage=turn.usage.model_copy(deep=True),
                        ),
                        fsync=True,
                        on_event=on_event,
                    )
            self._active_turns.pop(key, None)
            self._active_turn_meta.pop(key, None)
        return True

    async def _execute_single_tool_call(
        self,
        *,
        thread: Thread,
        turn: Turn,
        tool_call: dict[str, Any],
        approval_policy: ApprovalPolicy,
        on_event: EventCallback | None,
    ) -> tuple[ToolThreadItem, dict[str, Any]]:
        tool_call_id, tool_name, arguments, parse_error = _extract_tool_call_fields(tool_call)
        item, approval_kind, summary = _build_tool_item(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            arguments=arguments,
            cwd=thread.cwd,
        )

        await self._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )

        tool = self._tools.get(tool_name)
        is_mutating = self._tools.is_mutating(tool_name)

        if (
            parse_error is None
            and tool is not None
            and is_mutating
            and self._approval_gate is not None
        ):
            _set_execution_status(item, ToolExecutionStatus.AWAITING_APPROVAL)
            await self._emit(
                thread,
                ItemStatusChangedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    item_id=item.id,
                    tool_call_id=tool_call_id,
                    execution_status=ToolExecutionStatus.AWAITING_APPROVAL,
                ),
                fsync=True,
                on_event=on_event,
            )

            decision = await self._approval_gate.request_approval(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                kind=approval_kind,
                summary=summary,
                details={
                    "tool": tool_name,
                    "arguments": arguments,
                    "tool_call_id": tool_call_id,
                    "approval_policy": approval_policy.value,
                },
            )

            if decision == ApprovalDecision.CANCEL:
                _set_execution_status(item, ToolExecutionStatus.DECLINED)
                item.status = ItemStatus.DECLINED
                await self._emit(
                    thread,
                    ItemStatusChangedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item_id=item.id,
                        tool_call_id=tool_call_id,
                        execution_status=ToolExecutionStatus.DECLINED,
                    ),
                    fsync=True,
                    on_event=on_event,
                )
                turn.items.append(item)
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                raise asyncio.CancelledError("Tool execution cancelled by approval gate")

            if decision == ApprovalDecision.DECLINE:
                _set_execution_status(item, ToolExecutionStatus.DECLINED)
                item.status = ItemStatus.DECLINED
                if isinstance(item, FunctionCallOutputItem):
                    item.output = _DECLINED_TOOL_OUTPUT
                await self._emit(
                    thread,
                    ItemStatusChangedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item_id=item.id,
                        tool_call_id=tool_call_id,
                        execution_status=ToolExecutionStatus.DECLINED,
                    ),
                    fsync=True,
                    on_event=on_event,
                )
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                return item, {
                    "role": "tool",
                    "tool_call_id": tool_call_id,
                    "name": tool_name,
                    "content": _DECLINED_TOOL_OUTPUT,
                }

        _set_execution_status(item, ToolExecutionStatus.RUNNING)
        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=ToolExecutionStatus.RUNNING,
            ),
            fsync=True,
            on_event=on_event,
        )

        if parse_error is not None:
            result = ToolResult(output=parse_error, is_error=True)
        elif tool is None:
            result = ToolResult(output=f"Unknown tool: {tool_name}", is_error=True)
        else:
            try:
                result = await tool.execute(arguments, cwd=Path(thread.cwd))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                result = ToolResult(
                    output=f"Tool '{tool_name}' raised an error: {exc}",
                    is_error=True,
                )

        exec_status = (
            ToolExecutionStatus.FAILED if result.is_error else ToolExecutionStatus.COMPLETED
        )
        item_status = ItemStatus.FAILED if result.is_error else ItemStatus.COMPLETED

        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=exec_status,
            ),
            fsync=True,
            on_event=on_event,
        )

        _populate_completed_tool_item(
            item,
            result,
            arguments,
            item_status=item_status,
            exec_status=exec_status,
        )
        await self._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )

        return item, {
            "role": "tool",
            "tool_call_id": tool_call_id,
            "name": tool_name,
            "content": result.output,
        }

    async def _execute_turn(
        self,
        *,
        thread: Thread,
        turn: Turn,
        inputs: list[InputItem],
        on_event: EventCallback | None,
    ) -> Turn:
        key = (thread.id, turn.id)
        total_usage = TokenUsage()
        final_response = ""
        partial_text = ""

        try:
            messages, cfg, thread_approval_policy = await self._ensure_thread_state(thread)
            provider = self._resolve_thread_provider(thread, cfg)

            await self._emit(
                thread,
                TurnStartedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    idempotency_key=turn.idempotency_key,
                ),
                fsync=True,
                on_event=on_event,
            )

            user_item = UserMessageItem(content=list(inputs), status=ItemStatus.IN_PROGRESS)
            await self._emit(
                thread,
                ItemStartedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    item=user_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )
            user_item.status = ItemStatus.COMPLETED
            turn.items.append(user_item)
            await self._emit(
                thread,
                ItemCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    item=user_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )

            messages.append({"role": "user", "content": _render_inputs(inputs)})

            tool_schemas = self._tools.list_schemas()

            for _iteration in range(_MAX_TURN_ITERATIONS):
                reasoning_item: ReasoningItem | None = None
                reasoning_parts: list[str] = []
                agent_item: AgentMessageItem | None = None
                text_parts: list[str] = []
                tool_calls: list[dict[str, Any]] = []
                partial_text = ""

                stream = provider.stream(
                    model=thread.model,
                    messages=list(messages),
                    tools=tool_schemas,
                    reasoning_effort=cfg.model_reasoning_effort.value,
                )

                async for chunk in stream:
                    if chunk.reasoning_delta:
                        if reasoning_item is None:
                            reasoning_item = ReasoningItem(
                                summary="",
                                status=ItemStatus.IN_PROGRESS,
                            )
                            await self._emit(
                                thread,
                                ItemStartedEvent(
                                    thread_id=thread.id,
                                    turn_id=turn.id,
                                    item=reasoning_item.model_copy(deep=True),
                                ),
                                on_event=on_event,
                            )
                        reasoning_parts.append(chunk.reasoning_delta)
                        await self._emit(
                            thread,
                            ItemDeltaEvent(
                                thread_id=thread.id,
                                turn_id=turn.id,
                                item_id=reasoning_item.id,
                                field="summary",
                                delta=chunk.reasoning_delta,
                            ),
                            on_event=on_event,
                        )

                    if chunk.text_delta:
                        if reasoning_item is not None:
                            reasoning_item.summary = "".join(reasoning_parts)
                            reasoning_item.status = ItemStatus.COMPLETED
                            turn.items.append(reasoning_item)
                            await self._emit(
                                thread,
                                ItemCompletedEvent(
                                    thread_id=thread.id,
                                    turn_id=turn.id,
                                    item=reasoning_item.model_copy(deep=True),
                                ),
                                on_event=on_event,
                            )
                            reasoning_item = None
                            reasoning_parts = []

                        if agent_item is None:
                            agent_item = AgentMessageItem(
                                text="",
                                status=ItemStatus.IN_PROGRESS,
                            )
                            await self._emit(
                                thread,
                                ItemStartedEvent(
                                    thread_id=thread.id,
                                    turn_id=turn.id,
                                    item=agent_item.model_copy(deep=True),
                                ),
                                on_event=on_event,
                            )
                        text_parts.append(chunk.text_delta)
                        partial_text = "".join(text_parts)
                        await self._emit(
                            thread,
                            ItemDeltaEvent(
                                thread_id=thread.id,
                                turn_id=turn.id,
                                item_id=agent_item.id,
                                field="text",
                                delta=chunk.text_delta,
                            ),
                            on_event=on_event,
                        )

                    if chunk.tool_calls:
                        tool_calls.extend(chunk.tool_calls)

                    if chunk.usage is not None:
                        total_usage.input_tokens += chunk.usage.input_tokens
                        total_usage.cached_input_tokens += chunk.usage.cached_input_tokens
                        total_usage.output_tokens += chunk.usage.output_tokens
                        total_usage.reasoning_tokens += chunk.usage.reasoning_tokens

                if reasoning_item is not None:
                    reasoning_item.summary = "".join(reasoning_parts)
                    reasoning_item.status = ItemStatus.COMPLETED
                    turn.items.append(reasoning_item)
                    await self._emit(
                        thread,
                        ItemCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=reasoning_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )

                iteration_text = "".join(text_parts)
                if agent_item is not None:
                    agent_item.text = iteration_text
                    agent_item.status = ItemStatus.COMPLETED
                    agent_item.phase = "commentary" if tool_calls else "final_answer"
                    turn.items.append(agent_item)
                    await self._emit(
                        thread,
                        ItemCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=agent_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )
                    final_response = iteration_text

                if tool_calls:
                    messages.append(
                        {
                            "role": "assistant",
                            "content": iteration_text,
                            "tool_calls": tool_calls,
                        }
                    )
                elif agent_item is not None:
                    messages.append({"role": "assistant", "content": iteration_text})

                if not tool_calls:
                    break

                all_read_only = all(
                    not self._tools.is_mutating(_extract_tool_call_fields(tc)[1])
                    for tc in tool_calls
                )
                if all_read_only:
                    batch_results = await asyncio.gather(
                        *(
                            self._execute_single_tool_call(
                                thread=thread,
                                turn=turn,
                                tool_call=tc,
                                approval_policy=thread_approval_policy,
                                on_event=on_event,
                            )
                            for tc in tool_calls
                        )
                    )
                    for completed_item, tool_message in batch_results:
                        turn.items.append(completed_item)
                        messages.append(tool_message)
                else:
                    workspace_lock = self._get_workspace_lock(thread.cwd)
                    async with workspace_lock:
                        for tc in tool_calls:
                            completed_item, tool_message = await self._execute_single_tool_call(
                                thread=thread,
                                turn=turn,
                                tool_call=tc,
                                approval_policy=thread_approval_policy,
                                on_event=on_event,
                            )
                            turn.items.append(completed_item)
                            messages.append(tool_message)

            turn.usage = total_usage
            turn.status = TurnStatus.COMPLETED
            turn.completed_at = _utcnow()
            await self._store.save_turn(turn)
            await self._emit(
                thread,
                TurnCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    status=TurnStatus.COMPLETED,
                    final_response=final_response,
                    usage=total_usage.model_copy(deep=True),
                ),
                fsync=True,
                on_event=on_event,
            )
            return turn

        except asyncio.CancelledError:
            turn.usage = total_usage
            turn.status = TurnStatus.INTERRUPTED
            turn.completed_at = _utcnow()
            interrupted_text = partial_text or final_response
            await self._store.save_turn(turn)
            await self._emit(
                thread,
                TurnCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    status=TurnStatus.INTERRUPTED,
                    final_response=interrupted_text,
                    usage=total_usage.model_copy(deep=True),
                ),
                fsync=True,
                on_event=on_event,
            )
            return turn

        except Exception as exc:
            turn.usage = total_usage
            turn.status = TurnStatus.FAILED
            turn.error = str(exc)
            turn.completed_at = _utcnow()
            await self._store.save_turn(turn)
            await self._emit(
                thread,
                TurnFailedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    error=str(exc),
                ),
                fsync=True,
                on_event=on_event,
            )
            return turn

        finally:
            self._active_turns.pop(key, None)
            self._active_turn_meta.pop(key, None)
