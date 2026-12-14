"""Async agent execution engine for codex-core."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from codex_core.fake_provider import FakeModelProvider
from codex_core.interfaces import ModelProvider, ToolResult
from codex_core.rollout import JsonlRolloutStore
from codex_core.tools import ToolRegistry
from codex_protocol import (
    AgentMessageItem,
    CodexConfig,
    ExternalMessage,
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

_MAX_TURN_ITERATIONS = 8


def _utcnow() -> datetime:
    return datetime.now(UTC)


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
    ) -> None:
        self._provider: ModelProvider = provider if provider is not None else FakeModelProvider()
        self._store: JsonlRolloutStore = store if store is not None else JsonlRolloutStore()
        self._tools: ToolRegistry = tools if tools is not None else ToolRegistry.default()
        self._config: CodexConfig = config if config is not None else CodexConfig()

        self._seq: dict[str, int] = {}
        self._active_turns: dict[tuple[str, str], asyncio.Task[Turn]] = {}
        self._active_turn_meta: dict[
            tuple[str, str], tuple[Thread, Turn, EventCallback | None]
        ] = {}
        self._idempotency: dict[tuple[str, str], Turn] = {}
        self._thread_messages: dict[str, list[dict[str, Any]]] = {}

    @property
    def provider(self) -> ModelProvider:
        return self._provider

    @property
    def store(self) -> JsonlRolloutStore:
        return self._store

    @property
    def tools(self) -> ToolRegistry:
        return self._tools

    @property
    def config(self) -> CodexConfig:
        return self._config

    def _next_seq(self, thread_id: str) -> int:
        current = self._seq.get(thread_id, 0) + 1
        self._seq[thread_id] = current
        return current

    async def _emit(
        self,
        thread: Thread,
        event: ProtocolEvent,
        *,
        fsync: bool = False,
        on_event: EventCallback | None = None,
    ) -> ProtocolEvent:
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

    async def start_thread(
        self,
        *,
        cwd: str,
        model: str | None = None,
        provider: str | None = None,
        title: str = "New thread",
        ephemeral: bool = False,
        on_event: EventCallback | None = None,
    ) -> Thread:
        """Create a new thread, persist ``ThreadStartedEvent(seq=1)``, and return it."""
        thread = Thread(
            cwd=cwd,
            model=model or self._config.model,
            provider=provider or self._provider.name,
            title=title,
            ephemeral=ephemeral,
            last_seq=1,
        )
        self._seq[thread.id] = 1
        self._thread_messages[thread.id] = []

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

    async def _ensure_thread_state(self, thread: Thread) -> list[dict[str, Any]]:
        if thread.id not in self._seq:
            self._seq[thread.id] = thread.last_seq

        messages = self._thread_messages.get(thread.id)
        if messages is None:
            messages = []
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
            self._thread_messages[thread.id] = messages
        return messages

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
            messages = await self._ensure_thread_state(thread)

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

            tool_schemas = self._tools.list_schemas() or None

            for _iteration in range(_MAX_TURN_ITERATIONS):
                agent_item: AgentMessageItem | None = None
                text_parts: list[str] = []
                tool_calls: list[dict[str, Any]] = []
                partial_text = ""

                stream = self._provider.stream(
                    model=thread.model,
                    messages=list(messages),
                    tools=tool_schemas,
                    reasoning_effort=self._config.model_reasoning_effort.value,
                )

                async for chunk in stream:
                    if chunk.text_delta:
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

                for tool_call in tool_calls:
                    tool_call_id = str(tool_call.get("id") or f"call_{uuid4().hex[:12]}")
                    tool_name = str(tool_call.get("name", ""))
                    arguments, parse_error = _parse_tool_arguments(tool_call.get("arguments", {}))

                    fn_item = FunctionCallOutputItem(
                        tool_call_id=tool_call_id,
                        tool_name=tool_name,
                        output="",
                        status=ItemStatus.IN_PROGRESS,
                    )
                    await self._emit(
                        thread,
                        ItemStartedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=fn_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )
                    await self._emit(
                        thread,
                        ItemStatusChangedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item_id=fn_item.id,
                            tool_call_id=tool_call_id,
                            execution_status=ToolExecutionStatus.RUNNING,
                        ),
                        fsync=True,
                        on_event=on_event,
                    )

                    tool = self._tools.get(tool_name)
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
                        ToolExecutionStatus.FAILED
                        if result.is_error
                        else ToolExecutionStatus.COMPLETED
                    )
                    item_status = ItemStatus.FAILED if result.is_error else ItemStatus.COMPLETED

                    await self._emit(
                        thread,
                        ItemStatusChangedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item_id=fn_item.id,
                            tool_call_id=tool_call_id,
                            execution_status=exec_status,
                        ),
                        fsync=True,
                        on_event=on_event,
                    )

                    fn_item.output = result.output
                    fn_item.status = item_status
                    turn.items.append(fn_item)
                    await self._emit(
                        thread,
                        ItemCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=fn_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tool_call_id,
                            "name": tool_name,
                            "content": result.output,
                        }
                    )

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
