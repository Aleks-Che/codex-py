"""UI state store models and 30-60 FPS coalescing RenderThrottler for codex-desktop."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalRequestedEvent,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
    FileChangeEntry,
    FileChangeItem,
    McpToolCallItem,
    PlanItem,
    ReasoningItem,
    Thread,
    ThreadItem,
    TokenUsage,
    ToolExecutionStatus,
    WebSearchItem,
    WorkflowState,
)

ThreadRunState = Literal["idle", "running", "needs_approval", "error"]
DeltaKey = tuple[str, str, str]  # (thread_id, item_id, field)
DeltaFlushCallback = Callable[[dict[DeltaKey, str]], None]


@dataclass(slots=True)
class ProjectWorkspace:
    """Single- or multi-folder project workspace shown in the desktop sidebar."""

    id: str
    name: str
    folders: list[str] = field(default_factory=list)

    @property
    def primary_folder(self) -> str:
        """Primary root folder for this workspace (``folders[0]``)."""
        return self.folders[0] if self.folders else ""


@dataclass(slots=True)
class PendingApprovalState:
    """In-flight server approval request awaiting a user decision in the UI."""

    event: ApprovalRequestedEvent
    future: asyncio.Future[ApprovalDecision]


@dataclass(slots=True)
class TurnCompletionStats:
    """Persisted completion timing & generation-speed stats for a finished turn."""

    turn_id: str
    duration_seconds: float | None = None
    tokens_per_second: float | None = None
    output_tokens: int = 0
    interrupted: bool = False


@dataclass(slots=True)
class ThreadUiModel:
    """In-memory UI state projection for a single Codex thread."""

    thread: Thread
    run_state: ThreadRunState = "idle"
    items: dict[str, ThreadItem] = field(default_factory=dict)
    item_order: list[str] = field(default_factory=list)
    item_turn_ids: dict[str, str] = field(default_factory=dict)
    turn_task_ids: dict[str, str] = field(default_factory=dict)
    continuation_turn_ids: set[str] = field(default_factory=set)
    failed_turn_ids: set[str] = field(default_factory=set)
    completed_turn_metrics: dict[str, TurnCompletionStats] = field(default_factory=dict)
    changed_files: dict[str, FileChangeEntry] = field(default_factory=dict)
    pending_approvals: dict[str, PendingApprovalState] = field(default_factory=dict)
    usage: TokenUsage = field(default_factory=TokenUsage)
    context_tokens: int = 0
    context_window: int = 128_000
    activity_text: str = ""
    active_turn_id: str | None = None
    turn_started_at: float | None = None
    last_activity_at: float | None = None
    last_error: str | None = None
    workflow_state: WorkflowState | None = None

    @property
    def active_context_tokens(self) -> int:
        """Current context window occupancy (latest request size, not cumulative billing sum)."""
        if self.context_tokens > 0:
            return self.context_tokens
        if self.usage.context_tokens > 0:
            return self.usage.context_tokens
        return self.usage.input_tokens

    @property
    def context_percent(self) -> float:
        """Estimated context window utilization in the range ``[0.0, 100.0]``."""
        return min(100.0, (self.active_context_tokens / max(1, self.context_window)) * 100.0)

    def ordered_items(self) -> list[ThreadItem]:
        """Return timeline items in chronological first-seen order."""
        return [self.items[iid] for iid in self.item_order if iid in self.items]

    def upsert_item(self, item: ThreadItem, *, turn_id: str | None = None) -> None:
        """Insert or update a timeline item while preserving first-seen ordering."""
        if item.id not in self.items:
            self.item_order.append(item.id)
        self.items[item.id] = item
        if turn_id is not None:
            self.item_turn_ids[item.id] = turn_id
        if isinstance(item, FileChangeItem):
            for entry in item.changes:
                self.changed_files[entry.path] = entry

    def apply_delta(self, item_id: str, field_name: str, delta: str) -> bool:
        """Append a coalesced streaming text delta onto an existing item."""
        item = self.items.get(item_id)
        if item is None:
            return False

        if isinstance(item, AgentMessageItem) and field_name == "text":
            item.text += delta
            return True
        if isinstance(item, ReasoningItem) and field_name == "summary":
            item.summary += delta
            return True
        if isinstance(item, PlanItem) and field_name == "markdown":
            item.markdown += delta
            return True
        if isinstance(item, CommandExecutionItem):
            if field_name == "stdout":
                item.stdout += delta
                return True
            if field_name == "stderr":
                item.stderr += delta
                return True
        if isinstance(item, ContextCompactionItem) and field_name == "summary":
            item.summary += delta
            return True
        if isinstance(item, FileChangeItem) and field_name == "diff" and item.changes:
            last_entry = item.changes[-1]
            last_entry.diff += delta
            self.changed_files[last_entry.path] = last_entry
            return True
        return False

    def update_item_execution_status(
        self,
        item_id: str,
        execution_status: ToolExecutionStatus,
    ) -> bool:
        """Update durable tool execution status on a tracked tool item."""
        item = self.items.get(item_id)
        if isinstance(
            item,
            CommandExecutionItem
            | FileChangeItem
            | McpToolCallItem
            | CollabToolCallItem
            | WebSearchItem,
        ):
            item.execution_status = execution_status
            return True
        return False


class RenderThrottler:
    """Coalescing render buffer that batches rapid streaming deltas at 30-60 FPS.

    Consecutive ``(thread_id, item_id, field, delta)`` chunks arriving within a single
    ``interval_ms`` window are concatenated per key and emitted together to ``on_flush``.
    Works seamlessly both with an active ``asyncio`` event loop (via ``schedule_flush``)
    and with external Qt ``QTimer`` ticks (via ``flush_now``).
    """

    def __init__(
        self,
        on_flush: DeltaFlushCallback | None = None,
        interval_ms: int = 33,
    ) -> None:
        if interval_ms < 1:
            raise ValueError("interval_ms must be >= 1")
        self._on_flush: DeltaFlushCallback | None = on_flush
        self._interval_ms: int = interval_ms
        self._buffer: dict[DeltaKey, list[str]] = {}
        self._timer_handle: asyncio.TimerHandle | None = None
        self.deltas_received: int = 0
        self.flushes_emitted: int = 0

    @property
    def interval_ms(self) -> int:
        return self._interval_ms

    @property
    def on_flush(self) -> DeltaFlushCallback | None:
        return self._on_flush

    def set_on_flush(self, callback: DeltaFlushCallback | None) -> None:
        """Attach or replace the batch flush callback."""
        self._on_flush = callback

    @property
    def has_pending(self) -> bool:
        """Return ``True`` when at least one buffered delta awaits flushing."""
        return bool(self._buffer)

    @property
    def pending_key_count(self) -> int:
        """Number of distinct ``(thread_id, item_id, field)`` keys currently buffered."""
        return len(self._buffer)

    def has_pending_for(self, thread_id: str, item_id: str) -> bool:
        """Return ``True`` if any field of ``(thread_id, item_id)`` has buffered deltas."""
        return any(tid == thread_id and iid == item_id for tid, iid, _ in self._buffer)

    def push(self, thread_id: str, item_id: str, field: str, delta: str) -> None:
        """Buffer a single delta chunk and schedule a throttled batch flush."""
        self.deltas_received += 1
        key: DeltaKey = (thread_id, item_id, field)
        chunks = self._buffer.get(key)
        if chunks is None:
            self._buffer[key] = [delta]
        else:
            chunks.append(delta)
        self.schedule_flush()

    def schedule_flush(self) -> None:
        """Schedule an asyncio timer flush if an event loop is running and none is active."""
        if self._timer_handle is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # No active asyncio loop (e.g., synchronous tests or QTimer-driven flushing).
            return
        self._timer_handle = loop.call_later(
            self._interval_ms / 1000.0,
            self._on_timer_fired,
        )

    def _on_timer_fired(self) -> None:
        self._timer_handle = None
        self.flush_now()

    def _cancel_timer(self) -> None:
        handle = self._timer_handle
        self._timer_handle = None
        if handle is not None:
            handle.cancel()

    def flush_now(self) -> dict[DeltaKey, str]:
        """Immediately coalesce and emit all buffered deltas via ``on_flush``."""
        self._cancel_timer()
        if not self._buffer:
            return {}
        raw = self._buffer
        self._buffer = {}
        batch: dict[DeltaKey, str] = {key: "".join(parts) for key, parts in raw.items()}
        self.flushes_emitted += 1
        callback = self._on_flush
        if callback is not None:
            callback(batch)
        return batch

    def cancel(self) -> None:
        """Cancel any scheduled timer and discard buffered deltas without emitting."""
        self._cancel_timer()
        self._buffer.clear()
