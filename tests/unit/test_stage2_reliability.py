"""Stage 2 Block A unit tests: recovery, FTS5 index, fork/revert, compaction, steer, schema."""

from __future__ import annotations

import asyncio
import itertools
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import (
    CodexEngine,
    ContextCompactor,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    SqliteThreadIndex,
    ToolRegistry,
    ToolResult,
    estimate_messages_tokens,
    estimate_tokens,
)
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    CommandExecutionItem,
    ContextCompactionItem,
    FunctionCallOutputItem,
    ItemCompletedEvent,
    ItemStartedEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    ProtocolEvent,
    ServerRequestResolvedEvent,
    TextInput,
    Thread,
    ThreadStartedEvent,
    TokenUsage,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    UserMessageItem,
)


def _assert_strictly_monotonic(events: list[ProtocolEvent]) -> None:
    assert events
    seqs = [ev.seq for ev in events]
    assert seqs[0] >= 1
    assert all(b > a for a, b in itertools.pairwise(seqs)), f"Non-monotonic seqs: {seqs}"


class _CapturingProvider:
    """Fake provider that records message payloads passed to each ``stream`` call."""

    name: str = "capturing"

    def __init__(self, responses: list[list[ModelChunk]]) -> None:
        self._responses = [list(r) for r in responses]
        self.calls: list[list[dict[str, Any]]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort
        self.calls.append([dict(m) for m in messages])
        if self._responses:
            chunks = self._responses.pop(0)
            for chunk in chunks:
                yield chunk
            return
        yield ModelChunk(text_delta="ok", finish_reason="stop")


class _TrackingSideEffectTool:
    """Deterministic tool that tracks executions and can pause mid-flight."""

    name = "side_effect_tool"
    description = "Records execution count and optionally waits on an asyncio.Event."

    def __init__(
        self,
        *,
        started_event: asyncio.Event | None = None,
        release_event: asyncio.Event | None = None,
    ) -> None:
        self.execution_count = 0
        self.was_cancelled = False
        self._started_event = started_event
        self._release_event = release_event

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {"label": {"type": "string"}},
            "required": [],
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        self.execution_count += 1
        if self._started_event is not None:
            self._started_event.set()
        if self._release_event is not None:
            try:
                await self._release_event.wait()
            except asyncio.CancelledError:
                self.was_cancelled = True
                raise
        label = str(arguments.get("label", "done"))
        return ToolResult(output=f"tool-completed:{label}")


async def test_crash_recovery_marks_running_tool_unknown_and_never_reexecutes(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="capturing", provider="capturing", title="Crash Test")

    # Simulate a crash mid-tool-execution: RUNNING status persisted, NO completion event.
    crashed_call_id = "call_crashed_99"
    crashed_item = CommandExecutionItem(
        tool_call_id=crashed_call_id,
        command="echo dangerous-side-effect",
        cwd=str(tmp_path),
        status=ItemStatus.IN_PROGRESS,
        execution_status=ToolExecutionStatus.RUNNING,
    )
    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)
    await store.append_event(
        thread.id,
        TurnStartedEvent(seq=2, thread_id=thread.id, turn_id="turn_crash_1"),
        fsync=True,
    )
    await store.append_event(
        thread.id,
        ItemCompletedEvent(
            seq=3,
            thread_id=thread.id,
            turn_id="turn_crash_1",
            item=UserMessageItem(
                content=[TextInput(text="Run the side-effect command")],
                status=ItemStatus.COMPLETED,
            ),
        ),
    )
    await store.append_event(
        thread.id,
        ItemStartedEvent(
            seq=4,
            thread_id=thread.id,
            turn_id="turn_crash_1",
            item=crashed_item,
        ),
    )
    await store.append_event(
        thread.id,
        ItemStatusChangedEvent(
            seq=5,
            thread_id=thread.id,
            turn_id="turn_crash_1",
            item_id=crashed_item.id,
            tool_call_id=crashed_call_id,
            execution_status=ToolExecutionStatus.RUNNING,
        ),
        fsync=True,
    )

    # Fresh engine after simulated process crash.
    tracking_tool = _TrackingSideEffectTool()
    tools = ToolRegistry()
    tools.register(tracking_tool)
    provider = _CapturingProvider(
        responses=[
            [
                ModelChunk(
                    text_delta="Acknowledged unknown prior tool outcome; not re-executing.",
                    usage=TokenUsage(input_tokens=12, output_tokens=9),
                    finish_reason="stop",
                )
            ]
        ]
    )
    engine = CodexEngine(provider=provider, store=JsonlRolloutStore(sessions_dir), tools=tools)

    resumed_events: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        resumed_events.append(ev)

    resumed_thread, unknown_ids, loaded_events = await engine.resume_thread(
        thread.id,
        include_events=True,
        on_event=_collect,
    )

    assert resumed_thread.id == thread.id
    assert unknown_ids == [crashed_call_id]
    assert len(resumed_events) == 1
    assert isinstance(resumed_events[0], ItemStatusChangedEvent)
    assert resumed_events[0].tool_call_id == crashed_call_id
    assert resumed_events[0].execution_status == ToolExecutionStatus.UNKNOWN
    assert resumed_events[0].seq == 6

    # Verify ItemStatusChangedEvent(UNKNOWN) was durably persisted to the JSONL file.
    fresh_store = JsonlRolloutStore(sessions_dir)
    persisted = await fresh_store.read_events(thread.id, after_seq=0)
    _assert_strictly_monotonic(persisted)
    assert len(loaded_events) == len(persisted)
    unknown_status_events = [
        ev
        for ev in persisted
        if isinstance(ev, ItemStatusChangedEvent)
        and ev.tool_call_id == crashed_call_id
        and ev.execution_status == ToolExecutionStatus.UNKNOWN
    ]
    assert len(unknown_status_events) == 1

    # Resuming a second time must be idempotent (no duplicate UNKNOWN event persisted).
    _, unknown_ids_again, _ = await engine.resume_thread(thread.id)
    assert unknown_ids_again == [crashed_call_id]
    persisted_after_second = await fresh_store.read_events(thread.id, after_seq=0)
    assert len(persisted_after_second) == len(persisted)

    # Continuing the thread must inject the UNKNOWN notice into messages and NEVER re-execute.
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Continue safely")],
    )
    assert turn.status == TurnStatus.COMPLETED
    assert tracking_tool.execution_count == 0
    assert len(provider.calls) == 1
    sent_messages = provider.calls[0]
    tool_notices = [
        m
        for m in sent_messages
        if m.get("role") == "tool" and m.get("tool_call_id") == crashed_call_id
    ]
    assert len(tool_notices) == 1
    assert "UNKNOWN" in str(tool_notices[0]["content"])


async def test_sqlite_fts5_index_search_delete_and_rebuild_from_rollouts(tmp_path: Path) -> None:
    sessions_dir = tmp_path / "sessions"
    db_path = tmp_path / "state.sqlite"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    index = SqliteThreadIndex(db_path=db_path)
    await index.init()

    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=store,
        tools=ToolRegistry.default(),
        index=index,
    )

    t1 = await engine.start_thread(
        cwd=str(tmp_path),
        provider="fake",
        title="Quantum Compiler Pass",
    )
    await engine.run_turn(
        thread_id=t1.id,
        inputs=[TextInput(text="Implement photonic optimizer for ZETA-9901")],
    )

    t2 = await engine.start_thread(
        cwd=str(tmp_path),
        provider="fake",
        title="Database Migration Checklist",
    )
    await engine.run_turn(
        thread_id=t2.id,
        inputs=[TextInput(text="Verify postgresql schema backup procedure")],
    )

    # Search using FTS5 query before deleting state.sqlite.
    zeta_hits = await engine.list_threads(query="ZETA-9901")
    assert [t.id for t in zeta_hits] == [t1.id]

    pg_hits = await engine.list_threads(query="postgresql")
    assert [t.id for t in pg_hits] == [t2.id]

    # Archive filtering works via index.
    await engine.archive_thread(t2.id, archived=True)
    active_only = await engine.list_threads(include_archived=False)
    assert [t.id for t in active_only] == [t1.id]
    all_threads = await engine.list_threads(include_archived=True)
    assert {t.id for t in all_threads} == {t1.id, t2.id}

    # Delete state.sqlite completely from disk and rebuild 100% from JSONL rollouts!
    assert db_path.exists()
    db_path.unlink()
    assert not db_path.exists()

    rebuilt_count = await index.rebuild_from_rollouts(store)
    assert rebuilt_count == 2
    assert db_path.exists()

    restored_all = await index.list_threads(include_archived=True)
    assert {t.id for t in restored_all} == {t1.id, t2.id}

    restored_zeta = await index.list_threads(query="ZETA-9901")
    assert [t.id for t in restored_zeta] == [t1.id]

    restored_pg_active = await index.list_threads(query="postgresql")
    assert restored_pg_active == []

    restored_pg_all = await index.list_threads(query="postgresql", include_archived=True)
    assert [t.id for t in restored_pg_all] == [t2.id]
    assert restored_pg_all[0].archived is True

    # Deleting a thread removes both rollout file and index row.
    deleted = await engine.delete_thread(t1.id)
    assert deleted is True
    assert not store.rollout_path(t1.id).exists()
    assert await index.get_thread(t1.id) is None


async def test_fork_thread_strict_copy_matrix(tmp_path: Path) -> None:
    sessions_dir = tmp_path / "sessions"
    db_path = tmp_path / "state.sqlite"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    index = SqliteThreadIndex(db_path=db_path)
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=store,
        tools=ToolRegistry.default(),
        index=index,
    )

    source = await engine.start_thread(
        cwd=str(tmp_path),
        provider="fake",
        title="Original Thread",
    )

    # Persist a mix of completed history, approval events, and a crashed UNKNOWN tool call.
    seq = 2
    user_item = UserMessageItem(
        content=[TextInput(text="Inspect workspace")],
        status=ItemStatus.COMPLETED,
    )
    await store.append_event(
        source.id,
        ItemCompletedEvent(seq=seq, thread_id=source.id, turn_id="t1", item=user_item),
    )
    seq += 1

    completed_tool = FunctionCallOutputItem(
        tool_call_id="call_ok_1",
        tool_name="read_file",
        output="clean file content",
        status=ItemStatus.COMPLETED,
    )
    await store.append_event(
        source.id,
        ItemCompletedEvent(seq=seq, thread_id=source.id, turn_id="t1", item=completed_tool),
    )
    seq += 1

    agent_item = AgentMessageItem(
        text="Workspace looks healthy.",
        status=ItemStatus.COMPLETED,
    )
    await store.append_event(
        source.id,
        ItemCompletedEvent(seq=seq, thread_id=source.id, turn_id="t1", item=agent_item),
    )
    seq += 1

    # Approval events must be excluded from fork.
    await store.append_event(
        source.id,
        ApprovalRequestedEvent(
            seq=seq,
            request_id="s_1",
            thread_id=source.id,
            turn_id="t2",
            item_id="item_pending",
            tool_call_id="call_crashed_2",
            kind="commandExecution",
            summary="Run dangerous command",
        ),
    )
    seq += 1
    await store.append_event(
        source.id,
        ServerRequestResolvedEvent(
            seq=seq,
            request_id="s_1",
            thread_id=source.id,
            decision=ApprovalDecision.ACCEPT_FOR_SESSION,
        ),
    )
    seq += 1

    # Crashed / UNKNOWN tool call must be excluded from fork.
    unknown_tool = CommandExecutionItem(
        tool_call_id="call_crashed_2",
        command="rm -rf /tmp/something",
        cwd=str(tmp_path),
        status=ItemStatus.UNKNOWN,
        execution_status=ToolExecutionStatus.UNKNOWN,
    )
    await store.append_event(
        source.id,
        ItemStatusChangedEvent(
            seq=seq,
            thread_id=source.id,
            turn_id="t2",
            item_id=unknown_tool.id,
            tool_call_id="call_crashed_2",
            execution_status=ToolExecutionStatus.UNKNOWN,
        ),
    )
    seq += 1
    await store.append_event(
        source.id,
        ItemCompletedEvent(seq=seq, thread_id=source.id, turn_id="t2", item=unknown_tool),
    )

    forked = await engine.fork_thread(source.id, title="Forked Exploration")
    assert forked.id != source.id
    assert forked.parent_thread_id == source.id
    assert forked.title == "Forked Exploration"

    forked_events = await store.read_events(forked.id, after_seq=0)
    _assert_strictly_monotonic(forked_events)
    assert isinstance(forked_events[0], ThreadStartedEvent)
    assert forked_events[0].seq == 1
    assert forked_events[0].thread.parent_thread_id == source.id

    event_types = [ev.type for ev in forked_events]
    assert "approval.requested" not in event_types
    assert "serverRequest.resolved" not in event_types
    assert "item.statusChanged" not in event_types

    completed_items = [
        ev.item for ev in forked_events if isinstance(ev, ItemCompletedEvent)
    ]
    assert any(isinstance(i, UserMessageItem) for i in completed_items)
    assert any(isinstance(i, AgentMessageItem) for i in completed_items)
    assert any(
        isinstance(i, FunctionCallOutputItem) and i.tool_call_id == "call_ok_1"
        for i in completed_items
    )
    assert not any(
        isinstance(i, CommandExecutionItem) and i.tool_call_id == "call_crashed_2"
        for i in completed_items
    )

    # Forked thread is also indexed in SQLite.
    indexed_fork = await index.get_thread(forked.id)
    assert indexed_fork is not None
    assert indexed_fork.parent_thread_id == source.id


async def test_revert_thread_truncates_history_only_and_preserves_workspace_files(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    artifact_file = workspace / "kept_file.txt"
    artifact_file.write_text("workspace-content-must-survive", encoding="utf-8")

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    index = SqliteThreadIndex(db_path=tmp_path / "state.sqlite")
    provider = _CapturingProvider(
        responses=[
            [ModelChunk(text_delta="First turn answer", finish_reason="stop")],
            [ModelChunk(text_delta="Second turn answer", finish_reason="stop")],
            [ModelChunk(text_delta="Third turn after revert", finish_reason="stop")],
        ]
    )
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
        index=index,
    )

    thread = await engine.start_thread(
        cwd=str(workspace),
        provider="capturing",
        title="Revert Test",
    )
    await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Turn one message")])
    events_after_turn1 = await store.read_events(thread.id, after_seq=0)
    seq_after_turn1 = events_after_turn1[-1].seq

    await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Turn two message")])
    events_after_turn2 = await store.read_events(thread.id, after_seq=0)
    assert events_after_turn2[-1].seq > seq_after_turn1

    reverted = await engine.revert_thread(thread.id, to_seq=seq_after_turn1)
    assert reverted.last_seq == seq_after_turn1

    # Workspace file is completely untouched!
    assert artifact_file.read_text(encoding="utf-8") == "workspace-content-must-survive"

    # Rollout truncated atomically to seq <= seq_after_turn1.
    reverted_events = await store.read_events(thread.id, after_seq=0)
    _assert_strictly_monotonic(reverted_events)
    assert reverted_events[-1].seq == seq_after_turn1
    assert not any(
        isinstance(ev, ItemCompletedEvent)
        and isinstance(ev.item, UserMessageItem)
        and any(
            isinstance(part, TextInput) and "Turn two" in part.text for part in ev.item.content
        )
        for ev in reverted_events
    )

    # Next turn rebuilds clean message history without Turn two.
    await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Turn three message")])
    third_call_messages = provider.calls[-1]
    combined = " ".join(str(m.get("content", "")) for m in third_call_messages)
    assert "Turn one message" in combined
    assert "Turn two message" not in combined
    assert "Turn three message" in combined


async def test_compact_thread_reduces_tokens_and_emits_compaction_item(tmp_path: Path) -> None:
    assert estimate_tokens("abcd" * 25) == 25
    assert estimate_tokens("a") == 1

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=store,
        tools=ToolRegistry.default(),
    )

    thread = await engine.start_thread(cwd=str(tmp_path), provider="fake", title="Compact Test")
    # Build enough verbose history so older messages exceed the compact summary.
    for idx in range(5):
        long_prompt = f"Turn {idx}: " + ("detailed context explanation " * 40)
        await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text=long_prompt)])

    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    compaction_item = await engine.compact_thread(thread.id, on_event=_collect)
    assert isinstance(compaction_item, ContextCompactionItem)
    assert compaction_item.status == ItemStatus.COMPLETED
    assert compaction_item.tokens_before > compaction_item.tokens_after
    assert compaction_item.summary

    started = [
        ev
        for ev in emitted
        if isinstance(ev, ItemStartedEvent) and isinstance(ev.item, ContextCompactionItem)
    ]
    completed = [
        ev
        for ev in emitted
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, ContextCompactionItem)
    ]
    assert len(started) == 1
    assert len(completed) == 1

    # Verify auto-compaction trigger in ContextCompactor.should_compact
    compactor = ContextCompactor()
    tiny_cfg = CodexConfig(model_context_window=100, compact_threshold_ratio=0.5)
    big_messages = [{"role": "system", "content": "sys"}] + [
        {"role": "user", "content": "x" * 200} for _ in range(6)
    ]
    assert compactor.should_compact(big_messages, tiny_cfg) is True
    compacted_msgs, item = await compactor.compact(big_messages, keep_recent=2)
    assert compacted_msgs[0]["role"] == "system"
    assert len(compacted_msgs) == 4  # system + summary + 2 recent
    assert estimate_messages_tokens(compacted_msgs) == item.tokens_after
    assert item.tokens_after < item.tokens_before


async def test_steer_turn_applied_at_iteration_boundary_without_interrupting_tool(
    tmp_path: Path,
) -> None:
    tool_started = asyncio.Event()
    tool_release = asyncio.Event()
    slow_tool = _TrackingSideEffectTool(
        started_event=tool_started,
        release_event=tool_release,
    )
    tools = ToolRegistry()
    tools.register(slow_tool)

    provider = _CapturingProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_slow_1",
                            "name": "side_effect_tool",
                            "arguments": {"label": "alpha"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [
                ModelChunk(
                    text_delta="Finished with steering applied.",
                    finish_reason="stop",
                )
            ],
        ]
    )

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=tools,
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    thread = await engine.start_thread(cwd=str(tmp_path), provider="capturing", title="Steer Test")

    # Steering a non-existent turn returns False.
    assert await engine.steer_turn(thread.id, "turn_nonexistent", [TextInput(text="nope")]) is False

    turn, task = await engine.start_turn_task(
        thread_id=thread.id,
        inputs=[TextInput(text="Start tool work")],
    )

    # Wait until the tool is actively mid-execution.
    await asyncio.wait_for(tool_started.wait(), timeout=2.0)

    # Queue steering while tool is in-flight.
    accepted = await engine.steer_turn(
        thread.id,
        turn.id,
        [TextInput(text="Also mention BETA steering note")],
    )
    assert accepted is True
    # Wrong expected_turn_id must be rejected.
    assert await engine.steer_turn(thread.id, "turn_wrong", [TextInput(text="bad")]) is False

    # Tool must NOT have been interrupted or cancelled while in-flight.
    await asyncio.sleep(0.02)
    assert slow_tool.was_cancelled is False
    assert len(provider.calls) == 1

    # Allow the in-flight tool to finish; steering must apply right before iteration 2 LLM call.
    tool_release.set()
    finished = await task

    assert finished.status == TurnStatus.COMPLETED
    assert slow_tool.execution_count == 1
    assert slow_tool.was_cancelled is False
    assert len(provider.calls) == 2

    # Second LLM call received BOTH the completed tool output AND the steering user message.
    second_call_messages = provider.calls[1]
    assert second_call_messages[-2]["role"] == "tool"
    assert "tool-completed:alpha" in str(second_call_messages[-2]["content"])
    assert second_call_messages[-1]["role"] == "user"
    assert "BETA steering note" in str(second_call_messages[-1]["content"])

    # Verify ordering in persisted rollout: tool completion precedes steering UserMessageItem!
    events = await store.read_events(thread.id, after_seq=0)
    _assert_strictly_monotonic(events)
    tool_done_seq = next(
        ev.seq
        for ev in events
        if isinstance(ev, ItemCompletedEvent)
        and isinstance(ev.item, FunctionCallOutputItem)
        and ev.item.tool_call_id == "call_slow_1"
    )
    steer_user_seq = next(
        ev.seq
        for ev in events
        if isinstance(ev, ItemCompletedEvent)
        and isinstance(ev.item, UserMessageItem)
        and any(
            isinstance(p, TextInput) and "BETA steering note" in p.text for p in ev.item.content
        )
    )
    assert tool_done_seq < steer_user_seq


async def test_output_schema_validates_final_json_response(tmp_path: Path) -> None:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {"status": {"type": "string"}},
        "required": ["status"],
    }
    provider = _CapturingProvider(
        responses=[
            [ModelChunk(text_delta='{"status": "ok"}', finish_reason="stop")],
            [ModelChunk(text_delta="not valid json at all", finish_reason="stop")],
        ]
    )
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(provider=provider, store=store, tools=ToolRegistry.default())
    thread = await engine.start_thread(cwd=str(tmp_path), provider="capturing")

    ok_turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Return structured status")],
        output_schema=schema,
    )
    assert ok_turn.status == TurnStatus.COMPLETED
    # Schema formatting instruction was injected into the provider request.
    assert any("JSON Schema" in str(m.get("content", "")) for m in provider.calls[0])

    bad_turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Return broken output")],
        output_schema=schema,
    )
    assert bad_turn.status == TurnStatus.FAILED
    assert bad_turn.error is not None
    assert "valid JSON" in bad_turn.error

    events = await store.read_events(thread.id, after_seq=0)
    assert any(isinstance(ev, TurnCompletedEvent) and ev.turn_id == ok_turn.id for ev in events)
    assert any(isinstance(ev, TurnFailedEvent) and ev.turn_id == bad_turn.id for ev in events)
