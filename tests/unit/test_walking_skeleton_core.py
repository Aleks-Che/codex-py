"""Unit tests for Stage 0.5 Walking Skeleton codex-core components."""

from __future__ import annotations

import asyncio
import itertools
import os
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ReadFileTool,
    ToolRegistry,
)
from codex_protocol import (
    FunctionCallOutputItem,
    ItemCompletedEvent,
    ItemStatusChangedEvent,
    ProtocolEvent,
    TextInput,
    Thread,
    ThreadStartedEvent,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnStartedEvent,
    TurnStatus,
)

_EVENT_ADAPTER: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)


def _assert_strictly_monotonic_seq(events: list[ProtocolEvent]) -> None:
    assert events, "Expected at least one event"
    seqs = [ev.seq for ev in events]
    assert seqs[0] >= 1
    assert all(b > a for a, b in itertools.pairwise(seqs)), (
        f"Expected strictly increasing seq values, got {seqs}"
    )


async def test_jsonl_rollout_store_append_fsync_and_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions_dir = tmp_path / "sessions"
    fsync_calls: list[int] = []
    real_fsync = os.fsync

    def tracked_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", tracked_fsync)

    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread1 = Thread(cwd=str(tmp_path), model="fake", provider="fake", title="First Thread")
    thread2 = Thread(cwd=str(tmp_path), model="fake", provider="fake", title="Second Thread")

    await store.append_event(
        thread1.id,
        ThreadStartedEvent(seq=1, thread=thread1),
        fsync=True,
    )
    await store.append_event(
        thread1.id,
        TurnStartedEvent(seq=2, thread_id=thread1.id, turn_id="turn_1"),
        fsync=True,
    )
    await store.append_event(
        thread1.id,
        TurnCompletedEvent(
            seq=3,
            thread_id=thread1.id,
            turn_id="turn_1",
            status=TurnStatus.COMPLETED,
            final_response="hello",
        ),
        fsync=True,
    )
    await store.append_event(
        thread2.id,
        ThreadStartedEvent(seq=1, thread=thread2),
        fsync=False,
    )

    assert len(fsync_calls) == 3

    all_events = await store.read_events(thread1.id, after_seq=0)
    _assert_strictly_monotonic_seq(all_events)
    assert [ev.seq for ev in all_events] == [1, 2, 3]
    assert [ev.type for ev in all_events] == [
        "thread.started",
        "turn.started",
        "turn.completed",
    ]

    after_one = await store.read_events(thread1.id, after_seq=1)
    assert [ev.seq for ev in after_one] == [2, 3]
    assert await store.read_events(thread1.id, after_seq=3) == []

    # Verify disk durability by creating a fresh store instance pointed at the same directory.
    reloaded = JsonlRolloutStore(sessions_dir=sessions_dir)
    loaded_t1 = await reloaded.get_thread(thread1.id)
    assert loaded_t1 is not None
    assert loaded_t1.id == thread1.id
    assert loaded_t1.last_seq == 3

    listed = await reloaded.list_threads()
    listed_ids = {t.id for t in listed}
    assert {thread1.id, thread2.id}.issubset(listed_ids)

    # Verify raw JSONL file lines parse cleanly as ProtocolEvent.
    rollout_file = sessions_dir / f"{thread1.id}.jsonl"
    assert rollout_file.is_file()
    raw_lines = [line for line in rollout_file.read_text(encoding="utf-8").splitlines() if line]
    assert len(raw_lines) == 3
    parsed = [_EVENT_ADAPTER.validate_json(line) for line in raw_lines]
    assert [ev.seq for ev in parsed] == [1, 2, 3]


async def test_jsonl_rollout_store_concurrent_atomic_appends(tmp_path: Path) -> None:
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="fake", provider="fake", title="Concurrent")

    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)

    async def _append(seq_num: int) -> None:
        await store.append_event(
            thread.id,
            TurnStartedEvent(seq=seq_num, thread_id=thread.id, turn_id=f"turn_{seq_num}"),
        )

    await asyncio.gather(*(_append(i) for i in range(2, 12)))

    rollout_file = sessions_dir / f"{thread.id}.jsonl"
    raw_lines = [line for line in rollout_file.read_text(encoding="utf-8").splitlines() if line]
    assert len(raw_lines) == 11
    parsed = [_EVENT_ADAPTER.validate_json(line) for line in raw_lines]
    assert sorted(ev.seq for ev in parsed) == list(range(1, 12))


async def test_read_file_tool_reads_workspace_and_blocks_sensitive_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    (workspace / "hello.txt").write_text("Hello workspace!\nSecond line.\n", encoding="utf-8")
    (workspace / "nested").mkdir()
    (workspace / "nested" / "data.txt").write_text("Nested data value", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("TOP_SECRET_OUTSIDE_WS", encoding="utf-8")
    (workspace / ".env").write_text("OPENAI_API_KEY=sk-secret-123", encoding="utf-8")
    (workspace / ".env.local").write_text("TOKEN=local-secret", encoding="utf-8")
    (workspace / ".git").mkdir()
    (workspace / ".git" / "config").write_text("[core]\n\tbare = false\n", encoding="utf-8")

    tool = ReadFileTool()
    assert tool.name == "read_file"
    assert "path" in tool.json_schema()["properties"]

    ok_res = await tool.execute({"path": "hello.txt"}, cwd=workspace)
    assert not ok_res.is_error
    assert "Hello workspace!" in ok_res.output
    assert ok_res.metadata.get("truncated") is False

    nested_res = await tool.execute({"path": "nested/data.txt"}, cwd=workspace)
    assert not nested_res.is_error
    assert "Nested data value" in nested_res.output

    traversal_res = await tool.execute({"path": "../secret.txt"}, cwd=workspace)
    assert traversal_res.is_error
    assert "TOP_SECRET_OUTSIDE_WS" not in traversal_res.output

    env_res = await tool.execute({"path": ".env"}, cwd=workspace)
    assert env_res.is_error
    assert "sk-secret-123" not in env_res.output

    env_local_res = await tool.execute({"path": ".env.local"}, cwd=workspace)
    assert env_local_res.is_error
    assert "local-secret" not in env_local_res.output

    git_res = await tool.execute({"path": ".git/config"}, cwd=workspace)
    assert git_res.is_error
    assert "bare = false" not in git_res.output


async def test_read_file_tool_truncation(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    large_content = "A" * 100_000
    (workspace / "large.txt").write_text(large_content, encoding="utf-8")

    tool = ReadFileTool()

    # Default limit truncation (> 64 KiB)
    default_res = await tool.execute({"path": "large.txt"}, cwd=workspace)
    assert not default_res.is_error
    assert default_res.metadata.get("truncated") is True
    assert "truncated" in default_res.output.lower()
    assert len(default_res.output) < len(large_content)

    # Explicit smaller max_bytes truncation
    small_res = await tool.execute({"path": "large.txt", "max_bytes": 64}, cwd=workspace)
    assert not small_res.is_error
    assert small_res.metadata.get("truncated") is True
    assert small_res.metadata.get("bytes_read") == 64
    assert "truncated at 64 bytes" in small_res.output


async def test_engine_plain_prompt_emits_monotonic_lifecycle_events(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    tools = ToolRegistry()
    tools.register(ReadFileTool())
    provider = FakeModelProvider(chunk_delay_seconds=0.0)
    engine = CodexEngine(provider=provider, store=store, tools=tools)

    streamed: list[ProtocolEvent] = []

    async def _collect(event: ProtocolEvent) -> None:
        streamed.append(event)

    thread = await engine.start_thread(cwd=str(tmp_path), provider="fake", on_event=_collect)
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Hello walking skeleton")],
        on_event=_collect,
    )

    assert turn.status == TurnStatus.COMPLETED
    _assert_strictly_monotonic_seq(streamed)

    persisted = await engine.read_events(thread.id, after_seq=0)
    _assert_strictly_monotonic_seq(persisted)
    assert [ev.seq for ev in persisted] == [ev.seq for ev in streamed]

    event_types = [ev.type for ev in persisted]
    for expected_type in (
        "thread.started",
        "turn.started",
        "item.started",
        "item.delta",
        "item.completed",
        "turn.completed",
    ):
        assert expected_type in event_types

    last_event = persisted[-1]
    assert isinstance(last_event, TurnCompletedEvent)
    assert last_event.status == TurnStatus.COMPLETED
    assert "Hello walking skeleton" in last_event.final_response


async def test_engine_tool_prompt_executes_read_file_and_persists_jsonl(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sample_text = "Walking Skeleton Marker: BETA-4242"
    (workspace / "sample.txt").write_text(sample_text, encoding="utf-8")

    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    tools = ToolRegistry.default()
    provider = FakeModelProvider(chunk_delay_seconds=0.0)
    engine = CodexEngine(provider=provider, store=store, tools=tools)

    thread = await engine.start_thread(cwd=str(workspace), provider="fake")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Read sample.txt")],
    )

    assert turn.status == TurnStatus.COMPLETED

    events = await engine.read_events(thread.id, after_seq=0)
    _assert_strictly_monotonic_seq(events)

    status_events = [ev for ev in events if isinstance(ev, ItemStatusChangedEvent)]
    statuses = [ev.execution_status for ev in status_events]
    assert ToolExecutionStatus.RUNNING in statuses
    assert ToolExecutionStatus.COMPLETED in statuses
    assert statuses.index(ToolExecutionStatus.RUNNING) < statuses.index(
        ToolExecutionStatus.COMPLETED
    )

    fn_outputs = [
        ev.item
        for ev in events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, FunctionCallOutputItem)
    ]
    assert len(fn_outputs) == 1
    assert fn_outputs[0].tool_name == "read_file"
    assert fn_outputs[0].file_path == "sample.txt"
    assert fn_outputs[0].start_line is None
    assert fn_outputs[0].end_line is None
    assert sample_text in fn_outputs[0].output

    completed_events = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed_events) == 1
    assert sample_text in completed_events[0].final_response

    # Verify JSONL rollout file exists on disk and parses cleanly.
    rollout_file = sessions_dir / f"{thread.id}.jsonl"
    assert rollout_file.is_file()
    raw_lines = [line for line in rollout_file.read_text(encoding="utf-8").splitlines() if line]
    parsed = [_EVENT_ADAPTER.validate_json(line) for line in raw_lines]
    _assert_strictly_monotonic_seq(parsed)
    assert len(parsed) == len(events)


async def test_engine_idempotency_key_returns_same_turn_without_duplicate_execution(
    tmp_path: Path,
) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(provider=FakeModelProvider(), store=store, tools=ToolRegistry.default())

    thread = await engine.start_thread(cwd=str(tmp_path), provider="fake")
    turn_first = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Run once")],
        idempotency_key="idem-key-001",
    )
    events_after_first = await engine.read_events(thread.id, after_seq=0)

    turn_second = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Run once")],
        idempotency_key="idem-key-001",
    )
    events_after_second = await engine.read_events(thread.id, after_seq=0)

    assert turn_first.id == turn_second.id
    assert len(events_after_second) == len(events_after_first)


async def test_engine_interrupt_turn_finishes_with_interrupted_status(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    provider = FakeModelProvider(chunk_delay_seconds=0.05)
    engine = CodexEngine(provider=provider, store=store, tools=ToolRegistry.default())

    thread = await engine.start_thread(cwd=str(tmp_path), provider="fake")
    turn, task = await engine.start_turn_task(
        thread_id=thread.id,
        inputs=[TextInput(text="Stream slowly so an interrupt can cancel this turn mid-flight")],
    )

    await asyncio.sleep(0.06)
    interrupted = await engine.interrupt_turn(thread.id, turn.id)
    assert interrupted is True

    finished_turn = await task
    assert finished_turn.status == TurnStatus.INTERRUPTED

    events = await engine.read_events(thread.id, after_seq=0)
    _assert_strictly_monotonic_seq(events)
    completed = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed) == 1
    assert completed[0].status == TurnStatus.INTERRUPTED
