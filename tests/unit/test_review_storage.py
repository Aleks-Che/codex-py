"""Storage reliability & security tests (H12, R4, R9, JSONL EOF, SQLite metadata)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiosqlite
import pytest
from pydantic import ValidationError

from codex_core.rollout import (
    IdempotentTurnRecord,
    JsonlRolloutStore,
    reconstruct_idempotency_from_events,
    reconstruct_thread_from_events,
)
from codex_core.sqlite_index import SqliteThreadIndex
from codex_protocol import (
    CommandExecutionItem,
    ItemCompletedEvent,
    ItemStatus,
    McpToolCallItem,
    ReasoningEffort,
    TextInput,
    Thread,
    ThreadMetadataUpdatedEvent,
    ThreadStartedEvent,
    TokenUsage,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    UserMessageItem,
)

# ---------------------------------------------------------------------------
# H12: Secret redaction before persistence & restrictive file permissions
# ---------------------------------------------------------------------------


async def test_h12_rollout_and_sqlite_fts_redact_secrets_before_persistence(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    db_path = tmp_path / "state.sqlite"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    index = SqliteThreadIndex(db_path=db_path)

    quoted_secret = "Super Secret Pass99"
    api_secret = "sk-1234567890abcdef1234567890"
    mcp_secret = "ultra-secret-mcp-token-xyz"

    thread = Thread(
        cwd=str(tmp_path),
        model="gpt-5",
        provider="openai",
        title=f'Deploy with password = "{quoted_secret}"',
    )
    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)

    user_item = UserMessageItem(
        id="item_user_h12",
        content=[
            TextInput(
                text=f'Please export password = "{quoted_secret}" and key {api_secret} safely',
            )
        ],
        status=ItemStatus.COMPLETED,
    )
    await store.append_event(
        thread.id,
        ItemCompletedEvent(
            seq=2,
            thread_id=thread.id,
            turn_id="turn_h12_1",
            item=user_item,
        ),
        fsync=True,
    )

    cmd_item = CommandExecutionItem(
        id="item_cmd_h12",
        tool_call_id="call_cmd_h12",
        command=f'curl -H "Authorization: Bearer {api_secret}" https://example.com',
        cwd=str(tmp_path),
        stdout=f'password = "{quoted_secret}"',
        stderr=f"leaked {api_secret}",
        status=ItemStatus.COMPLETED,
    )
    await store.append_event(
        thread.id,
        ItemCompletedEvent(
            seq=3,
            thread_id=thread.id,
            turn_id="turn_h12_1",
            item=cmd_item,
        ),
    )

    mcp_item = McpToolCallItem(
        id="item_mcp_h12",
        tool_call_id="call_mcp_h12",
        server="vault",
        tool="login",
        arguments={"password": mcp_secret, "note": f"uses {api_secret}"},
        result=f'ok with password = "{quoted_secret}"',
        status=ItemStatus.COMPLETED,
    )
    await store.append_event(
        thread.id,
        ItemCompletedEvent(
            seq=4,
            thread_id=thread.id,
            turn_id="turn_h12_1",
            item=mcp_item,
        ),
    )

    await store.append_event(
        thread.id,
        TurnCompletedEvent(
            seq=5,
            thread_id=thread.id,
            turn_id="turn_h12_1",
            status=TurnStatus.COMPLETED,
            final_response=f'Configured password = "{quoted_secret}" and {api_secret}',
        ),
        fsync=True,
    )

    # Verify raw JSONL on disk has zero plaintext secrets.
    raw_jsonl = store.rollout_path(thread.id).read_text(encoding="utf-8")
    assert quoted_secret not in raw_jsonl
    assert api_secret not in raw_jsonl
    assert mcp_secret not in raw_jsonl
    assert "[REDACTED]" in raw_jsonl

    # Verify structural IDs and event parsing remain completely intact.
    reloaded = await JsonlRolloutStore(sessions_dir).read_events(thread.id, after_seq=0)
    assert len(reloaded) == 5
    assert [ev.seq for ev in reloaded] == [1, 2, 3, 4, 5]
    assert isinstance(reloaded[1], ItemCompletedEvent)
    assert reloaded[1].thread_id == thread.id
    assert reloaded[1].turn_id == "turn_h12_1"
    assert reloaded[1].item.id == "item_user_h12"
    assert isinstance(reloaded[2], ItemCompletedEvent)
    assert isinstance(reloaded[2].item, CommandExecutionItem)
    assert reloaded[2].item.tool_call_id == "call_cmd_h12"
    assert isinstance(reloaded[3], ItemCompletedEvent)
    assert isinstance(reloaded[3].item, McpToolCallItem)
    assert reloaded[3].item.arguments["password"] == "[REDACTED]"

    # Verify replace_events also redacts secrets before writing to disk.
    await store.replace_events(
        thread.id,
        [
            ThreadStartedEvent(seq=1, thread=thread),
            TurnCompletedEvent(
                seq=2,
                thread_id=thread.id,
                turn_id="turn_h12_replace",
                final_response=f'password = "{quoted_secret}" and {api_secret}',
            ),
        ],
    )
    replaced_raw = store.rollout_path(thread.id).read_text(encoding="utf-8")
    assert quoted_secret not in replaced_raw
    assert api_secret not in replaced_raw
    assert "[REDACTED]" in replaced_raw

    # Verify SQLite direct upsert and FTS5 index redact secrets too.
    await index.upsert_thread(
        thread,
        body_text=f'NormalKeyword password = "{quoted_secret}" token {api_secret}',
    )
    assert await index.list_threads(query="Super Secret Pass99") == []
    assert await index.list_threads(query="1234567890abcdef") == []
    found = await index.list_threads(query="NormalKeyword")
    assert [t.id for t in found] == [thread.id]
    assert quoted_secret not in found[0].title

    async with aiosqlite.connect(db_path) as db:
        cur = await db.execute("SELECT title, body_text FROM threads WHERE id = ?", (thread.id,))
        row = await cur.fetchone()
        assert row is not None
        assert quoted_secret not in str(row[0])
        assert quoted_secret not in str(row[1])
        assert api_secret not in str(row[1])
        assert "[REDACTED]" in str(row[1])


async def test_h12_rollout_applies_restrictive_posix_permissions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import codex_core.rollout as rollout_mod

    recorded: list[tuple[Path, int]] = []

    def _spy_chmod_restrictive(path: Path, mode: int) -> None:
        recorded.append((path.resolve(), mode))

    monkeypatch.setattr(rollout_mod, "_chmod_restrictive", _spy_chmod_restrictive)

    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="gpt-5", provider="openai")
    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)

    rollout_file = store.rollout_path(thread.id)
    assert (sessions_dir.resolve(), 0o700) in recorded
    assert (rollout_file.resolve(), 0o600) in recorded

    # Verify _chmod_restrictive itself invokes os.chmod on POSIX and suppresses OSError.
    os_chmod_calls: list[tuple[Path, int]] = []

    def _fake_os_chmod(path: Path | str, mode: int) -> None:
        os_chmod_calls.append((Path(path), mode))

    import os
    import sys

    monkeypatch.undo()
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "chmod", _fake_os_chmod)
    rollout_mod._chmod_restrictive(rollout_file, 0o600)
    assert os_chmod_calls == [(rollout_file, 0o600)]

    def _failing_os_chmod(path: Path | str, mode: int) -> None:
        del path, mode
        raise OSError("chmod unsupported")

    monkeypatch.setattr(os, "chmod", _failing_os_chmod)
    rollout_mod._chmod_restrictive(rollout_file, 0o600)  # Must not raise.


# ---------------------------------------------------------------------------
# R9: Durable thread metadata updates
# ---------------------------------------------------------------------------


async def test_r9_save_thread_persists_metadata_across_reload_and_sqlite_rebuild(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    db_path = tmp_path / "state.sqlite"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    index = SqliteThreadIndex(db_path=db_path)

    t0 = datetime.now(UTC) - timedelta(minutes=5)
    thread = Thread(
        cwd=str(tmp_path),
        model="gpt-4o-mini",
        provider="ollama",
        reasoning_effort=ReasoningEffort.LOW,
        worktree_path=None,
        title="Initial Title",
        archived=False,
        created_at=t0,
        updated_at=t0,
        last_seq=1,
    )
    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)

    # No-op save_thread must NOT emit a duplicate metadata event.
    await store.save_thread(thread)
    events_after_noop = await store.read_events(thread.id, after_seq=0)
    assert len(events_after_noop) == 1

    # Update archived, provider, model, reasoning_effort, worktree_path, title.
    wt_path = str(tmp_path / "worktree-feature")
    thread.archived = True
    thread.provider = "openai"
    thread.model = "gpt-5.4"
    thread.reasoning_effort = ReasoningEffort.HIGH
    thread.worktree_path = wt_path
    thread.title = "Updated Durable Title"
    thread.updated_at = datetime.now(UTC)
    await store.save_thread(thread)

    assert thread.last_seq == 2
    persisted_events = await store.read_events(thread.id, after_seq=0)
    assert len(persisted_events) == 2
    assert isinstance(persisted_events[1], ThreadMetadataUpdatedEvent)
    assert persisted_events[1].seq == 2
    assert persisted_events[1].thread.archived is True

    # Reload via brand-new JsonlRolloutStore instance (cold cache).
    fresh_store = JsonlRolloutStore(sessions_dir=sessions_dir)
    reloaded = await fresh_store.get_thread(thread.id)
    assert reloaded is not None
    assert reloaded.archived is True
    assert reloaded.provider == "openai"
    assert reloaded.model == "gpt-5.4"
    assert reloaded.reasoning_effort == ReasoningEffort.HIGH
    assert reloaded.worktree_path == wt_path
    assert reloaded.title == "Updated Durable Title"
    assert reloaded.last_seq == 2

    # list_threads respects durable archived flag on a fresh store.
    fresh_store_list = JsonlRolloutStore(sessions_dir=sessions_dir)
    assert await fresh_store_list.list_threads(include_archived=False) == []
    all_listed = await fresh_store_list.list_threads(include_archived=True)
    assert [t.id for t in all_listed] == [thread.id]
    assert all_listed[0].archived is True
    assert all_listed[0].reasoning_effort == ReasoningEffort.HIGH
    assert all_listed[0].worktree_path == wt_path

    # Rebuild SQLite index from rollouts and verify all metadata survives!
    rebuilt = await index.rebuild_from_rollouts(JsonlRolloutStore(sessions_dir=sessions_dir))
    assert rebuilt == 1
    assert await index.list_threads(include_archived=False) == []
    rebuilt_threads = await index.list_threads(include_archived=True)
    assert len(rebuilt_threads) == 1
    rebuilt_thread = rebuilt_threads[0]
    assert rebuilt_thread.id == thread.id
    assert rebuilt_thread.archived is True
    assert rebuilt_thread.provider == "openai"
    assert rebuilt_thread.model == "gpt-5.4"
    assert rebuilt_thread.reasoning_effort == ReasoningEffort.HIGH
    assert rebuilt_thread.worktree_path == wt_path
    assert rebuilt_thread.title == "Updated Durable Title"


async def test_r9_multiple_metadata_updates_apply_in_order_from_cold_store(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="m1", provider="p1", archived=False, last_seq=1)
    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)

    # First update: archive=True
    thread.archived = True
    thread.reasoning_effort = ReasoningEffort.MEDIUM
    await store.save_thread(thread)

    # Second update via cold store without calling get_thread first: unarchive & bump effort
    cold_store = JsonlRolloutStore(sessions_dir=sessions_dir)
    modified = thread.model_copy(deep=True)
    modified.archived = False
    modified.reasoning_effort = ReasoningEffort.EXTRA_HIGH
    modified.last_seq = 0  # Deliberately stale caller seq; store must compute monotonic seq.
    await cold_store.save_thread(modified)
    assert modified.last_seq == 3

    final_events = await JsonlRolloutStore(sessions_dir=sessions_dir).read_events(
        thread.id,
        after_seq=0,
    )
    assert [ev.seq for ev in final_events] == [1, 2, 3]
    reconstructed = reconstruct_thread_from_events(final_events)
    assert reconstructed is not None
    assert reconstructed.archived is False
    assert reconstructed.reasoning_effort == ReasoningEffort.EXTRA_HIGH
    assert reconstructed.last_seq == 3


# ---------------------------------------------------------------------------
# R4: Durable idempotency recovery helper
# ---------------------------------------------------------------------------


async def test_r4_reconstruct_idempotency_map_recovers_turns_across_restart(
    tmp_path: Path,
) -> None:
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="gpt-5", provider="openai")

    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)

    # 1. Completed idempotent turn
    await store.append_event(
        thread.id,
        TurnStartedEvent(
            seq=2,
            thread_id=thread.id,
            turn_id="turn_done",
            task_id="task_1",
            idempotency_key="idem-complete-1",
        ),
    )
    await store.append_event(
        thread.id,
        TurnCompletedEvent(
            seq=3,
            thread_id=thread.id,
            turn_id="turn_done",
            status=TurnStatus.COMPLETED,
            final_response="All checks passed.",
            usage=TokenUsage(input_tokens=100, output_tokens=42),
            duration_seconds=1.5,
            tokens_per_second=28.0,
        ),
    )

    # 2. Failed idempotent turn
    await store.append_event(
        thread.id,
        TurnStartedEvent(
            seq=4,
            thread_id=thread.id,
            turn_id="turn_fail",
            idempotency_key="idem-fail-2",
        ),
    )
    await store.append_event(
        thread.id,
        TurnFailedEvent(
            seq=5,
            thread_id=thread.id,
            turn_id="turn_fail",
            error="Provider timeout",
        ),
    )

    # 3. Non-idempotent turn (must not appear in map)
    await store.append_event(
        thread.id,
        TurnStartedEvent(seq=6, thread_id=thread.id, turn_id="turn_no_key"),
    )
    await store.append_event(
        thread.id,
        TurnCompletedEvent(
            seq=7,
            thread_id=thread.id,
            turn_id="turn_no_key",
            final_response="Ignored",
        ),
    )

    # 4. In-flight / crash-interrupted idempotent turn (no terminal event)
    await store.append_event(
        thread.id,
        TurnStartedEvent(
            seq=8,
            thread_id=thread.id,
            turn_id="turn_inflight",
            idempotency_key="idem-inflight-3",
        ),
        fsync=True,
    )

    # Fresh store simulating process restart.
    fresh_store = JsonlRolloutStore(sessions_dir=sessions_dir)
    recovered = await fresh_store.reconstruct_idempotency_map(thread.id)

    assert set(recovered.keys()) == {"idem-complete-1", "idem-fail-2", "idem-inflight-3"}

    done_rec = recovered["idem-complete-1"]
    assert isinstance(done_rec, IdempotentTurnRecord)
    assert done_rec.turn_id == "turn_done"
    assert done_rec.status == TurnStatus.COMPLETED
    assert done_rec.is_terminal is True
    assert done_rec.final_response == "All checks passed."
    assert done_rec.error is None
    assert done_rec.usage is not None
    assert done_rec.usage.input_tokens == 100
    assert done_rec.usage.output_tokens == 42
    done_turn = done_rec.to_turn()
    assert done_turn.id == "turn_done"
    assert done_turn.status == TurnStatus.COMPLETED
    assert done_turn.idempotency_key == "idem-complete-1"

    fail_rec = recovered["idem-fail-2"]
    assert fail_rec.turn_id == "turn_fail"
    assert fail_rec.status == TurnStatus.FAILED
    assert fail_rec.is_terminal is True
    assert fail_rec.error == "Provider timeout"

    inflight_rec = recovered["idem-inflight-3"]
    assert inflight_rec.turn_id == "turn_inflight"
    assert inflight_rec.status is None
    assert inflight_rec.is_terminal is False

    # Pure helper matches async method on the same events.
    raw_events = await fresh_store.read_events(thread.id, after_seq=0)
    assert set(reconstruct_idempotency_from_events(raw_events).keys()) == set(recovered.keys())


# ---------------------------------------------------------------------------
# Med: Tolerate truncated final JSONL record ONLY (interior corruption raises)
# ---------------------------------------------------------------------------


async def test_med_jsonl_ignores_truncated_final_line_and_allows_recovery_append(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="gpt-5", provider="openai")

    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)
    await store.append_event(
        thread.id,
        TurnStartedEvent(seq=2, thread_id=thread.id, turn_id="turn_1"),
        fsync=True,
    )

    # Append a simulated crash-truncated partial JSON record at EOF (no newline).
    rollout_file = store.rollout_path(thread.id)
    with rollout_file.open("ab") as handle:
        handle.write(b'{"type":"turn.completed","seq":3,"thread_id":"' + thread.id.encode())

    fresh_store = JsonlRolloutStore(sessions_dir=sessions_dir)
    with caplog.at_level(logging.WARNING, logger="codex_core.rollout"):
        events = await fresh_store.read_events(thread.id, after_seq=0)

    assert len(events) == 2
    assert [ev.seq for ev in events] == [1, 2]
    assert any("Ignoring truncated final JSONL record" in rec.message for rec in caplog.records)

    # Also test trailing blank lines after a truncated final line.
    with rollout_file.open("ab") as handle:
        handle.write(b"\n   \n\n")
    events_with_blanks = await fresh_store.read_events(thread.id, after_seq=0)
    assert [ev.seq for ev in events_with_blanks] == [1, 2]

    # Reset to partial line without trailing newline and verify subsequent append self-heals EOF.
    raw_lines = rollout_file.read_bytes().splitlines(keepends=True)
    rollout_file.write_bytes(raw_lines[0] + raw_lines[1] + b'{"type":"item.delta","trunc')
    await fresh_store.append_event(
        thread.id,
        TurnCompletedEvent(
            seq=3,
            thread_id=thread.id,
            turn_id="turn_1",
            final_response="Recovered cleanly",
        ),
        fsync=True,
    )
    healed_events = await JsonlRolloutStore(sessions_dir=sessions_dir).read_events(
        thread.id,
        after_seq=0,
    )
    assert [ev.seq for ev in healed_events] == [1, 2, 3]
    assert isinstance(healed_events[2], TurnCompletedEvent)
    assert healed_events[2].final_response == "Recovered cleanly"


async def test_med_jsonl_raises_on_corrupted_interior_line(tmp_path: Path) -> None:
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    thread = Thread(cwd=str(tmp_path), model="gpt-5", provider="openai")

    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)
    rollout_file = store.rollout_path(thread.id)
    with rollout_file.open("ab") as handle:
        handle.write(b'{"type":"turn.started","corrupted_interior_line"\n')
    await store.append_event(
        thread.id,
        TurnCompletedEvent(seq=3, thread_id=thread.id, turn_id="turn_1", final_response="later"),
        fsync=True,
    )

    fresh_store = JsonlRolloutStore(sessions_dir=sessions_dir)
    with pytest.raises((ValidationError, ValueError)):
        await fresh_store.read_events(thread.id, after_seq=0)


# ---------------------------------------------------------------------------
# Med: SQLite metadata preservation & idempotent schema migration
# ---------------------------------------------------------------------------


async def test_med_sqlite_migrates_legacy_db_and_preserves_reasoning_effort_and_worktree_path(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_state.sqlite"
    now_iso = datetime.now(UTC).isoformat()

    # Create a legacy SQLite DB missing subagent_role, reasoning_effort, and worktree_path.
    async with aiosqlite.connect(db_path) as db:
        await db.execute(
            """
            CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                cwd TEXT NOT NULL,
                model TEXT NOT NULL,
                provider TEXT NOT NULL,
                parent_thread_id TEXT,
                last_seq INTEGER NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                body_text TEXT NOT NULL DEFAULT ''
            )
            """
        )
        await db.execute(
            """
            INSERT INTO threads (
                id, title, cwd, model, provider, parent_thread_id,
                last_seq, archived, created_at, updated_at, body_text
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "thr_legacy_1",
                "Legacy Thread",
                str(tmp_path),
                "gpt-4o",
                "openai",
                None,
                5,
                0,
                now_iso,
                now_iso,
                "legacy body text",
            ),
        )
        await db.commit()

    index = SqliteThreadIndex(db_path=db_path)
    # Init twice to verify idempotency.
    await index.init()
    await index.init()

    # Existing legacy row survives migration with None defaults for new columns.
    legacy = await index.get_thread("thr_legacy_1")
    assert legacy is not None
    assert legacy.title == "Legacy Thread"
    assert legacy.reasoning_effort is None
    assert legacy.worktree_path is None

    # Upsert a new thread with reasoning_effort and worktree_path.
    wt = str(tmp_path / "wt-branch-a")
    modern = Thread(
        id="thr_modern_2",
        title="Modern Thread",
        cwd=str(tmp_path),
        model="gpt-5.4",
        provider="openai",
        reasoning_effort=ReasoningEffort.EXTRA_HIGH,
        worktree_path=wt,
        last_seq=10,
    )
    await index.upsert_thread(modern, body_text="contains searchable_alpha_token")

    fetched = await index.get_thread("thr_modern_2")
    assert fetched is not None
    assert fetched.reasoning_effort == ReasoningEffort.EXTRA_HIGH
    assert fetched.worktree_path == wt

    listed = await index.list_threads()
    by_id: dict[str, Any] = {t.id: t for t in listed}
    assert set(by_id.keys()) == {"thr_legacy_1", "thr_modern_2"}
    assert by_id["thr_modern_2"].reasoning_effort == ReasoningEffort.EXTRA_HIGH
    assert by_id["thr_modern_2"].worktree_path == wt

    # FTS5 query path also preserves reasoning_effort and worktree_path.
    fts_hits = await index.list_threads(query="searchable_alpha_token")
    assert len(fts_hits) == 1
    assert fts_hits[0].id == "thr_modern_2"
    assert fts_hits[0].reasoning_effort == ReasoningEffort.EXTRA_HIGH
    assert fts_hits[0].worktree_path == wt
