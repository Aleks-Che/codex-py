"""Unit tests for opt-in JSONL/SQLite session retention & pruning policy."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import aiosqlite
import pytest

from codex_core.rollout import (
    JsonlRolloutStore,
    PruneReport,
    _advisory_file_lock,
    _is_file_locked_sync,
)
from codex_core.sqlite_index import SqliteThreadIndex
from codex_protocol import (
    Thread,
    ThreadStartedEvent,
    Turn,
    TurnCompletedEvent,
    TurnStatus,
)


async def _create_session(
    store: JsonlRolloutStore,
    *,
    thread_id: str,
    updated_at: datetime,
    cwd: Path,
    archived: bool = False,
    title: str = "Session",
    response_text: str = "done",
) -> Thread:
    """Persist a thread rollout with deterministic timestamps and archived flag."""
    thread = Thread(
        id=thread_id,
        title=title,
        cwd=str(cwd),
        model="gpt-5",
        provider="openai",
        archived=archived,
        created_at=updated_at - timedelta(minutes=1),
        updated_at=updated_at,
        last_seq=1,
    )
    await store.append_event(
        thread.id,
        ThreadStartedEvent(seq=1, timestamp=updated_at - timedelta(seconds=30), thread=thread),
        fsync=True,
    )
    await store.append_event(
        thread.id,
        TurnCompletedEvent(
            seq=2,
            timestamp=updated_at,
            thread_id=thread.id,
            turn_id=f"turn_{thread_id}",
            status=TurnStatus.COMPLETED,
            final_response=response_text,
        ),
        fsync=True,
    )
    await store.save_turn(
        Turn(
            id=f"turn_{thread_id}",
            thread_id=thread.id,
            status=TurnStatus.COMPLETED,
            created_at=updated_at,
            completed_at=updated_at,
        )
    )
    return thread


async def test_prune_disabled_by_default_when_both_limits_none(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    old = await _create_session(
        store,
        thread_id="thr_old",
        updated_at=now - timedelta(days=365),
        cwd=tmp_path,
        archived=True,
    )

    report = await store.prune_sessions(now=now)
    assert report == PruneReport(
        pruned_thread_ids=[],
        skipped_active_ids=[],
        freed_bytes=0,
        dry_run=False,
    )
    assert store.rollout_path(old.id).exists()

    dry_report = await store.prune_sessions(dry_run=True, now=now)
    assert dry_report == PruneReport(
        pruned_thread_ids=[],
        skipped_active_ids=[],
        freed_bytes=0,
        dry_run=True,
    )
    assert store.rollout_path(old.id).exists()


@pytest.mark.parametrize(
    ("retention_days", "max_sessions"),
    [
        (0, None),
        (-3, None),
        (None, 0),
        (None, -1),
        (True, None),
        (None, False),
    ],
)
async def test_prune_validates_positive_limits(
    tmp_path: Path,
    retention_days: int | None,
    max_sessions: int | None,
) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    with pytest.raises(ValueError):
        await store.prune_sessions(
            retention_days=retention_days,
            max_sessions=max_sessions,
        )


async def test_prune_by_retention_days_deletes_old_and_evicts_caches(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_old_1 = await _create_session(
        store,
        thread_id="thr_old_10d",
        updated_at=now - timedelta(days=10),
        cwd=tmp_path,
    )
    t_old_2 = await _create_session(
        store,
        thread_id="thr_old_8d",
        updated_at=now - timedelta(days=8),
        cwd=tmp_path,
    )
    t_recent = await _create_session(
        store,
        thread_id="thr_recent_2d",
        updated_at=now - timedelta(days=2),
        cwd=tmp_path,
    )

    # Create a sidecar .lock file for one pruned session to confirm cleanup.
    lock_file = store.rollout_path(t_old_1.id).with_suffix(".lock")
    lock_file.write_bytes(b"lock")

    expected_bytes = (
        store.rollout_path(t_old_1.id).stat().st_size
        + lock_file.stat().st_size
        + store.rollout_path(t_old_2.id).stat().st_size
    )

    report = await store.prune_sessions(retention_days=7, now=now)
    assert report.dry_run is False
    assert report.pruned_thread_ids == [t_old_1.id, t_old_2.id]
    assert report.skipped_active_ids == []
    assert report.freed_bytes == expected_bytes

    assert not store.rollout_path(t_old_1.id).exists()
    assert not lock_file.exists()
    assert not store.rollout_path(t_old_2.id).exists()
    assert store.rollout_path(t_recent.id).exists()

    # In-memory caches evicted for pruned sessions and retained for kept session.
    assert await store.get_thread(t_old_1.id) is None
    assert await store.get_thread(t_old_2.id) is None
    assert await store.get_thread(t_recent.id) is not None
    assert f"turn_{t_old_1.id}" not in store._turns
    assert f"turn_{t_old_2.id}" not in store._turns
    assert f"turn_{t_recent.id}" in store._turns


async def test_prune_by_max_sessions_keeps_newest(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t1 = await _create_session(
        store,
        thread_id="thr_1_oldest",
        updated_at=now - timedelta(hours=5),
        cwd=tmp_path,
    )
    t2 = await _create_session(
        store,
        thread_id="thr_2_mid",
        updated_at=now - timedelta(hours=3),
        cwd=tmp_path,
    )
    t3 = await _create_session(
        store,
        thread_id="thr_3_newer",
        updated_at=now - timedelta(hours=2),
        cwd=tmp_path,
    )
    t4 = await _create_session(
        store,
        thread_id="thr_4_newest",
        updated_at=now - timedelta(hours=1),
        cwd=tmp_path,
    )

    report = await store.prune_sessions(max_sessions=2, now=now)
    assert report.pruned_thread_ids == [t1.id, t2.id]
    assert report.skipped_active_ids == []
    assert report.freed_bytes > 0

    assert not store.rollout_path(t1.id).exists()
    assert not store.rollout_path(t2.id).exists()
    assert store.rollout_path(t3.id).exists()
    assert store.rollout_path(t4.id).exists()


async def test_prune_archived_only_skips_non_archived_sessions(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_old_active = await _create_session(
        store,
        thread_id="thr_old_unarchived",
        updated_at=now - timedelta(days=30),
        cwd=tmp_path,
        archived=False,
    )
    t_old_archived = await _create_session(
        store,
        thread_id="thr_old_archived",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
        archived=True,
    )
    t_new_archived = await _create_session(
        store,
        thread_id="thr_new_archived",
        updated_at=now - timedelta(days=1),
        cwd=tmp_path,
        archived=True,
    )

    report = await store.prune_sessions(retention_days=7, archived_only=True, now=now)
    assert report.pruned_thread_ids == [t_old_archived.id]
    assert report.skipped_active_ids == []
    assert store.rollout_path(t_old_active.id).exists()
    assert not store.rollout_path(t_old_archived.id).exists()
    assert store.rollout_path(t_new_archived.id).exists()


async def test_prune_never_deletes_active_thread_ids(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_active_old = await _create_session(
        store,
        thread_id="thr_active_old",
        updated_at=now - timedelta(days=30),
        cwd=tmp_path,
    )
    t_inactive_old = await _create_session(
        store,
        thread_id="thr_inactive_old",
        updated_at=now - timedelta(days=25),
        cwd=tmp_path,
    )

    report = await store.prune_sessions(
        retention_days=7,
        active_thread_ids={t_active_old.id},
        now=now,
    )
    assert report.pruned_thread_ids == [t_inactive_old.id]
    assert report.skipped_active_ids == [t_active_old.id]
    assert store.rollout_path(t_active_old.id).exists()
    assert not store.rollout_path(t_inactive_old.id).exists()


async def test_prune_skips_advisory_locked_session_file(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_locked = await _create_session(
        store,
        thread_id="thr_locked",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
    )
    t_unlocked = await _create_session(
        store,
        thread_id="thr_unlocked",
        updated_at=now - timedelta(days=15),
        cwd=tmp_path,
    )

    locked_path = store.rollout_path(t_locked.id)
    old_epoch = (now - timedelta(days=20)).timestamp()
    os.utime(locked_path, (old_epoch, old_epoch))

    assert _is_file_locked_sync(locked_path) is False

    # Hold an exclusive advisory lock on the rollout file as another writer would.
    with locked_path.open("a+b") as handle, _advisory_file_lock(handle):
        assert _is_file_locked_sync(locked_path) is True
        report = await store.prune_sessions(retention_days=7, now=now)

    assert _is_file_locked_sync(locked_path) is False
    assert report.pruned_thread_ids == [t_unlocked.id]
    assert report.skipped_active_ids == [t_locked.id]
    assert locked_path.exists()
    assert not store.rollout_path(t_unlocked.id).exists()


async def test_prune_dry_run_reports_candidates_without_deleting(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_old = await _create_session(
        store,
        thread_id="thr_dry_old",
        updated_at=now - timedelta(days=14),
        cwd=tmp_path,
    )
    t_active = await _create_session(
        store,
        thread_id="thr_dry_active",
        updated_at=now - timedelta(days=12),
        cwd=tmp_path,
    )
    t_new = await _create_session(
        store,
        thread_id="thr_dry_new",
        updated_at=now - timedelta(days=1),
        cwd=tmp_path,
    )

    expected_bytes = store.rollout_path(t_old.id).stat().st_size

    dry_report = await store.prune_sessions(
        retention_days=7,
        active_thread_ids=[t_active.id],
        dry_run=True,
        now=now,
    )
    assert dry_report == PruneReport(
        pruned_thread_ids=[t_old.id],
        skipped_active_ids=[t_active.id],
        freed_bytes=expected_bytes,
        dry_run=True,
    )
    # Every rollout file must remain completely untouched after dry_run=True.
    assert store.rollout_path(t_old.id).exists()
    assert store.rollout_path(t_active.id).exists()
    assert store.rollout_path(t_new.id).exists()

    # Running for real matches the dry-run report exactly.
    real_report = await store.prune_sessions(
        retention_days=7,
        active_thread_ids=[t_active.id],
        dry_run=False,
        now=now,
    )
    assert real_report == PruneReport(
        pruned_thread_ids=[t_old.id],
        skipped_active_ids=[t_active.id],
        freed_bytes=expected_bytes,
        dry_run=False,
    )
    assert not store.rollout_path(t_old.id).exists()
    assert store.rollout_path(t_active.id).exists()
    assert store.rollout_path(t_new.id).exists()


async def test_prune_falls_back_to_mtime_when_rollout_unreadable(tmp_path: Path) -> None:
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    corrupt_path = sessions_dir / "thr_corrupt.jsonl"
    corrupt_path.write_bytes(b"not valid json line 1\nnot valid json line 2\n")
    old_ts = (now - timedelta(days=15)).timestamp()
    os.utime(corrupt_path, (old_ts, old_ts))

    report = await store.prune_sessions(retention_days=7, now=now)
    assert report.pruned_thread_ids == ["thr_corrupt"]
    assert report.freed_bytes == len(b"not valid json line 1\nnot valid json line 2\n")
    assert not corrupt_path.exists()


async def test_sqlite_delete_threads_removes_rows_and_fts5_entries(tmp_path: Path) -> None:
    db_path = tmp_path / "state.sqlite"
    index = SqliteThreadIndex(db_path=db_path)

    # Deleting from nonexistent DB or empty list returns 0 cleanly.
    assert await index.delete_threads(["thr_missing"]) == 0
    assert await index.delete_threads([]) == 0

    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    t1 = Thread(
        id="thr_sql_1",
        title="Alpha Retention Spec",
        cwd=str(tmp_path),
        model="gpt-5",
        provider="openai",
        created_at=now,
        updated_at=now,
    )
    t2 = Thread(
        id="thr_sql_2",
        title="Beta Retention Spec",
        cwd=str(tmp_path),
        model="gpt-5",
        provider="openai",
        created_at=now,
        updated_at=now,
    )
    t3 = Thread(
        id="thr_sql_3",
        title="Gamma Retention Spec",
        cwd=str(tmp_path),
        model="gpt-5",
        provider="openai",
        created_at=now,
        updated_at=now,
    )

    await index.upsert_thread(t1, body_text="unique_alpha_body_token")
    await index.upsert_thread(t2, body_text="unique_beta_body_token")
    await index.upsert_thread(t3, body_text="unique_gamma_body_token")

    assert len(await index.list_threads(query="unique_alpha_body_token")) == 1
    assert len(await index.list_threads(query="unique_beta_body_token")) == 1
    assert len(await index.list_threads(query="unique_gamma_body_token")) == 1

    # Duplicate and missing IDs should not inflate deleted count.
    deleted = await index.delete_threads([t1.id, t2.id, t1.id, "thr_nonexistent"])
    assert deleted == 2

    assert await index.get_thread(t1.id) is None
    assert await index.get_thread(t2.id) is None
    assert await index.get_thread(t3.id) is not None

    # FTS5 search results must no longer return deleted threads.
    assert await index.list_threads(query="unique_alpha_body_token") == []
    assert await index.list_threads(query="unique_beta_body_token") == []
    gamma_hits = await index.list_threads(query="unique_gamma_body_token")
    assert [t.id for t in gamma_hits] == [t3.id]

    # Verify raw threads_fts table also has no stale entries for deleted threads.
    if index.fts5_enabled:
        async with aiosqlite.connect(db_path) as db:
            cur = await db.execute("SELECT thread_id FROM threads_fts")
            remaining_fts_ids = {str(row[0]) for row in await cur.fetchall()}
            await cur.close()
        assert remaining_fts_ids == {t3.id}


async def test_h12_prune_skips_when_sidecar_lock_held(tmp_path: Path) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_locked = await _create_session(
        store,
        thread_id="thr_sidecar_locked",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
    )
    t_unlocked = await _create_session(
        store,
        thread_id="thr_sidecar_unlocked",
        updated_at=now - timedelta(days=15),
        cwd=tmp_path,
    )

    sidecar_lock = store._lock_path(t_locked.id)
    with sidecar_lock.open("a+b") as handle, _advisory_file_lock(handle):
        dry_report = await store.prune_sessions(retention_days=7, dry_run=True, now=now)
        assert dry_report.pruned_thread_ids == [t_unlocked.id]
        assert dry_report.skipped_active_ids == [t_locked.id]

        report = await store.prune_sessions(retention_days=7, dry_run=False, now=now)
        assert report.pruned_thread_ids == [t_unlocked.id]
        assert report.skipped_active_ids == [t_locked.id]
        assert store.rollout_path(t_locked.id).exists()
        assert not store.rollout_path(t_unlocked.id).exists()

    # Once the sidecar lock is released, pruning deletes the rollout while keeping
    # the canonical `.jsonl.lock` sidecar inode intact (R8).
    sidecar_stat_before = os.stat(sidecar_lock)
    after_release = await store.prune_sessions(retention_days=7, dry_run=False, now=now)
    assert after_release.pruned_thread_ids == [t_locked.id]
    assert after_release.skipped_active_ids == []
    assert not store.rollout_path(t_locked.id).exists()
    assert sidecar_lock.exists()
    sidecar_stat_after = os.stat(sidecar_lock)
    assert (sidecar_stat_after.st_dev, sidecar_stat_after.st_ino) == (
        sidecar_stat_before.st_dev,
        sidecar_stat_before.st_ino,
    )


async def test_h12_prune_toctou_sidecar_lock_acquired_before_unlink_skips_thread(
    tmp_path: Path,
) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_raced = await _create_session(
        store,
        thread_id="thr_toctou_raced",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
    )
    sidecar_lock = store._lock_path(t_raced.id)

    # Simulate a concurrent writer acquiring the sidecar lock AFTER candidate scan
    # and right before the atomic locked-unlink step executes.
    @contextlib.asynccontextmanager
    async def _interleave_sidecar_lock(thread_id: str) -> AsyncIterator[bool]:
        if thread_id == t_raced.id:
            with sidecar_lock.open("a+b") as lock_handle, _advisory_file_lock(lock_handle):
                yield True
        else:
            yield True

    report = await store.prune_sessions(
        retention_days=7,
        dry_run=False,
        now=now,
        acquire_thread_guard=_interleave_sidecar_lock,
    )
    assert report.pruned_thread_ids == []
    assert report.skipped_active_ids == [t_raced.id]
    assert store.rollout_path(t_raced.id).exists()


async def test_h12_lock_probe_and_prune_fail_closed_on_unexpected_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_err = await _create_session(
        store,
        thread_id="thr_probe_error",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
    )
    rollout_path = store.rollout_path(t_err.id)

    # Non-existent files must still report unlocked.
    assert _is_file_locked_sync(tmp_path / "does_not_exist.jsonl") is False

    # Unexpected OSError inside the OS advisory lock call must fail closed everywhere.
    if sys.platform == "win32":
        import msvcrt

        def _fail_locking(*args: object, **kwargs: object) -> None:
            del args, kwargs
            raise OSError("probe failure")

        monkeypatch.setattr(msvcrt, "locking", _fail_locking)
    else:
        import fcntl

        def _fail_flock(*args: object, **kwargs: object) -> None:
            del args, kwargs
            raise OSError("probe failure")

        monkeypatch.setattr(fcntl, "flock", _fail_flock)

    assert _is_file_locked_sync(rollout_path) is True

    dry_report = await store.prune_sessions(retention_days=7, dry_run=True, now=now)
    assert dry_report.pruned_thread_ids == []
    assert dry_report.skipped_active_ids == [t_err.id]
    assert rollout_path.exists()

    real_report = await store.prune_sessions(retention_days=7, dry_run=False, now=now)
    assert real_report.pruned_thread_ids == []
    assert real_report.skipped_active_ids == [t_err.id]
    assert rollout_path.exists()

    # Unexpected OSError during Path.open in _is_file_locked_sync must also fail closed.
    monkeypatch.undo()
    real_open = Path.open

    def _fail_open(self: Path, *args: object, **kwargs: object) -> object:
        if self == rollout_path:
            raise OSError("unexpected open failure")
        return real_open(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", _fail_open)
    assert _is_file_locked_sync(rollout_path) is True


async def test_r7_cross_store_append_between_scan_and_unlink_skips_updated_rollout(
    tmp_path: Path,
) -> None:
    """R7: A second JsonlRolloutStore appending after scan prevents stale-snapshot deletion."""
    sessions_dir = tmp_path / "sessions"
    store_a = JsonlRolloutStore(sessions_dir=sessions_dir)
    store_b = JsonlRolloutStore(sessions_dir=sessions_dir)
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_raced = await _create_session(
        store_a,
        thread_id="thr_cross_store_raced",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
    )
    rollout_path = store_a.rollout_path(t_raced.id)
    old_ts = (now - timedelta(days=20)).timestamp()
    os.utime(rollout_path, (old_ts, old_ts))

    appended_by_store_b = False

    @contextlib.asynccontextmanager
    async def _interleave_cross_store_write(thread_id: str) -> AsyncIterator[bool]:
        nonlocal appended_by_store_b
        if thread_id == t_raced.id and not appended_by_store_b:
            appended_by_store_b = True
            await store_b.append_event(
                t_raced.id,
                TurnCompletedEvent(
                    seq=3,
                    timestamp=now,
                    thread_id=t_raced.id,
                    turn_id="turn_cross_store_new",
                    status=TurnStatus.COMPLETED,
                    final_response="new history persisted by store_b",
                ),
                fsync=True,
            )
        yield True

    report = await store_a.prune_sessions(
        retention_days=7,
        dry_run=False,
        now=now,
        acquire_thread_guard=_interleave_cross_store_write,
    )

    assert appended_by_store_b is True
    assert report.pruned_thread_ids == []
    assert report.skipped_active_ids == [t_raced.id]
    assert report.freed_bytes == 0
    assert rollout_path.exists()

    events = await store_b.read_events(t_raced.id, after_seq=0)
    assert len(events) == 3
    assert isinstance(events[-1], TurnCompletedEvent)
    assert events[-1].turn_id == "turn_cross_store_new"
    assert events[-1].final_response == "new history persisted by store_b"


async def test_r8_canonical_sidecar_lock_inode_preserved_across_prune_and_delete(
    tmp_path: Path,
) -> None:
    """R8: Canonical `.jsonl.lock` sidecars are never unlinked, preserving stable inodes."""
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)
    now = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    t_prune = await _create_session(
        store,
        thread_id="thr_r8_prune",
        updated_at=now - timedelta(days=20),
        cwd=tmp_path,
    )
    t_delete = await _create_session(
        store,
        thread_id="thr_r8_delete",
        updated_at=now - timedelta(days=1),
        cwd=tmp_path,
    )

    prune_sidecar = store._lock_path(t_prune.id)
    delete_sidecar = store._lock_path(t_delete.id)
    assert prune_sidecar.exists()
    assert delete_sidecar.exists()

    prune_stat_before = os.stat(prune_sidecar)
    delete_stat_before = os.stat(delete_sidecar)

    report = await store.prune_sessions(retention_days=7, now=now)
    assert report.pruned_thread_ids == [t_prune.id]
    assert not store.rollout_path(t_prune.id).exists()
    assert prune_sidecar.exists()
    prune_stat_after = os.stat(prune_sidecar)
    assert (prune_stat_after.st_dev, prune_stat_after.st_ino) == (
        prune_stat_before.st_dev,
        prune_stat_before.st_ino,
    )
    assert prune_stat_after.st_size == 0

    deleted = await store.delete_thread(t_delete.id)
    assert deleted is True
    assert not store.rollout_path(t_delete.id).exists()
    assert delete_sidecar.exists()
    delete_stat_after = os.stat(delete_sidecar)
    assert (delete_stat_after.st_dev, delete_stat_after.st_ino) == (
        delete_stat_before.st_dev,
        delete_stat_before.st_ino,
    )
    assert delete_stat_after.st_size == 0

    # Remaining zero-byte `.jsonl.lock` files are never treated as rollout sessions.
    assert await store.list_threads(include_archived=True) == []
    second_report = await store.prune_sessions(retention_days=7, now=now)
    assert second_report.pruned_thread_ids == []
    assert second_report.skipped_active_ids == []
